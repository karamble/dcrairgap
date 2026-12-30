// Copyright (c) 2015-2026 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package dcrairgap

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/decred/dcrd/chaincfg/v3"
	"github.com/decred/dcrd/dcrutil/v4"
	"github.com/decred/dcrd/hdkeychain/v3"

	"github.com/karamble/dcrairgap/internal/cbor"
	"github.com/karamble/dcrairgap/ur"
)

const (
	accountFileFormat  = "dcr-passport-account"
	accountVersion     = 1
	maxAccountInput    = 512 << 10
	maxAccounts        = 64
	maxAccountNameSize = 200
	accountKeyDepth    = 3
)

// Account is one account a device exported for a watch-only wallet.
type Account struct {
	Network          string
	Index            uint32
	Name             string
	XPub             string
	Fingerprint      [4]byte
	PassphraseActive bool
	Device           string
}

// Fingerprint returns the identifier the device shows for an account key: the
// first four bytes of the Decred hash160 of its compressed public key.
func Fingerprint(key *hdkeychain.ExtendedKey) [4]byte {
	var fp [4]byte
	copy(fp[:], dcrutil.Hash160(key.SerializedPubKey()))
	return fp
}

// accountKey parses an exported key and requires a public account-level key.
func accountKey(xpub string, params *chaincfg.Params) (*hdkeychain.ExtendedKey, error) {
	key, err := hdkeychain.NewKeyFromString(xpub, params)
	if err != nil {
		return nil, fmt.Errorf("account key: %w", err)
	}
	if key.IsPrivate() {
		return nil, errors.New("account key is a private key")
	}
	if key.Depth() != accountKeyDepth || key.ChildNum() < hardened {
		return nil, errors.New("account key is not an account-level key")
	}
	return key, nil
}

func (a *Account) check(wantFP *[4]byte) error {
	params, err := Params(a.Network)
	if err != nil {
		return err
	}
	if a.Network, err = NetworkName(params); err != nil {
		return err
	}
	key, err := accountKey(a.XPub, params)
	if err != nil {
		return err
	}
	if a.Index >= hardened || key.ChildNum() != hardened+a.Index {
		return fmt.Errorf("account %d does not belong to its key", a.Index)
	}
	if len(a.Name) > maxAccountNameSize {
		return errors.New("account name too long")
	}
	fp := Fingerprint(key)
	if wantFP != nil && *wantFP != fp {
		return fmt.Errorf("account %d: fingerprint does not match its key", a.Index)
	}
	a.Fingerprint = fp
	return nil
}

// Pairing is what a device exports to pair a watch-only wallet. Device is
// zero when the export does not tell, as with a bare account key.
type Pairing struct {
	Device            Device
	Accounts          []Account
	MasterFingerprint *[4]byte
	Label             string
}

// ParseAccounts reads the accounts of what a device exports for pairing.
func ParseAccounts(input []byte) ([]Account, error) {
	p, err := ParsePairing(input)
	if err != nil {
		return nil, err
	}
	return p.Accounts, nil
}

// ParsePairing reads what a device exports for pairing: a .dcracct file, a
// UR:DCR-ACCOUNT or UR:DCR-ACCOUNTS code (several scanned parts separated by
// white space), or a bare account key.
func ParsePairing(input []byte) (*Pairing, error) {
	input = bytes.TrimSpace(input)
	if len(input) == 0 || len(input) > maxAccountInput {
		return nil, errors.New("account export is empty or too large")
	}
	switch {
	case input[0] == '{':
		accounts, err := parseAccountFile(input)
		if err != nil {
			return nil, err
		}
		return &Pairing{Device: DevicePassport, Accounts: accounts}, nil
	case len(input) > 3 && strings.EqualFold(string(input[:3]), "ur:"):
		urType, payload, err := ur.Decode(strings.Fields(string(input))...)
		if err != nil {
			return nil, err
		}
		switch urType {
		case URAccount:
			a, err := parseAccountCode(payload)
			if err != nil {
				return nil, err
			}
			return &Pairing{Device: DevicePassport, Accounts: []Account{a}}, nil
		case URAccounts:
			return parseKeystoneAccounts(payload)
		}
		return nil, fmt.Errorf("code is %q, not an account", urType)
	}
	accounts, err := parseBareKey(string(input))
	if err != nil {
		return nil, err
	}
	return &Pairing{Accounts: accounts}, nil
}

func parseBareKey(xpub string) ([]Account, error) {
	for _, params := range []*chaincfg.Params{chaincfg.MainNetParams(), chaincfg.TestNet3Params()} {
		key, err := accountKey(xpub, params)
		if err != nil {
			continue
		}
		a := Account{Network: params.Name, Index: key.ChildNum() - hardened, XPub: xpub}
		if err := a.check(nil); err != nil {
			return nil, err
		}
		return []Account{a}, nil
	}
	return nil, errors.New("not an account export or account key")
}

func parseAccountFile(data []byte) ([]Account, error) {
	var f struct {
		Format           string `json:"format"`
		Version          int    `json:"version"`
		Device           string `json:"device"`
		Network          string `json:"network"`
		PassphraseActive bool   `json:"passphrase_active"`
		Accounts         []struct {
			Index       uint32 `json:"index"`
			Name        string `json:"name"`
			XPub        string `json:"xpub"`
			Fingerprint string `json:"fingerprint"`
		} `json:"accounts"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("account file: %w", err)
	}
	if f.Format != accountFileFormat || f.Version != accountVersion {
		return nil, fmt.Errorf("unsupported account file %q version %d", f.Format, f.Version)
	}
	if len(f.Accounts) == 0 || len(f.Accounts) > maxAccounts {
		return nil, errors.New("account file holds no accounts or too many")
	}
	seen := make(map[uint32]bool, len(f.Accounts))
	out := make([]Account, 0, len(f.Accounts))
	for _, e := range f.Accounts {
		if seen[e.Index] {
			return nil, fmt.Errorf("account %d is listed twice", e.Index)
		}
		seen[e.Index] = true
		a := Account{
			Network: f.Network, Index: e.Index, Name: e.Name, XPub: e.XPub,
			PassphraseActive: f.PassphraseActive, Device: f.Device,
		}
		var want *[4]byte
		if e.Fingerprint != "" {
			b, err := hex.DecodeString(e.Fingerprint)
			if err != nil || len(b) != 4 {
				return nil, fmt.Errorf("account %d: malformed fingerprint", e.Index)
			}
			want = (*[4]byte)(b)
		}
		if err := a.check(want); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

func parseAccountCode(payload []byte) (Account, error) {
	var a Account
	fail := func(err error) (Account, error) { return Account{}, fmt.Errorf("account code: %w", err) }
	r := cbor.NewReader(payload)
	n, err := r.Array()
	if err != nil {
		return fail(err)
	}
	if n < 8 {
		return fail(errors.New("too few fields"))
	}
	version, err := r.Uint()
	if err != nil {
		return fail(err)
	}
	if version != accountVersion {
		return fail(fmt.Errorf("unsupported version %d", version))
	}
	if a.Network, err = r.Text(16); err != nil {
		return fail(err)
	}
	index, err := r.Uint()
	if err != nil || index >= hardened {
		return fail(errors.New("malformed account number"))
	}
	a.Index = uint32(index)
	if a.Name, err = r.Text(maxAccountNameSize); err != nil {
		return fail(err)
	}
	if a.XPub, err = r.Text(256); err != nil {
		return fail(err)
	}
	fp, err := r.ByteString(4)
	if err != nil || len(fp) != 4 {
		return fail(errors.New("malformed fingerprint"))
	}
	if a.PassphraseActive, err = r.Bool(); err != nil {
		return fail(err)
	}
	if a.Device, err = r.Text(64); err != nil {
		return fail(err)
	}
	if err := r.SkipRest(n, 8); err != nil {
		return fail(err)
	}
	if !r.Done() {
		return fail(errors.New("trailing bytes"))
	}
	if err := a.check((*[4]byte)(fp)); err != nil {
		return Account{}, err
	}
	return a, nil
}
