// Copyright (c) 2015-2026 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package dcrairgap

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	fxcbor "github.com/fxamacker/cbor/v2"

	"github.com/karamble/dcrairgap/internal/cbor"
)

// keystoneCBOR reads the maps of the Keystone exchange the way its firmware
// does: definite lengths, no tags, no duplicate and no unknown keys.
var keystoneCBOR = func() fxcbor.DecMode {
	mode, err := fxcbor.DecOptions{
		IndefLength:       fxcbor.IndefLengthForbidden,
		TagsMd:            fxcbor.TagsForbidden,
		UTF8:              fxcbor.UTF8RejectInvalid,
		DupMapKey:         fxcbor.DupMapKeyEnforcedAPF,
		ExtraReturnErrors: fxcbor.ExtraDecErrorUnknownField,
		MaxArrayElements:  maxAccounts,
		MaxMapPairs:       16,
		MaxNestedLevels:   4,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return mode
}()

// wrapBytes returns the map a Keystone code carries its bytes in.
func wrapBytes(data []byte) []byte {
	var w cbor.Writer
	w.Map(1)
	w.Uint(1)
	w.ByteString(data)
	return w.Bytes()
}

// unwrapBytes returns the bytes of a Keystone code payload.
func unwrapBytes(payload []byte) ([]byte, bool) {
	var m struct {
		Data []byte `cbor:"1,keyasint"`
	}
	if err := keystoneCBOR.Unmarshal(payload, &m); err != nil || len(m.Data) == 0 {
		return nil, false
	}
	return m.Data, true
}

// parseKeystoneAccounts reads the payload of a UR:DCR-ACCOUNTS code.
func parseKeystoneAccounts(payload []byte) (*Pairing, error) {
	fail := func(err error) (*Pairing, error) { return nil, fmt.Errorf("accounts code: %w", err) }
	var m struct {
		MasterFP []byte `cbor:"1,keyasint"`
		Accounts []struct {
			XPub    *string `cbor:"1,keyasint"`
			Path    *string `cbor:"2,keyasint"`
			Network *uint8  `cbor:"3,keyasint"`
			Account *uint32 `cbor:"4,keyasint"`
			FP      []byte  `cbor:"5,keyasint"`
		} `cbor:"2,keyasint"`
		Label *string `cbor:"3,keyasint"`
	}
	if err := keystoneCBOR.Unmarshal(payload, &m); err != nil {
		return fail(errors.New("malformed code"))
	}
	if len(m.MasterFP) != 4 {
		return fail(errors.New("malformed master fingerprint"))
	}
	if len(m.Accounts) == 0 || len(m.Accounts) > maxAccounts {
		return fail(errors.New("no accounts or too many"))
	}
	p := &Pairing{Device: DeviceKeystone, MasterFingerprint: (*[4]byte)(m.MasterFP)}
	if m.Label != nil {
		if len(*m.Label) > maxAccountNameSize {
			return fail(errors.New("device label too long"))
		}
		p.Label = *m.Label
	}
	type slot struct {
		network string
		index   uint32
	}
	seen := make(map[slot]bool, len(m.Accounts))
	for _, e := range m.Accounts {
		if e.XPub == nil || e.Path == nil || e.Network == nil || e.Account == nil {
			return fail(errors.New("account entry misses a field"))
		}
		network, coin := Mainnet, uint32(42)
		switch WireNetwork(*e.Network) {
		case WireMainnet:
		case WireTestnet3:
			network, coin = Testnet3, 1
		default:
			return fail(errors.New("unknown account network"))
		}
		if *e.Account >= hardened {
			return fail(errors.New("hardened account number"))
		}
		if want := fmt.Sprintf("m/44'/%d'/%d'", coin, *e.Account); !strings.EqualFold(*e.Path, want) {
			return fail(fmt.Errorf("account %d: path does not match its network and number", *e.Account))
		}
		var want *[4]byte
		if e.FP != nil {
			if len(e.FP) != 4 {
				return fail(errors.New("malformed account fingerprint"))
			}
			want = (*[4]byte)(e.FP)
		}
		a := Account{Network: network, Index: *e.Account, XPub: strings.TrimSpace(*e.XPub), Device: p.Label}
		if err := a.check(want); err != nil {
			return nil, err
		}
		if seen[slot{a.Network, a.Index}] {
			return fail(fmt.Errorf("account %d of %s is listed twice", a.Index, a.Network))
		}
		seen[slot{a.Network, a.Index}] = true
		p.Accounts = append(p.Accounts, a)
	}
	return p, nil
}

// keystoneMessageRequest returns the message request the Keystone reads.
func (m *MessageRequest) keystoneMessageRequest() ([]byte, error) {
	params, err := Params(m.Network)
	if err != nil {
		return nil, err
	}
	network, err := WireNetworkOf(params)
	if err != nil {
		return nil, err
	}
	var w cbor.Writer
	if m.AccountFP != nil {
		w.Array(7)
	} else {
		w.Array(6)
	}
	w.Uint(messageVersion)
	w.Uint(uint64(network))
	w.Uint(uint64(m.Account))
	w.Uint(uint64(m.Branch))
	w.Uint(uint64(m.Index))
	w.ByteString([]byte(m.Message))
	if m.AccountFP != nil {
		w.ByteString(m.AccountFP[:])
	}
	return w.Bytes(), nil
}

// UnwrapPayload returns the bytes a Keystone code carries in its map, and
// whether the payload is such a map.
func UnwrapPayload(payload []byte) ([]byte, bool) { return unwrapBytes(payload) }

// DecodeKeystoneMessageRequest reads the message request a Keystone reads,
// as carried in a UR:DCR-SIGN-MESSAGE code for it.
func DecodeKeystoneMessageRequest(data []byte) (*MessageRequest, error) {
	fail := func(err error) (*MessageRequest, error) { return nil, fmt.Errorf("message request: %w", err) }
	if len(data) > MaxMessageRequestSize {
		return fail(errors.New("too large"))
	}
	var fields []fxcbor.RawMessage
	if err := strictCBOR.Unmarshal(data, &fields); err != nil {
		return fail(errors.New("malformed request"))
	}
	if len(fields) != 6 && len(fields) != 7 {
		return fail(fmt.Errorf("%d fields", len(fields)))
	}
	version, err := cborField[uint8](fields[0], "version")
	if err != nil {
		return fail(err)
	}
	if version != messageVersion {
		return fail(fmt.Errorf("unsupported version %d", version))
	}
	network, err := cborField[uint8](fields[1], "network")
	if err != nil {
		return fail(err)
	}
	m := &MessageRequest{}
	switch WireNetwork(network) {
	case WireMainnet:
		m.Network = Mainnet
	case WireTestnet3:
		m.Network = Testnet3
	default:
		return fail(errors.New("unsupported network"))
	}
	if m.Account, err = cborField[uint32](fields[2], "account"); err != nil {
		return fail(err)
	}
	if m.Branch, err = cborField[uint32](fields[3], "branch"); err != nil {
		return fail(err)
	}
	if m.Index, err = cborField[uint32](fields[4], "address index"); err != nil {
		return fail(err)
	}
	if m.Account >= hardened || m.Index >= hardened || !knownBranch(m.Branch) {
		return fail(errors.New("path out of range"))
	}
	message, err := cborField[[]byte](fields[5], "message")
	if err != nil {
		return fail(err)
	}
	if len(message) == 0 || len(message) > keystoneMaxMessageSize || !utf8.Valid(message) {
		return fail(errors.New("message empty, too long or not text"))
	}
	m.Message = string(message)
	if len(fields) == 7 {
		fp, err := cborField[[]byte](fields[6], "account fingerprint")
		if err != nil || len(fp) != 4 {
			return fail(errors.New("malformed account fingerprint"))
		}
		m.AccountFP = (*[4]byte)(fp)
	}
	return m, nil
}
