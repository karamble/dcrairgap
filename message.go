// Copyright (c) 2015-2026 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package dcrairgap

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/decred/dcrd/chaincfg/chainhash"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/decred/dcrd/dcrutil/v4"
	"github.com/decred/dcrd/txscript/v4/stdaddr"
	"github.com/decred/dcrd/wire"

	"github.com/karamble/dcrairgap/internal/cbor"
	"github.com/karamble/dcrairgap/ur"
)

const (
	messageVersion = 1
	// MaxMessageSize is the largest message text the device signs, in bytes,
	// and MaxMessageRequestSize the largest request it reads.
	MaxMessageSize        = 4096
	MaxMessageRequestSize = 8 << 10
	signatureSize         = 65
	messageMagic          = "Decred Signed Message:\n"
)

// MessageRequest asks the device to sign a message with the key of one
// address of an account.
type MessageRequest struct {
	Network   string
	Account   uint32
	Branch    uint32
	Index     uint32
	AccountFP *[4]byte
	Message   string
	// ExpectedAddress, when set, makes the device refuse another address.
	ExpectedAddress string
}

// Encode returns the request as the device reads it from a .dcrmsg file or a
// UR:DCR-SIGN-MESSAGE code.
func (m *MessageRequest) Encode() ([]byte, error) {
	params, err := Params(m.Network)
	if err != nil {
		return nil, err
	}
	if m.Account >= hardened || m.Index >= hardened || !knownBranch(m.Branch) {
		return nil, errors.New("message request: path out of range")
	}
	if m.Message == "" || len(m.Message) > MaxMessageSize {
		return nil, errors.New("message request: message empty or too long")
	}
	if !utf8.ValidString(m.Message) {
		return nil, errors.New("message request: message is not valid text")
	}
	if m.ExpectedAddress != "" {
		if _, err := stdaddr.DecodeAddress(m.ExpectedAddress, params); err != nil {
			return nil, errors.New("message request: expected address is not an address of the network")
		}
	}
	var w cbor.Writer
	if m.ExpectedAddress != "" {
		w.Array(8)
	} else {
		w.Array(7)
	}
	w.Uint(messageVersion)
	w.Text(m.Network)
	w.Uint(uint64(m.Account))
	w.Uint(uint64(m.Branch))
	w.Uint(uint64(m.Index))
	if m.AccountFP != nil {
		w.ByteString(m.AccountFP[:])
	} else {
		w.Null()
	}
	w.Text(m.Message)
	if m.ExpectedAddress != "" {
		w.Text(m.ExpectedAddress)
	}
	return w.Bytes(), nil
}

// MessageSignature is the device's answer to a MessageRequest.
type MessageSignature struct {
	Network   string
	Address   string
	Signature []byte
	AccountFP [4]byte
}

// DecodeMessageSignature reads the bytes of a <stem>-signed.dcrmsg file or
// the payload of a UR:DCR-SIGNATURE code.
func DecodeMessageSignature(data []byte) (*MessageSignature, error) {
	fail := func(err error) (*MessageSignature, error) { return nil, fmt.Errorf("message signature: %w", err) }
	r := cbor.NewReader(data)
	n, err := r.Array()
	if err != nil {
		return fail(err)
	}
	if n < 5 {
		return fail(errors.New("too few fields"))
	}
	version, err := r.Uint()
	if err != nil {
		return fail(err)
	}
	if version != messageVersion {
		return fail(fmt.Errorf("unsupported version %d", version))
	}
	s := &MessageSignature{}
	if s.Network, err = r.Text(16); err != nil {
		return fail(err)
	}
	if s.Address, err = r.Text(128); err != nil {
		return fail(err)
	}
	if s.Signature, err = r.ByteString(signatureSize); err != nil || len(s.Signature) != signatureSize {
		return fail(errors.New("malformed signature"))
	}
	fp, err := r.ByteString(4)
	if err != nil || len(fp) != 4 {
		return fail(errors.New("malformed account fingerprint"))
	}
	copy(s.AccountFP[:], fp)
	if err := r.SkipRest(n, 5); err != nil {
		return fail(err)
	}
	if !r.Done() {
		return fail(errors.New("trailing bytes"))
	}
	return s, nil
}

// ParseMessageSignature reads what the device returns for a message request:
// the bytes of a <stem>-signed.dcrmsg file or a scanned UR:DCR-SIGNATURE
// code.
func ParseMessageSignature(data []byte) (*MessageSignature, error) {
	text := strings.TrimSpace(string(data))
	if len(text) > 3 && strings.EqualFold(text[:3], "ur:") {
		urType, payload, err := ur.Decode(strings.Fields(text)...)
		if err != nil {
			return nil, err
		}
		if urType != URSignature {
			return nil, fmt.Errorf("code is %q, not a message signature", urType)
		}
		data = payload
	}
	return DecodeMessageSignature(data)
}

// Base64 returns the signature in the form dcrwallet and dcrd verify.
func (s *MessageSignature) Base64() string {
	return base64.StdEncoding.EncodeToString(s.Signature)
}

// Verify checks that the signature is one of message by the key of Address.
func (s *MessageSignature) Verify(message string) error {
	params, err := Params(s.Network)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	_ = wire.WriteVarString(&buf, 0, messageMagic)
	_ = wire.WriteVarString(&buf, 0, message)
	pub, compressed, err := ecdsa.RecoverCompact(s.Signature, chainhash.HashB(buf.Bytes()))
	if err != nil {
		return fmt.Errorf("message signature: %w", err)
	}
	if !compressed {
		return errors.New("message signature: uncompressed key")
	}
	addr, err := stdaddr.NewAddressPubKeyHashEcdsaSecp256k1V0(dcrutil.Hash160(pub.SerializeCompressed()), params)
	if err != nil {
		return err
	}
	if addr.String() != s.Address {
		return errors.New("message signature: not signed by the stated address")
	}
	return nil
}
