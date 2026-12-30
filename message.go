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
	fxcbor "github.com/fxamacker/cbor/v2"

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

// Payload returns the request as the payload of a UR:DCR-SIGN-MESSAGE code
// for the device.
func (m *MessageRequest) Payload(d Device) ([]byte, error) {
	switch d {
	case DevicePassport:
		return m.Encode()
	case DeviceKeystone:
	default:
		return nil, errors.New("unknown signing device")
	}
	if m.Account >= hardened || m.Index >= hardened || !knownBranch(m.Branch) {
		return nil, errors.New("message request: path out of range")
	}
	if m.Message == "" || len(m.Message) > d.Limits().MessageSize {
		return nil, errors.New("message request: message empty or too long")
	}
	if !utf8.ValidString(m.Message) {
		return nil, errors.New("message request: message is not valid text")
	}
	if m.ExpectedAddress != "" {
		return nil, errors.New("message request: the device takes no expected address")
	}
	req, err := m.keystoneMessageRequest()
	if err != nil {
		return nil, err
	}
	return wrapBytes(req), nil
}

// strictCBOR reads CBOR the way the device's reader does: definite lengths
// only, no tags, valid text only, and nothing after the value.
var strictCBOR = func() fxcbor.DecMode {
	mode, err := fxcbor.DecOptions{
		IndefLength:      fxcbor.IndefLengthForbidden,
		TagsMd:           fxcbor.TagsForbidden,
		UTF8:             fxcbor.UTF8RejectInvalid,
		DupMapKey:        fxcbor.DupMapKeyEnforcedAPF,
		MaxArrayElements: 16,
		MaxNestedLevels:  4,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return mode
}()

// cborField reads one field of a request into its Go type. The library
// refuses another CBOR type and a number the type cannot hold; it would leave
// a null as the zero value, so a null is refused here.
func cborField[T any](raw fxcbor.RawMessage, name string) (v T, err error) {
	if cborNull(raw) {
		return v, fmt.Errorf("%s missing", name)
	}
	if err := strictCBOR.Unmarshal(raw, &v); err != nil {
		return v, fmt.Errorf("malformed %s", name)
	}
	return v, nil
}

func cborNull(raw fxcbor.RawMessage) bool {
	return len(raw) == 1 && (raw[0] == 0xf6 || raw[0] == 0xf7)
}

// DecodeMessageRequest reads a message signing request, a .dcrmsg file or the
// payload of a UR:DCR-SIGN-MESSAGE code, and accepts what the device accepts.
func DecodeMessageRequest(data []byte) (*MessageRequest, error) {
	fail := func(err error) (*MessageRequest, error) { return nil, fmt.Errorf("message request: %w", err) }
	if len(data) > MaxMessageRequestSize {
		return fail(errors.New("too large"))
	}
	var fields []fxcbor.RawMessage
	if err := strictCBOR.Unmarshal(data, &fields); err != nil {
		return fail(errors.New("malformed request"))
	}
	if len(fields) != 7 && len(fields) != 8 {
		return fail(fmt.Errorf("%d fields", len(fields)))
	}
	version, err := cborField[uint8](fields[0], "version")
	if err != nil {
		return fail(err)
	}
	if version != messageVersion {
		return fail(fmt.Errorf("unsupported version %d", version))
	}
	m := &MessageRequest{}
	if m.Network, err = cborField[string](fields[1], "network"); err != nil {
		return fail(err)
	}
	params, err := Params(m.Network)
	if err != nil {
		return fail(err)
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
	if !cborNull(fields[5]) {
		fp, err := cborField[[]byte](fields[5], "account fingerprint")
		if err != nil || len(fp) != 4 {
			return fail(errors.New("malformed account fingerprint"))
		}
		m.AccountFP = (*[4]byte)(fp)
	}
	if m.Message, err = cborField[string](fields[6], "message"); err != nil {
		return fail(err)
	}
	if m.Message == "" || len(m.Message) > MaxMessageSize {
		return fail(errors.New("message empty or too long"))
	}
	if len(fields) == 8 && !cborNull(fields[7]) {
		if m.ExpectedAddress, err = cborField[string](fields[7], "expected address"); err != nil {
			return fail(err)
		}
		if _, err := stdaddr.DecodeAddress(m.ExpectedAddress, params); err != nil {
			return fail(errors.New("expected address is not an address of the network"))
		}
	}
	return m, nil
}

// MessageSignature is the device's answer to a MessageRequest. A Keystone
// returns the signature alone, the other fields stay empty.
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
// code, of either device.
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
		if sig, ok := unwrapBytes(payload); ok {
			if len(sig) != signatureSize {
				return nil, errors.New("message signature: malformed signature")
			}
			return &MessageSignature{Signature: sig}, nil
		}
		data = payload
	}
	return DecodeMessageSignature(data)
}

// Bind names the network and address a signature that carries neither was
// asked for, so Verify checks it against them.
func (s *MessageSignature) Bind(network, address string) {
	if s.Address == "" {
		s.Network, s.Address = network, address
	}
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
