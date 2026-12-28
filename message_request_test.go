// Copyright (c) 2015-2026 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package dcrairgap

import (
	"bytes"
	"encoding/hex"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/decred/dcrd/chaincfg/v3"
	"github.com/decred/dcrd/txscript/v4/stdaddr"

	"github.com/karamble/dcrairgap/internal/cbor"
)

func TestDecodeMessageRequestRoundTrip(t *testing.T) {
	fp := [4]byte{0x6e, 0xbc, 0x83, 0x32}
	for name, req := range map[string]*MessageRequest{
		"plain":            {Network: Mainnet, Message: "hello"},
		"with fingerprint": {Network: Mainnet, Account: 2, Branch: 1, Index: 7, AccountFP: &fp, Message: "hello"},
		"with address":     {Network: Mainnet, Index: 0, Message: "dcrpulse drill", ExpectedAddress: deviceAddress},
		"with both":        {Network: Mainnet, AccountFP: &fp, Message: "héllo wörld ✓", ExpectedAddress: deviceAddress},
		"largest path":     {Network: Testnet3, Account: hardened - 1, Branch: 1, Index: hardened - 1, Message: "x"},
		"longest message":  {Network: Mainnet, AccountFP: &fp, Message: strings.Repeat("a", MaxMessageSize), ExpectedAddress: deviceAddress},
	} {
		enc, err := req.Encode()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		back, err := DecodeMessageRequest(enc)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !reflect.DeepEqual(back, req) {
			t.Errorf("%s: read back %+v", name, back)
		}
	}
}

// Both files were signed by the device: message.dcrmsg was written with the
// tool, message-expected.dcrmsg by the dashboard with an expected address.
func TestDecodeMessageRequestFromDeviceProvenFiles(t *testing.T) {
	fp := [4]byte{0x6e, 0xbc, 0x83, 0x32}
	for file, want := range map[string]*MessageRequest{
		"message.dcrmsg":          {Network: Mainnet, Index: 3, AccountFP: &fp, Message: "dcrairgap simulator check"},
		"message-expected.dcrmsg": {Network: Mainnet, Index: 0, AccountFP: &fp, Message: "dcrpulse drill", ExpectedAddress: deviceAddress},
	} {
		raw := read(t, file)
		got, err := DecodeMessageRequest(raw)
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: read %+v", file, got)
		}
		if enc, err := got.Encode(); err != nil || !bytes.Equal(enc, raw) {
			t.Errorf("%s: written again it differs (%v)", file, err)
		}
	}
}

// messageFields writes a request from loose fields, so a test can break one.
type messageFields struct {
	count                  int
	version                uint64
	network                string
	account, branch, index uint64
	fp                     []byte
	message                any
	address                any
}

func honestFields() messageFields {
	return messageFields{count: 8, version: 1, network: Mainnet, index: 3,
		fp: []byte{0x6e, 0xbc, 0x83, 0x32}, message: "hello", address: deviceAddress}
}

func (f messageFields) bytes() []byte {
	var w cbor.Writer
	w.Array(f.count)
	w.Uint(f.version)
	w.Text(f.network)
	w.Uint(f.account)
	w.Uint(f.branch)
	w.Uint(f.index)
	if f.fp == nil {
		w.Null()
	} else {
		w.ByteString(f.fp)
	}
	put := func(v any) {
		switch v := v.(type) {
		case string:
			w.Text(v)
		case []byte:
			w.ByteString(v)
		case uint64:
			w.Uint(v)
		case nil:
			w.Null()
		}
	}
	if f.count >= 7 {
		put(f.message)
	}
	if f.count >= 8 {
		put(f.address)
	}
	for i := 8; i < f.count; i++ {
		w.Uint(0)
	}
	return w.Bytes()
}

func TestDecodeMessageRequestRefusals(t *testing.T) {
	testnet, err := stdaddr.NewAddressPubKeyHashEcdsaSecp256k1V0(make([]byte, 20), chaincfg.TestNet3Params())
	if err != nil {
		t.Fatal(err)
	}
	honest := honestFields().bytes()
	if _, err := DecodeMessageRequest(honest); err != nil {
		t.Fatalf("honest request: %v", err)
	}
	change := func(edit func(f *messageFields)) []byte {
		f := honestFields()
		edit(&f)
		return f.bytes()
	}
	// An honest request with the first byte swapped for another CBOR head.
	headed := func(head ...byte) []byte { return append(head, honest[1:]...) }

	accepted := map[string][]byte{
		"seven fields":           change(func(f *messageFields) { f.count = 7 }),
		"no fingerprint":         change(func(f *messageFields) { f.fp = nil }),
		"null expected address":  change(func(f *messageFields) { f.address = nil }),
		"message at the limit":   change(func(f *messageFields) { f.message = strings.Repeat("a", MaxMessageSize) }),
		"internal branch":        change(func(f *messageFields) { f.branch = 1 }),
		"largest account, index": change(func(f *messageFields) { f.account, f.index = hardened-1, hardened-1 }),
	}
	for name, in := range accepted {
		if _, err := DecodeMessageRequest(in); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}

	refused := map[string][]byte{
		"empty":                     nil,
		"version 2":                 change(func(f *messageFields) { f.version = 2 }),
		"version 257":               change(func(f *messageFields) { f.version = 257 }),
		"unknown network":           change(func(f *messageFields) { f.network = "simnet" }),
		"hardened account":          change(func(f *messageFields) { f.account = hardened }),
		"account above 32 bits":     change(func(f *messageFields) { f.account = 1 << 32 }),
		"hardened index":            change(func(f *messageFields) { f.index = hardened }),
		"index above 32 bits":       change(func(f *messageFields) { f.index = 1 << 32 }),
		"branch 2":                  change(func(f *messageFields) { f.branch = 2 }),
		"fingerprint of 3 bytes":    change(func(f *messageFields) { f.fp = []byte{1, 2, 3} }),
		"fingerprint of 5 bytes":    change(func(f *messageFields) { f.fp = []byte{1, 2, 3, 4, 5} }),
		"empty message":             change(func(f *messageFields) { f.message = "" }),
		"null message":              change(func(f *messageFields) { f.message = nil }),
		"message one byte too long": change(func(f *messageFields) { f.message = strings.Repeat("a", MaxMessageSize+1) }),
		"message as bytes":          change(func(f *messageFields) { f.message = []byte("hello") }),
		"message as a number":       change(func(f *messageFields) { f.message = uint64(5) }),
		"message not valid text":    change(func(f *messageFields) { f.message = "ok\xff" }),
		"address as bytes":          change(func(f *messageFields) { f.address = []byte(deviceAddress) }),
		"address of the other net":  change(func(f *messageFields) { f.address = testnet.String() }),
		"not an address":            change(func(f *messageFields) { f.address = "DsExample" }),
		"six fields":                change(func(f *messageFields) { f.count = 6 }),
		"nine fields":               change(func(f *messageFields) { f.count = 9 }),
		"trailing byte":             append(append([]byte(nil), honest...), 0),
		"truncated":                 honest[:len(honest)-3],
		"indefinite-length array":   append(headed(0x9f), 0xff),
		"tagged":                    append([]byte{0xc1}, honest...),
		"a map":                     headed(0xa4),
		"too large":                 append(append([]byte(nil), honest...), make([]byte, MaxMessageRequestSize)...),
	}
	for name, in := range refused {
		if got, err := DecodeMessageRequest(in); err == nil {
			t.Errorf("%s: accepted as %+v", name, got)
		}
	}

	// A tag on a single field is refused as well, not skipped.
	plain, _ := hex.DecodeString("87" + "01" + "67" + hex.EncodeToString([]byte(Mainnet)) + "00" + "00" + "03" + "f6" + "6568656c6c6f")
	taggedMessage, _ := hex.DecodeString("87" + "01" + "67" + hex.EncodeToString([]byte(Mainnet)) + "00" + "00" + "03" + "f6" + "d82a" + "6568656c6c6f")
	if _, err := DecodeMessageRequest(plain); err != nil {
		t.Fatalf("plain request: %v", err)
	}
	if got, err := DecodeMessageRequest(taggedMessage); err == nil {
		t.Errorf("tagged message: accepted as %+v", got)
	}
	// A head that counts fewer or more fields than follow is refused, though
	// the seven fields themselves read cleanly.
	for _, head := range []byte{0x86, 0x89} {
		lying := append([]byte{head}, plain[1:]...)
		if got, err := DecodeMessageRequest(lying); err == nil {
			t.Errorf("head %#x over seven fields: accepted as %+v", head, got)
		}
	}

	// Required numbers given as null are refused, not read as zero.
	for i, name := range []string{"version", "network", "account", "branch", "index"} {
		raw, _ := hex.DecodeString("88" + "01" + "67" + hex.EncodeToString([]byte(Mainnet)) + "00" + "00" + "03" + "f6" + "6568656c6c6f" + "f6")
		// Field offsets in that encoding.
		offset := []int{1, 2, 10, 11, 12}[i]
		size := []int{1, 8, 1, 1, 1}[i]
		broken := append(append(append([]byte(nil), raw[:offset]...), 0xf6), raw[offset+size:]...)
		if _, err := DecodeMessageRequest(raw); err != nil {
			t.Fatalf("base request: %v", err)
		}
		if got, err := DecodeMessageRequest(broken); err == nil {
			t.Errorf("null %s: accepted as %+v", name, got)
		}
	}
}

func FuzzDecodeMessageRequest(f *testing.F) {
	for _, name := range []string{"message.dcrmsg", "message-expected.dcrmsg", "message-signed.dcrmsg", "request.dcrtx"} {
		raw, err := os.ReadFile("testdata/" + name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
	}
	f.Add(honestFields().bytes())
	f.Fuzz(func(t *testing.T, data []byte) {
		req, err := DecodeMessageRequest(data)
		if err != nil {
			return
		}
		// Whatever is accepted is a request this package would write itself.
		enc, err := req.Encode()
		if err != nil {
			t.Fatalf("accepted request does not encode: %v", err)
		}
		again, err := DecodeMessageRequest(enc)
		if err != nil || !reflect.DeepEqual(again, req) {
			t.Fatalf("accepted request does not survive a round trip: %v", err)
		}
	})
}
