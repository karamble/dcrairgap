// Copyright (c) 2015-2026 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package dcrairgap

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	fxcbor "github.com/fxamacker/cbor/v2"

	"github.com/karamble/dcrairgap/ur"
)

const (
	keystoneAccount0FP = "34038f53"
	keystoneMasterFP   = "954b99d2"
	keystoneAddress00  = "DsWFQxDjiMVEanqnZgsg4P4KSbEQ7qSfXM8"
	keystoneMessage    = "dcrpulse keystone check"
)

// urPayload returns the payload of the scanned codes in a test file.
func urPayload(t *testing.T, name, wantType string) []byte {
	t.Helper()
	urType, payload, err := ur.Decode(strings.Fields(string(read(t, name)))...)
	if err != nil {
		t.Fatal(err)
	}
	if urType != wantType {
		t.Fatalf("%s is %q, want %q", name, urType, wantType)
	}
	return payload
}

func TestParsePairingFromKeystone(t *testing.T) {
	p, err := ParsePairing(read(t, "keystone-accounts.ur"))
	if err != nil {
		t.Fatal(err)
	}
	if p.Device != DeviceKeystone || p.Label != "Keystone 3 Pro" {
		t.Errorf("device %v label %q", p.Device, p.Label)
	}
	if p.MasterFingerprint == nil || hex.EncodeToString(p.MasterFingerprint[:]) != keystoneMasterFP {
		t.Errorf("master fingerprint %x", p.MasterFingerprint)
	}
	if len(p.Accounts) != 10 {
		t.Fatalf("%d accounts, want 10", len(p.Accounts))
	}
	for i, a := range p.Accounts {
		wantNet, wantPrefix := Mainnet, "dpub"
		if i >= 5 {
			wantNet, wantPrefix = Testnet3, "tpub"
		}
		if a.Network != wantNet || a.Index != uint32(i%5) || !strings.HasPrefix(a.XPub, wantPrefix) {
			t.Errorf("account %d: network %s index %d key %.4s", i, a.Network, a.Index, a.XPub)
		}
	}
	if got := hex.EncodeToString(p.Accounts[0].Fingerprint[:]); got != keystoneAccount0FP {
		t.Errorf("account 0 fingerprint %s", got)
	}
	accounts, err := ParseAccounts(read(t, "keystone-accounts.ur"))
	if err != nil || len(accounts) != 10 {
		t.Errorf("ParseAccounts: %d accounts, %v", len(accounts), err)
	}
}

func TestParsePairingNamesThePassport(t *testing.T) {
	for _, name := range []string{"account.ur", "account.dcracct"} {
		p, err := ParsePairing(read(t, name))
		if err != nil {
			t.Fatal(err)
		}
		if p.Device != DevicePassport || len(p.Accounts) == 0 {
			t.Errorf("%s: device %v, %d accounts", name, p.Device, len(p.Accounts))
		}
	}
	accounts, err := ParseAccounts(read(t, "account.ur"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParsePairing([]byte(accounts[0].XPub))
	if err != nil {
		t.Fatal(err)
	}
	if p.Device != 0 {
		t.Errorf("a bare key names device %v", p.Device)
	}
}

// keystoneEntry is one account of a pairing code as the tests rebuild it.
type keystoneEntry map[int]any

func keystoneCode(t *testing.T, top map[int]any) []byte {
	t.Helper()
	payload, err := fxcbor.Marshal(top)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(ur.Encode(URAccounts, payload))
}

func TestParsePairingKeystoneRefusals(t *testing.T) {
	p, err := ParsePairing(read(t, "keystone-accounts.ur"))
	if err != nil {
		t.Fatal(err)
	}
	main0, main1, test0 := p.Accounts[0], p.Accounts[1], p.Accounts[5]
	entry := func(a Account, path string, network, index int, fp []byte) keystoneEntry {
		return keystoneEntry{1: a.XPub, 2: path, 3: network, 4: index, 5: fp}
	}
	good := entry(main0, "m/44'/42'/0'", 0, 0, main0.Fingerprint[:])
	master := []byte{1, 2, 3, 4}
	if _, err := ParsePairing(keystoneCode(t, map[int]any{1: master, 2: []keystoneEntry{good}})); err != nil {
		t.Fatalf("rebuilt code refused: %v", err)
	}
	withoutFP := keystoneEntry{1: main0.XPub, 2: "M/44H/42H/0H", 3: 0, 4: 0}
	if _, err := ParsePairing(keystoneCode(t, map[int]any{1: master, 2: []keystoneEntry{withoutFP}})); err == nil {
		t.Error("path in another notation accepted")
	}
	noFP := keystoneEntry{1: main0.XPub, 2: "m/44'/42'/0'", 3: 0, 4: 0}
	if _, err := ParsePairing(keystoneCode(t, map[int]any{1: master, 2: []keystoneEntry{noFP}})); err != nil {
		t.Errorf("entry without a fingerprint refused: %v", err)
	}
	many := make([]keystoneEntry, maxAccounts+1)
	for i := range many {
		many[i] = good
	}
	cases := map[string]map[int]any{
		"short master fingerprint": {1: master[:3], 2: []keystoneEntry{good}},
		"no master fingerprint":    {2: []keystoneEntry{good}},
		"no accounts":              {1: master, 2: []keystoneEntry{}},
		"too many accounts":        {1: master, 2: many},
		"unknown top key":          {1: master, 2: []keystoneEntry{good}, 4: "x"},
		"unknown entry key":        {1: master, 2: []keystoneEntry{{1: main0.XPub, 2: "m/44'/42'/0'", 3: 0, 4: 0, 6: 1}}},
		"missing path":             {1: master, 2: []keystoneEntry{{1: main0.XPub, 3: 0, 4: 0}}},
		"path of another account":  {1: master, 2: []keystoneEntry{entry(main0, "m/44'/42'/1'", 0, 0, main0.Fingerprint[:])}},
		"number of another key":    {1: master, 2: []keystoneEntry{entry(main0, "m/44'/42'/1'", 0, 1, main0.Fingerprint[:])}},
		"fingerprint of another":   {1: master, 2: []keystoneEntry{entry(main0, "m/44'/42'/0'", 0, 0, main1.Fingerprint[:])}},
		"key of another network":   {1: master, 2: []keystoneEntry{entry(test0, "m/44'/42'/0'", 0, 0, test0.Fingerprint[:])}},
		"unknown network":          {1: master, 2: []keystoneEntry{entry(main0, "m/44'/42'/0'", 2, 0, main0.Fingerprint[:])}},
		"account listed twice":     {1: master, 2: []keystoneEntry{good, good}},
		"label too long":           {1: master, 2: []keystoneEntry{good}, 3: strings.Repeat("k", maxAccountNameSize+1)},
	}
	for name, top := range cases {
		if _, err := ParsePairing(keystoneCode(t, top)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A valid code whose map lists the label key twice.
	labelled, err := fxcbor.Marshal(map[int]any{1: master, 2: []keystoneEntry{good}, 3: "a"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePairing([]byte(ur.Encode(URAccounts, labelled))); err != nil {
		t.Fatalf("labelled code refused: %v", err)
	}
	dup := append([]byte{labelled[0] + 1}, labelled[1:]...)
	dup = append(dup, 0x03, 0x61, 'b')
	if _, err := ParsePairing([]byte(ur.Encode(URAccounts, dup))); err == nil {
		t.Error("duplicate map key accepted")
	}
}

func TestKeystoneSignRequestAndSignedTx(t *testing.T) {
	req, err := DecodeSignRequest(read(t, "keystone-request.dcrtx"))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := req.Payload(DeviceKeystone)
	if err != nil {
		t.Fatal(err)
	}
	// The series the device scanned and accepted.
	if scanned := urPayload(t, "keystone-request.ur", URSignRequest); !bytes.Equal(payload, scanned) {
		t.Errorf("payload differs from what the device accepted:\n got %x\nwant %x", payload, scanned)
	}
	var wrapped map[uint64][]byte
	if err := fxcbor.Unmarshal(payload, &wrapped); err != nil || len(wrapped) != 1 || !bytes.Equal(wrapped[1], req.Encode()) {
		t.Errorf("payload is not the request under key 1: %v", err)
	}
	plain, err := req.Payload(DevicePassport)
	if err != nil || !bytes.Equal(plain, req.Encode()) {
		t.Errorf("Passport payload is not the bare request: %v", err)
	}
	if _, err := req.Payload(0); err == nil {
		t.Error("payload for no device")
	}

	tx, err := ParseSignedTx(read(t, "keystone-signed.ur"))
	if err != nil {
		t.Fatal(err)
	}
	if err := req.VerifySignatures(tx); err != nil {
		t.Errorf("device signature: %v", err)
	}
	// The same transaction in the Passport's shape still reads.
	raw, err := tx.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSignedTx([]byte(ur.Encode(URSignedTx, raw))); err != nil {
		t.Errorf("bare signed transaction: %v", err)
	}
	if _, err := ParseSignedTx([]byte(ur.Encode(URSignedTx, wrapBytes([]byte("no transaction"))))); err == nil {
		t.Error("wrapped garbage accepted")
	}
}

func TestKeystoneLimits(t *testing.T) {
	limits := DeviceKeystone.Limits()
	if limits.Inputs != 32 || limits.Outputs != 32 || limits.RequestSize != 16384 || limits.MessageSize != 2048 || limits.OpReturns != 4 {
		t.Errorf("Keystone limits %+v", limits)
	}
	if err := wideRequest(t, 32, 32).ValidateFor(DeviceKeystone); err != nil {
		t.Fatalf("request at both limits refused: %v", err)
	}
	if err := wideRequest(t, 33, 2).ValidateFor(DeviceKeystone); err == nil || !strings.Contains(err.Error(), "33 inputs") {
		t.Errorf("33 inputs: %v", err)
	}
	if err := wideRequest(t, 2, 33).ValidateFor(DeviceKeystone); err == nil || !strings.Contains(err.Error(), "33 outputs") {
		t.Errorf("33 outputs: %v", err)
	}
	if err := wideRequest(t, 33, 33).ValidateFor(DevicePassport); err != nil {
		t.Errorf("the Passport refuses what it signs: %v", err)
	}

	// A request the Passport reads and the Keystone finds too large.
	big := wideRequest(t, 20, 2)
	for i := range big.Inputs {
		pad := make([]byte, 1000)
		pad[0] = 0x6a
		big.Inputs[i] = padFunding(t, big.Inputs[i], pad)
	}
	if n := len(big.Encode()); n <= limits.RequestSize {
		t.Fatalf("padded request is only %d bytes", n)
	}
	if err := big.ValidateFor(DevicePassport); err != nil {
		t.Fatalf("padded request refused by the Passport: %v", err)
	}
	if err := big.ValidateFor(DeviceKeystone); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("request above 16 KiB: %v", err)
	}

	data := []byte{0x6a, 4, 'm', 'e', 'm', 'o'}
	memos := wideRequest(t, 2, 2)
	for range 4 {
		memos.Outputs = append(memos.Outputs, Output{PkScript: data})
	}
	if err := memos.ValidateFor(DeviceKeystone); err != nil {
		t.Fatalf("four data outputs refused: %v", err)
	}
	memos.Outputs = append(memos.Outputs, Output{PkScript: data})
	if err := memos.ValidateFor(DeviceKeystone); err == nil || !strings.Contains(err.Error(), "5 data outputs") {
		t.Errorf("five data outputs: %v", err)
	}
	if err := memos.ValidateFor(DevicePassport); err != nil {
		t.Errorf("five data outputs refused by the Passport: %v", err)
	}
}

func TestKeystoneMessageRequestAndSignature(t *testing.T) {
	fp, _ := hex.DecodeString(keystoneAccount0FP)
	m := &MessageRequest{Network: Mainnet, AccountFP: (*[4]byte)(fp), Message: keystoneMessage}
	payload, err := m.Payload(DeviceKeystone)
	if err != nil {
		t.Fatal(err)
	}
	// The code the device scanned and signed.
	if scanned := urPayload(t, "keystone-message.ur", URSignMessage); !bytes.Equal(payload, scanned) {
		t.Errorf("payload differs from what the device accepted:\n got %x\nwant %x", payload, scanned)
	}
	var wrapped map[uint64][]byte
	if err := fxcbor.Unmarshal(payload, &wrapped); err != nil {
		t.Fatal(err)
	}
	var fields []any
	if err := fxcbor.Unmarshal(wrapped[1], &fields); err != nil || len(fields) != 7 {
		t.Fatalf("%d fields, %v", len(fields), err)
	}
	for i, want := range []uint64{1, 0, 0, 0, 0} {
		if fields[i] != want {
			t.Errorf("field %d is %v, want %d", i, fields[i], want)
		}
	}
	if got, ok := fields[5].([]byte); !ok || string(got) != keystoneMessage {
		t.Errorf("message field %v", fields[5])
	}
	if got, ok := fields[6].([]byte); !ok || !bytes.Equal(got, fp) {
		t.Errorf("fingerprint field %v", fields[6])
	}

	test := &MessageRequest{Network: Testnet3, Account: 2, Branch: 1, Index: 7, Message: "t"}
	payload, err = test.Payload(DeviceKeystone)
	if err != nil {
		t.Fatal(err)
	}
	inner, ok := unwrapBytes(payload)
	if !ok {
		t.Fatal("payload is not wrapped")
	}
	if err := fxcbor.Unmarshal(inner, &fields); err != nil || len(fields) != 6 {
		t.Fatalf("without a fingerprint: %d fields, %v", len(fields), err)
	}
	for i, want := range []uint64{1, 1, 2, 1, 7} {
		if fields[i] != want {
			t.Errorf("testnet field %d is %v, want %d", i, fields[i], want)
		}
	}

	refused := map[string]*MessageRequest{
		"expected address": {Network: Mainnet, Message: "m", ExpectedAddress: keystoneAddress00},
		"empty message":    {Network: Mainnet},
		"long message":     {Network: Mainnet, Message: strings.Repeat("m", 2049)},
		"hardened index":   {Network: Mainnet, Message: "m", Index: hardened},
		"unknown branch":   {Network: Mainnet, Message: "m", Branch: 2},
		"unknown network":  {Network: "simnet", Message: "m"},
	}
	for name, r := range refused {
		if _, err := r.Payload(DeviceKeystone); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := (&MessageRequest{Network: Mainnet, Message: strings.Repeat("m", 2048)}).Payload(DeviceKeystone); err != nil {
		t.Errorf("message at the limit refused: %v", err)
	}
	long := &MessageRequest{Network: Mainnet, Message: strings.Repeat("m", 2049)}
	if _, err := long.Payload(DevicePassport); err != nil {
		t.Errorf("the Passport refuses a message it signs: %v", err)
	}

	sig, err := ParseMessageSignature(read(t, "keystone-signature.ur"))
	if err != nil {
		t.Fatal(err)
	}
	if sig.Address != "" || len(sig.Signature) != signatureSize {
		t.Fatalf("signature %d bytes, address %q", len(sig.Signature), sig.Address)
	}
	sig.Bind(Mainnet, keystoneAddress00)
	if err := sig.Verify(keystoneMessage); err != nil {
		t.Errorf("device signature: %v", err)
	}
	if err := sig.Verify(keystoneMessage + "."); err == nil {
		t.Error("signature verifies another message")
	}
	other := *sig
	other.Address = "DsaMTL36sv7GvrgYySSTBNMvjKsYtD4rgZc"
	if err := other.Verify(keystoneMessage); err == nil {
		t.Error("signature verifies for another address")
	}
	if _, err := ParseMessageSignature([]byte(ur.Encode(URSignature, wrapBytes(sig.Signature[:64])))); err == nil {
		t.Error("short wrapped signature accepted")
	}
}

func TestDeviceNames(t *testing.T) {
	for _, d := range []Device{DevicePassport, DeviceKeystone} {
		back, err := ParseDevice(d.String())
		if err != nil || back != d {
			t.Errorf("%v: %v %v", d, back, err)
		}
	}
	if _, err := ParseDevice(""); err == nil {
		t.Error("empty name accepted")
	}
	if Device(0).String() != "" || Device(0).known() {
		t.Error("the zero device has a name")
	}
	if !DevicePassport.HasBalance() || !DevicePassport.HasFiles() || DeviceKeystone.HasBalance() || DeviceKeystone.HasFiles() {
		t.Error("balance and file support")
	}
}

func TestDecodeKeystoneMessageRequest(t *testing.T) {
	inner, ok := UnwrapPayload(urPayload(t, "keystone-message.ur", URSignMessage))
	if !ok {
		t.Fatal("the scanned code is not wrapped")
	}
	m, err := DecodeKeystoneMessageRequest(inner)
	if err != nil {
		t.Fatal(err)
	}
	if m.Network != Mainnet || m.Account != 0 || m.Branch != 0 || m.Index != 0 || m.Message != keystoneMessage ||
		m.AccountFP == nil || hex.EncodeToString(m.AccountFP[:]) != keystoneAccount0FP || m.ExpectedAddress != "" {
		t.Errorf("decoded %+v", m)
	}

	// What the module writes it reads back, with and without a fingerprint.
	for _, want := range []MessageRequest{
		{Network: Testnet3, Account: 2, Branch: 1, Index: 7, Message: "t"},
		{Network: Mainnet, Account: 4, Index: 9, Message: strings.Repeat("m", 2048), AccountFP: &[4]byte{1, 2, 3, 4}},
	} {
		payload, err := want.Payload(DeviceKeystone)
		if err != nil {
			t.Fatal(err)
		}
		inner, _ := UnwrapPayload(payload)
		got, err := DecodeKeystoneMessageRequest(inner)
		if err != nil {
			t.Fatal(err)
		}
		if got.Network != want.Network || got.Account != want.Account || got.Branch != want.Branch ||
			got.Index != want.Index || got.Message != want.Message || (got.AccountFP == nil) != (want.AccountFP == nil) {
			t.Errorf("got %+v, want %+v", got, want)
		}
	}

	if _, ok := UnwrapPayload(inner); ok {
		t.Error("a bare request unwraps")
	}
	// A Passport request is not a Keystone request, and the reverse.
	passport, err := (&MessageRequest{Network: Mainnet, Message: "m"}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeKeystoneMessageRequest(passport); err == nil {
		t.Error("a Passport request read as a Keystone request")
	}
	if _, err := DecodeMessageRequest(inner); err == nil {
		t.Error("a Keystone request read as a Passport request")
	}

	fields := func(v ...any) []byte {
		b, err := fxcbor.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	msg := []byte("m")
	refused := map[string][]byte{
		"another version":   fields(2, 0, 0, 0, 0, msg),
		"unknown network":   fields(1, 2, 0, 0, 0, msg),
		"hardened account":  fields(1, 0, uint32(hardened), 0, 0, msg),
		"hardened index":    fields(1, 0, 0, 0, uint32(hardened), msg),
		"unknown branch":    fields(1, 0, 0, 2, 0, msg),
		"empty message":     fields(1, 0, 0, 0, 0, []byte{}),
		"long message":      fields(1, 0, 0, 0, 0, bytes.Repeat(msg, 2049)),
		"message not text":  fields(1, 0, 0, 0, 0, []byte{0xff, 0xfe}),
		"message as text":   fields(1, 0, 0, 0, 0, "m"),
		"short fingerprint": fields(1, 0, 0, 0, 0, msg, []byte{1, 2, 3}),
		"too few fields":    fields(1, 0, 0, 0, 0),
		"too many fields":   fields(1, 0, 0, 0, 0, msg, []byte{1, 2, 3, 4}, 0),
		"too large":         bytes.Repeat([]byte{0}, MaxMessageRequestSize+1),
	}
	for name, data := range refused {
		if _, err := DecodeKeystoneMessageRequest(data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := DecodeKeystoneMessageRequest(fields(1, 0, 0, 0, 0, msg)); err != nil {
		t.Errorf("the smallest request refused: %v", err)
	}
}
