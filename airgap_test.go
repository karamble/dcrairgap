// Copyright (c) 2015-2026 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package dcrairgap

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/decred/dcrd/chaincfg/chainhash"
	"github.com/decred/dcrd/chaincfg/v3"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/decred/dcrd/dcrutil/v4"
	"github.com/decred/dcrd/txscript/v4/stdaddr"
	"github.com/decred/dcrd/wire"

	"github.com/karamble/dcrairgap/ur"
)

const deviceFP = "6ebc8332"

// deviceAddress is the first receive address of the simulator device.
const deviceAddress = "DsUWgKzqpXH9n2MtjJDo8GpaytcyYuWEa2k"

func read(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func deviceRequest(t *testing.T) *SignRequest {
	t.Helper()
	req, err := DecodeSignRequest(read(t, "request.dcrtx"))
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestParseAccountsFromDevice(t *testing.T) {
	for _, name := range []string{"account.ur", "account.dcracct"} {
		accts, err := ParseAccounts(read(t, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(accts) != 1 {
			t.Fatalf("%s: %d accounts", name, len(accts))
		}
		a := accts[0]
		if a.Network != Mainnet || a.Index != 0 || a.Name != "Default" || a.Device != "Passport Prime" ||
			a.PassphraseActive || hex.EncodeToString(a.Fingerprint[:]) != deviceFP || !strings.HasPrefix(a.XPub, "dpub") {
			t.Fatalf("%s: unexpected account %+v", name, a)
		}
		bare, err := ParseAccounts([]byte(a.XPub))
		if err != nil || bare[0].Index != 0 || bare[0].Fingerprint != a.Fingerprint || bare[0].Network != Mainnet {
			t.Fatalf("%s: bare key gave %+v, %v", name, bare, err)
		}
	}
}

func TestParseAccountsRefusals(t *testing.T) {
	file := string(read(t, "account.dcracct"))
	tests := map[string]string{
		"wrong fingerprint": strings.Replace(file, deviceFP, "6ebc8333", 1),
		"wrong index":       strings.Replace(file, `"index": 0`, `"index": 1`, 1),
		"wrong network":     strings.Replace(file, `"mainnet"`, `"testnet3"`, 1),
		"wrong format":      strings.Replace(file, "dcr-passport-account", "dcr-other", 1),
		"wrong version":     strings.Replace(file, `"version": 1`, `"version": 2`, 1),
		"not an export":     "hello",
	}
	for name, in := range tests {
		if in == file {
			t.Fatalf("%s: the test input was not changed", name)
		}
		if _, err := ParseAccounts([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A code of another type is not an account.
	other := ur.Encode(URBalance, []byte("dcr=1\n"))
	if _, err := ParseAccounts([]byte(other)); err == nil {
		t.Error("balance code accepted as an account")
	}
}

func TestSignRequestMatchesDcrRsBytes(t *testing.T) {
	raw := read(t, "request.dcrtx")
	req := deviceRequest(t)
	if got := req.Encode(); !bytes.Equal(got, raw) {
		t.Fatalf("re-encoded request differs from the dcr-rs bytes\n got %x\nwant %x", got, raw)
	}
	if err := req.Validate(); err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(req.AccountFP[:]) != deviceFP || req.Account != 0 || len(req.Inputs) != 1 || len(req.Outputs) != 2 {
		t.Fatalf("unexpected request %+v", req)
	}
	if req.Outputs[0].Change != nil || req.Outputs[1].Change == nil || *req.Outputs[1].Change != (Path{1, 0}) {
		t.Fatalf("unexpected change marking")
	}
	if req.InputTotal()-req.OutputTotal() != 10000 {
		t.Fatalf("fee %d", req.InputTotal()-req.OutputTotal())
	}
}

func TestValidateRefusals(t *testing.T) {
	tests := map[string]func(r *SignRequest){
		"no inputs":          func(r *SignRequest) { r.Inputs = nil },
		"tx version":         func(r *SignRequest) { r.TxVersion = 2 },
		"hardened account":   func(r *SignRequest) { r.Account = hardened },
		"stake input":        func(r *SignRequest) { r.Inputs[0].Tree = wire.TxTreeStake },
		"unknown branch":     func(r *SignRequest) { r.Inputs[0].Branch = 2 },
		"no funding tx":      func(r *SignRequest) { r.Inputs[0].PrevTxPrefix = nil },
		"wrong amount":       func(r *SignRequest) { r.Inputs[0].ValueIn++ },
		"wrong script":       func(r *SignRequest) { r.Inputs[0].PrevScript[5] ^= 1 },
		"wrong hash":         func(r *SignRequest) { r.Inputs[0].PrevHash[0] ^= 1 },
		"wrong output index": func(r *SignRequest) { r.Inputs[0].PrevIndex = 1 },
		"same coin twice": func(r *SignRequest) {
			r.Inputs = append(r.Inputs, r.Inputs[0])
			r.Outputs[0].Value += r.Inputs[0].ValueIn
		},
		"script version":  func(r *SignRequest) { r.Outputs[0].Version = 1 },
		"negative output": func(r *SignRequest) { r.Outputs[0].Value = -1 },
		"outputs over":    func(r *SignRequest) { r.Outputs[0].Value = r.Inputs[0].ValueIn },
		"fee too large":   func(r *SignRequest) { r.Outputs[0].Value = 1 },
		"change branch":   func(r *SignRequest) { r.Outputs[1].Change.Branch = 7 },
	}
	for name, mutate := range tests {
		req := deviceRequest(t)
		mutate(req)
		if err := req.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A fee of exactly the always-allowed amount passes whatever its share.
	req := deviceRequest(t)
	req.Outputs[0].Value -= FeeAlwaysAllowed - 10000
	if err := req.Validate(); err != nil {
		t.Errorf("fee at the allowed amount refused: %v", err)
	}
}

func TestDecodeSignRequestRefusals(t *testing.T) {
	raw := read(t, "request.dcrtx")
	older := append([]byte(nil), raw...)
	older[1] = 1
	for name, in := range map[string][]byte{
		"format 1":       older,
		"trailing bytes": append(append([]byte(nil), raw...), 0),
		"truncated":      raw[:len(raw)-3],
	} {
		if _, err := DecodeSignRequest(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSignedTxFromDevice(t *testing.T) {
	req := deviceRequest(t)
	raw := read(t, "signed.dcrtx")
	tx, err := ParseSignedTx(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := req.VerifySignatures(tx); err != nil {
		t.Fatal(err)
	}
	// The same transaction as hex and as the parts of its code.
	for name, in := range map[string][]byte{
		"hex":   []byte(hex.EncodeToString(raw) + "\n"),
		"parts": []byte(strings.Join(ur.EncodeParts(URSignedTx, raw, ur.MaxFragment), "\n")),
	} {
		got, err := ParseSignedTx(in)
		if err != nil || got.TxHash() != tx.TxHash() {
			t.Errorf("%s: %v", name, err)
		}
	}

	moved := tx.Copy()
	moved.TxOut[0].Value++
	if err := req.Matches(moved); err == nil {
		t.Error("changed output amount matched the request")
	}
	redirected := tx.Copy()
	redirected.TxOut[0].PkScript[4] ^= 1
	if err := req.Matches(redirected); err == nil {
		t.Error("changed recipient matched the request")
	}
	forged := tx.Copy()
	forged.TxIn[0].SignatureScript[10] ^= 1
	if err := req.Matches(forged); err != nil {
		t.Errorf("signature bytes are not part of the request: %v", err)
	}
	if err := req.VerifySignatures(forged); err == nil {
		t.Error("damaged signature verified")
	}
	wrongAmount := tx.Copy()
	wrongAmount.TxIn[0].ValueIn--
	if err := req.VerifySignatures(wrongAmount); err == nil {
		t.Error("changed committed amount verified")
	}
	if _, err := ParseSignedTx(append(append([]byte(nil), raw...), 0)); err == nil {
		t.Error("trailing byte accepted")
	}
	if _, err := ParseSignedTx([]byte(ur.Encode(URBalance, raw))); err == nil {
		t.Error("code of another type accepted")
	}
}

func TestBalanceText(t *testing.T) {
	_, payload, err := ur.Decode(strings.TrimSpace(string(read(t, "balance.ur"))))
	if err != nil {
		t.Fatal(err)
	}
	scanned, err := ParseBalance(payload)
	if err != nil {
		t.Fatal(err)
	}
	if scanned.Atoms != 1234560000 || scanned.Fiat != 95.11 || scanned.Via != "dcrpulse" ||
		hex.EncodeToString(scanned.AccountFP[:]) != deviceFP {
		t.Fatalf("unexpected balance %+v", scanned)
	}

	asOf := time.Now().UTC().Format("2006-01-02 15:04")
	b := &Balance{Network: Mainnet, AccountFP: scanned.AccountFP, Atoms: 1, Fiat: 0.5, Via: "test", AsOf: asOf}
	text, err := b.Text()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(text), "dcr=0.00000001\n") || !strings.Contains(string(text), "fiat=0.50\ncurrency=USD\n") {
		t.Fatalf("unexpected text %q", text)
	}
	back, err := ParseBalance(text)
	if err != nil || back.Atoms != 1 || back.AsOf != asOf || *back.AccountFP != *b.AccountFP {
		t.Fatalf("round trip gave %+v, %v", back, err)
	}
	noFiat := &Balance{Network: Mainnet, Atoms: 5}
	text, _ = noFiat.Text()
	if strings.Contains(string(text), "fiat") || strings.Contains(string(text), "account_fp") {
		t.Fatalf("empty fields written: %q", text)
	}
	if back.NextIndex != nil || strings.Contains(string(text), "next_index") {
		t.Fatalf("a next index appeared that was not set: %q", text)
	}
	for name, bad := range map[string]*Balance{
		"negative":   {Network: Mainnet, Atoms: -1},
		"over":       {Network: Mainnet, Atoms: dcrutil.MaxAmount + 1},
		"network":    {Network: "simnet"},
		"via":        {Network: Mainnet, Via: strings.Repeat("x", 21)},
		"line break": {Network: Mainnet, AsOf: "a\nb"},
		"currency":   {Network: Mainnet, Currency: "usd"},
	} {
		if _, err := bad.Text(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestBalanceNextIndex(t *testing.T) {
	plain := &Balance{Network: Mainnet, Atoms: 5, Via: "test"}
	without, err := plain.Text()
	if err != nil {
		t.Fatal(err)
	}
	for _, idx := range []uint32{0, 3, hardened - 1} {
		b := *plain
		b.NextIndex = &idx
		text, err := b.Text()
		if err != nil {
			t.Fatalf("index %d: %v", idx, err)
		}
		// The line comes last, so a balance without it is the same bytes as
		// before.
		if want := string(without) + fmt.Sprintf("next_index=%d\n", idx); string(text) != want {
			t.Fatalf("index %d: text %q", idx, text)
		}
		back, err := ParseBalance(text)
		if err != nil || back.NextIndex == nil || *back.NextIndex != idx {
			t.Fatalf("index %d: read back %+v (%v)", idx, back, err)
		}
	}
	over := uint32(hardened)
	if _, err := (&Balance{Network: Mainnet, NextIndex: &over}).Text(); err == nil {
		t.Error("a hardened index was written")
	}
	if b, err := ParseBalance([]byte("dcr=1\nnext_index=\n")); err != nil || b.NextIndex != nil {
		t.Errorf("empty index: %+v (%v)", b, err)
	}
	if b, err := ParseBalance([]byte("dcr=1\n NEXT_INDEX = 12 \n")); err != nil || b.NextIndex == nil || *b.NextIndex != 12 {
		t.Errorf("spaced index: %+v (%v)", b, err)
	}
	for _, bad := range []string{"2147483648", "4294967296", "-1", "+1", "1.5", "abc", "0x10"} {
		if _, err := ParseBalance([]byte("dcr=1\nnext_index=" + bad + "\n")); err == nil {
			t.Errorf("index %q was accepted", bad)
		}
	}
}

func TestMessageRequestAndSignature(t *testing.T) {
	fp := [4]byte{0x6e, 0xbc, 0x83, 0x32}
	req := &MessageRequest{Network: Mainnet, Account: 0, Branch: 0, Index: 3, AccountFP: &fp, Message: "hello"}
	enc, err := req.Encode()
	if err != nil {
		t.Fatal(err)
	}
	// array(7): version, network, account, branch, index, fingerprint, message
	want := "87" + "01" + "67" + hex.EncodeToString([]byte(Mainnet)) + "00" + "00" + "03" + "44" + deviceFP + "65" + hex.EncodeToString([]byte("hello"))
	if hex.EncodeToString(enc) != want {
		t.Fatalf("request bytes\n got %x\nwant %s", enc, want)
	}
	req.AccountFP, req.ExpectedAddress = nil, deviceAddress
	enc, err = req.Encode()
	if err != nil || enc[0] != 0x88 || !bytes.Contains(enc, []byte{0x03, 0xf6, 0x65}) || !bytes.HasSuffix(enc, []byte(deviceAddress)) {
		t.Fatalf("request without fingerprint: %x (%v)", enc, err)
	}
	if _, err := (&MessageRequest{Network: Mainnet, Branch: 2, Message: "x"}).Encode(); err == nil {
		t.Error("unknown branch accepted")
	}

	// A signature as the device makes it: compact, over the Decred message digest.
	priv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	addr, err := stdaddr.NewAddressPubKeyHashEcdsaSecp256k1V0(dcrutil.Hash160(priv.PubKey().SerializeCompressed()), chaincfg.MainNetParams())
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	_ = wire.WriteVarString(&buf, 0, messageMagic)
	_ = wire.WriteVarString(&buf, 0, "hello")
	sig := ecdsa.SignCompact(priv, chainhash.HashB(buf.Bytes()), true)

	answer := "85" + "01" + "67" + hex.EncodeToString([]byte(Mainnet)) + "78" + hex.EncodeToString([]byte{byte(len(addr.String()))}) +
		hex.EncodeToString([]byte(addr.String())) + "5841" + hex.EncodeToString(sig) + "44" + deviceFP
	raw, _ := hex.DecodeString(answer)
	got, err := DecodeMessageSignature(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.Address != addr.String() || got.AccountFP != fp || len(got.Base64()) != 88 {
		t.Fatalf("unexpected signature %+v", got)
	}
	if err := got.Verify("hello"); err != nil {
		t.Fatal(err)
	}
	if err := got.Verify("hello!"); err == nil {
		t.Error("signature verified for another message")
	}
	if _, err := DecodeMessageSignature(append(raw, 0)); err == nil {
		t.Error("trailing byte accepted")
	}
}

// The request and its bytes are those of the cbor_layout_pins_v3_encoding test
// in dcr-rs v0.6.3 (tests/airgap_review.rs, ISC, The dcr-rs developers).
// The device signs a message of at most 4096 bytes of valid text, and with an
// expected address only for one of its network.
func TestMessageRequestKeepsToWhatTheDeviceSigns(t *testing.T) {
	testnet, err := stdaddr.NewAddressPubKeyHashEcdsaSecp256k1V0(make([]byte, 20), chaincfg.TestNet3Params())
	if err != nil {
		t.Fatal(err)
	}
	longest := strings.Repeat("a", MaxMessageSize)
	if MaxMessageSize != 4096 {
		t.Fatalf("message limit %d", MaxMessageSize)
	}
	enc, err := (&MessageRequest{Network: Mainnet, Message: longest, ExpectedAddress: deviceAddress}).Encode()
	if err != nil || len(enc) > MaxMessageRequestSize {
		t.Fatalf("the longest message: %d bytes (%v)", len(enc), err)
	}
	if _, err := (&MessageRequest{Network: Testnet3, Message: "x", ExpectedAddress: testnet.String()}).Encode(); err != nil {
		t.Fatalf("testnet address on testnet: %v", err)
	}
	for name, bad := range map[string]*MessageRequest{
		"one byte too long":       {Network: Mainnet, Message: longest + "a"},
		"empty":                   {Network: Mainnet},
		"not valid text":          {Network: Mainnet, Message: "ok\xff"},
		"address of another net":  {Network: Mainnet, Message: "x", ExpectedAddress: testnet.String()},
		"mainnet address on test": {Network: Testnet3, Message: "x", ExpectedAddress: deviceAddress},
		"not an address":          {Network: Mainnet, Message: "x", ExpectedAddress: "DsExample"},
		"hardened account":        {Network: Mainnet, Message: "x", Account: hardened},
		"hardened index":          {Network: Mainnet, Message: "x", Index: hardened},
		"unknown network":         {Network: "simnet", Message: "x"},
	} {
		if _, err := bad.Encode(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The bound is dcrd's first hardened index.
	if hardened != 1<<31 {
		t.Fatalf("hardened start %d", hardened)
	}
	if _, err := (&MessageRequest{Network: Mainnet, Message: "x", Account: hardened - 1, Index: hardened - 1}).Encode(); err != nil {
		t.Fatalf("the largest path: %v", err)
	}
}

func TestSignRequestMatchesDcrRsLayoutVector(t *testing.T) {
	const golden = "87030100001a00067932818958200707070707070707070707070707" +
		"07070707070707070707070707070707070701001affffffff1a075b" +
		"cd1500054676a914aa88ac44deadbeef81861a05f5e100004676a914" +
		"bb88acf50107"
	req := SignRequest{
		TxVersion: 1,
		Expiry:    424242,
		Inputs: []Input{{
			PrevIndex:    1,
			Sequence:     0xffffffff,
			ValueIn:      123456789,
			Index:        5,
			PrevScript:   []byte{0x76, 0xa9, 0x14, 0xaa, 0x88, 0xac},
			PrevTxPrefix: []byte{0xde, 0xad, 0xbe, 0xef},
		}},
		Outputs: []Output{{
			Value:    100000000,
			PkScript: []byte{0x76, 0xa9, 0x14, 0xbb, 0x88, 0xac},
			Change:   &Path{Branch: 1, Index: 7},
		}},
	}
	for i := range req.Inputs[0].PrevHash {
		req.Inputs[0].PrevHash[i] = 7
	}
	if got := hex.EncodeToString(req.Encode()); got != golden {
		t.Fatalf("encoding differs:\n got %s\nwant %s", got, golden)
	}
	raw, err := hex.DecodeString(golden)
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeSignRequest(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back, &req) {
		t.Fatalf("decoded request differs: %+v", back)
	}
}

func TestMessageSignatureFromDevice(t *testing.T) {
	const message = "dcrairgap simulator check"
	fp := [4]byte{0x6e, 0xbc, 0x83, 0x32}
	req := &MessageRequest{Network: Mainnet, Index: 3, AccountFP: &fp, Message: message}
	enc, err := req.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(enc, read(t, "message.dcrmsg")) {
		t.Fatal("request differs from the one the device signed")
	}

	file := read(t, "message-signed.dcrmsg")
	urType, payload, err := ur.Decode(strings.TrimSpace(string(read(t, "message-signature.ur"))))
	if err != nil || urType != URSignature {
		t.Fatalf("type %q, err %v", urType, err)
	}
	if !bytes.Equal(payload, file) {
		t.Fatal("the scanned code and the file differ")
	}
	sig, err := ParseMessageSignature(file)
	if err != nil {
		t.Fatal(err)
	}
	scanned, err := ParseMessageSignature(read(t, "message-signature.ur"))
	if err != nil || !reflect.DeepEqual(scanned, sig) {
		t.Fatalf("scanned code reads as %+v (%v)", scanned, err)
	}
	// The same answer under another type is not what the device sends.
	if _, err := ParseMessageSignature([]byte(ur.Encode(URSignedTx, file))); err == nil {
		t.Error("a code of another type was read as a signature")
	}
	if sig.Network != Mainnet || sig.AccountFP != fp || sig.Address != "DsWVD9Ra5bV5aoBF4LB7uQCBAg3GYs1jS69" {
		t.Fatalf("unexpected answer %+v", sig)
	}
	if err := sig.Verify(message); err != nil {
		t.Fatal(err)
	}
	if err := sig.Verify(message + "."); err == nil {
		t.Error("signature verified for another message")
	}
	sig.Address = "DsUWgKzqpXH9n2MtjJDo8GpaytcyYuWEa2k"
	if err := sig.Verify(message); err == nil {
		t.Error("signature verified for another address")
	}
}

// The capture holds the device's whole loop: both parts and two repair frames.
func TestSignedSeriesWithRepairFrames(t *testing.T) {
	req, err := DecodeSignRequest(read(t, "send.dcrtx"))
	if err != nil {
		t.Fatal(err)
	}
	frames := read(t, "send-signed-frames.txt")
	if n := len(strings.Fields(string(frames))); n != 4 {
		t.Fatalf("%d frames in the capture, want 4", n)
	}
	tx, err := ParseSignedTx(frames)
	if err != nil {
		t.Fatal(err)
	}
	if err := req.Matches(tx); err != nil {
		t.Fatal(err)
	}
	if err := req.VerifySignatures(tx); err != nil {
		t.Fatal(err)
	}
	if err := deviceRequest(t).Matches(tx); err == nil {
		t.Error("transaction matched another request")
	}
}

func TestNetworkName(t *testing.T) {
	for name, params := range map[string]*chaincfg.Params{Mainnet: chaincfg.MainNetParams(), Testnet3: chaincfg.TestNet3Params()} {
		got, err := NetworkName(params)
		if err != nil || got != name {
			t.Errorf("%s: got %q (%v)", name, got, err)
		}
		back, err := Params(got)
		if err != nil || back.Net != params.Net {
			t.Errorf("%s does not map back to its parameters", got)
		}
	}
	if _, err := NetworkName(chaincfg.SimNetParams()); err == nil {
		t.Error("simnet got a device network name")
	}
}
