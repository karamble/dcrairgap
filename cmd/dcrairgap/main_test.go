// Copyright (c) 2015-2026 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/karamble/dcrairgap"
	"github.com/karamble/dcrairgap/ur"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func runTool(t *testing.T, stdin []byte, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := run(args, bytes.NewReader(stdin), &out)
	return out.String(), err
}

func TestDecodeNamesEveryFixture(t *testing.T) {
	parts := string(fixture(t, "request-part1.ur")) + "\n" + string(fixture(t, "request-part2.ur"))
	tests := []struct {
		input []byte
		kind  string
	}{
		{fixture(t, "account.ur"), "accounts"},
		{fixture(t, "account.dcracct"), "accounts"},
		{fixture(t, "request.dcrtx"), "sign request"},
		{[]byte(parts), "sign request"},
		{fixture(t, "signed.dcrtx"), "signed transaction"},
		{fixture(t, "balance.ur"), "balance"},
		{fixture(t, "message.dcrmsg"), "message request"},
		{fixture(t, "message-expected.dcrmsg"), "message request"},
		{fixture(t, "message-signed.dcrmsg"), "message signature"},
		{fixture(t, "message-signature.ur"), "message signature"},
		{fixture(t, "keystone-accounts.ur"), "accounts"},
	}
	for _, tc := range tests {
		out, err := runTool(t, tc.input, "decode")
		if err != nil {
			t.Fatalf("%s: %v", tc.kind, err)
		}
		var got struct{ Kind string }
		if err := json.Unmarshal([]byte(out), &got); err != nil || got.Kind != tc.kind {
			t.Errorf("got kind %q (%v), want %q", got.Kind, err, tc.kind)
		}
	}
	if _, err := runTool(t, []byte("not an exchange file"), "decode"); err == nil {
		t.Error("other text was described")
	}
}

func TestRequestFromSpecMatchesDcrRsBytes(t *testing.T) {
	want := fixture(t, "request.dcrtx")
	req, err := dcrairgap.DecodeSignRequest(want)
	if err != nil {
		t.Fatal(err)
	}
	type in struct {
		PrevTx    string `json:"prevTx"`
		PrevIndex uint32 `json:"prevIndex"`
		Branch    uint32 `json:"branch"`
		Index     uint32 `json:"index"`
	}
	type out struct {
		PkScript string          `json:"pkScript"`
		Value    int64           `json:"value"`
		Change   *dcrairgap.Path `json:"change,omitempty"`
	}
	spec := struct {
		AccountFP string `json:"accountFp"`
		Inputs    []in   `json:"inputs"`
		Outputs   []out  `json:"outputs"`
	}{AccountFP: hex.EncodeToString(req.AccountFP[:])}
	for _, i := range req.Inputs {
		spec.Inputs = append(spec.Inputs, in{hex.EncodeToString(i.PrevTxPrefix), i.PrevIndex, i.Branch, i.Index})
	}
	for _, o := range req.Outputs {
		spec.Outputs = append(spec.Outputs, out{hex.EncodeToString(o.PkScript), o.Value, o.Change})
	}
	specJSON, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	got, err := runTool(t, specJSON, "request")
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("request built from the spec differs from the fixture:\n got %x\nwant %x", got, want)
	}

	named := strings.Replace(string(specJSON), "{", `{"nameNetwork":true,`, 1)
	got, err = runTool(t, []byte(named), "request")
	if err != nil {
		t.Fatal(err)
	}
	if got != "\x89"+string(want[1:])+"\x00" {
		t.Fatalf("request naming its network: unexpected bytes %x", got)
	}
	view, err := runTool(t, []byte(got), "decode")
	if err != nil || !strings.Contains(view, `"network": "mainnet"`) {
		t.Fatalf("decode does not show the network: %v\n%s", err, view)
	}
	if view, _ := runTool(t, want, "decode"); strings.Contains(view, `"network"`) {
		t.Fatalf("decode shows a network the request does not name:\n%s", view)
	}

	spec.Inputs[0].PrevIndex = 9
	bad, _ := json.Marshal(spec)
	if _, err := runTool(t, bad, "request"); err == nil {
		t.Error("an output the funding transaction does not have was accepted")
	}
	extra := strings.Replace(string(specJSON), "{", `{"fee":1,`, 1)
	if _, err := runTool(t, []byte(extra), "request"); err == nil {
		t.Error("an unknown spec field was accepted")
	}
}

func TestCheckSignedTransaction(t *testing.T) {
	dir := filepath.Join("..", "..", "testdata")
	out, err := runTool(t, nil, "check", filepath.Join(dir, "request.dcrtx"), filepath.Join(dir, "signed.dcrtx"))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := dcrairgap.ParseSignedTx(fixture(t, "signed.dcrtx"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out) != tx.TxHash().String() {
		t.Fatalf("printed %q", out)
	}

	tx.TxOut[0].Value++
	changed, err := tx.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "changed.dcrtx")
	if err := os.WriteFile(other, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runTool(t, nil, "check", filepath.Join(dir, "request.dcrtx"), other); err == nil {
		t.Error("a transaction with a changed output passed the check")
	}
	// Signed by the device for another request that spends the same coin.
	if _, err := runTool(t, nil, "check", filepath.Join(dir, "request.dcrtx"), filepath.Join(dir, "send-signed-frames.txt")); err == nil {
		t.Error("the transaction of another request passed the check")
	}
	if _, err := runTool(t, nil, "check", filepath.Join(dir, "send.dcrtx"), filepath.Join(dir, "send-signed-frames.txt")); err != nil {
		t.Errorf("scanned frames of the right request: %v", err)
	}

	tx.TxOut[0].Value--
	script := tx.TxIn[0].SignatureScript
	script[len(script)/4] ^= 1
	damaged, err := tx.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other, damaged, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runTool(t, nil, "check", filepath.Join(dir, "request.dcrtx"), other); err == nil {
		t.Error("a transaction with a damaged signature passed the check")
	}
}

func TestURAndOutputFile(t *testing.T) {
	out, err := runTool(t, fixture(t, "request.dcrtx"), "ur", "-type", dcrairgap.URSignRequest)
	if err != nil {
		t.Fatal(err)
	}
	want := string(fixture(t, "request-part1.ur")) + "\n" + string(fixture(t, "request-part2.ur")) + "\n"
	if out != want {
		t.Fatalf("parts differ from the ones the device scanned:\n%s", out)
	}

	file := filepath.Join(t.TempDir(), "balance.dcr")
	if _, err := runTool(t, nil, "balance", "-o", file, "-atoms", "1234560000", "-fp", "6ebc8332", "-via", "test"); err != nil {
		t.Fatal(err)
	}
	text, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	b, err := dcrairgap.ParseBalance(text)
	if err != nil || b.Atoms != 1234560000 || b.AccountFP == nil || b.Via != "test" {
		t.Fatalf("balance file reads back as %+v (%v)", b, err)
	}
	if b.NextIndex != nil || strings.Contains(string(text), "next_index") {
		t.Fatalf("a next index was written without the flag: %q", text)
	}
	if _, err := runTool(t, nil, "balance", "-atoms", "1", "-fp", "6ebc"); err == nil {
		t.Error("a short fingerprint was accepted")
	}

	out, err = runTool(t, nil, "balance", "-atoms", "5", "-fp", "6ebc8332", "-next-index", "0")
	if err != nil || !strings.HasSuffix(out, "next_index=0\n") {
		t.Fatalf("next index 0: %q (%v)", out, err)
	}
	out, err = runTool(t, nil, "balance", "-atoms", "5", "-fp", "6ebc8332", "-next-index", "7")
	if err != nil {
		t.Fatal(err)
	}
	view, err := runTool(t, []byte(out), "decode")
	if err != nil || !strings.Contains(view, `"nextIndex": 7`) {
		t.Fatalf("decode does not show the next index: %v\n%s", err, view)
	}
	for _, bad := range []string{"2147483648", "4294967296"} {
		if _, err := runTool(t, nil, "balance", "-atoms", "5", "-next-index", bad); err == nil {
			t.Errorf("next index %s was accepted", bad)
		}
	}
}

func TestDecodeShowsAMessageRequest(t *testing.T) {
	out, err := runTool(t, fixture(t, "message-expected.dcrmsg"), "decode")
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Kind string
		Data struct {
			Network, Message, AccountFp, ExpectedAddress string
			Account, Branch, Index                       uint32
		}
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	d := got.Data
	if got.Kind != "message request" || d.Network != dcrairgap.Mainnet || d.Message != "dcrpulse drill" ||
		d.AccountFp != "6ebc8332" || d.ExpectedAddress != "DsUWgKzqpXH9n2MtjJDo8GpaytcyYuWEa2k" || d.Account != 0 || d.Branch != 0 || d.Index != 0 {
		t.Fatalf("unexpected view:\n%s", out)
	}

	// The tool's own request, as a file and as the code the device scans.
	req, err := runTool(t, nil, "message", "-m", "hello", "-index", "3", "-branch", "1")
	if err != nil {
		t.Fatal(err)
	}
	code, err := runTool(t, []byte(req), "ur", "-type", "dcr-sign-message")
	if err != nil {
		t.Fatal(err)
	}
	for name, in := range map[string]string{"file": req, "code": code} {
		view, err := runTool(t, []byte(in), "decode")
		if err != nil || !strings.Contains(view, `"kind": "message request"`) || !strings.Contains(view, `"index": 3`) ||
			!strings.Contains(view, `"branch": 1`) || !strings.Contains(view, `"message": "hello"`) {
			t.Fatalf("%s: %v\n%s", name, err, view)
		}
		if strings.Contains(view, "accountFp") || strings.Contains(view, "expectedAddress") {
			t.Fatalf("%s: fields shown that the request does not carry:\n%s", name, view)
		}
	}
	// A code that says it is a message request but is not one is an error.
	wrong, err := runTool(t, fixture(t, "message-signed.dcrmsg"), "ur", "-type", "dcr-sign-message")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runTool(t, []byte(wrong), "decode"); err == nil {
		t.Error("a signature under the request type was described")
	}
}

func TestMessageRequestMatchesModule(t *testing.T) {
	out, err := runTool(t, nil, "message", "-m", "hello", "-index", "3", "-fp", "6ebc8332")
	if err != nil {
		t.Fatal(err)
	}
	m := dcrairgap.MessageRequest{Network: dcrairgap.Mainnet, Index: 3, AccountFP: &[4]byte{0x6e, 0xbc, 0x83, 0x32}, Message: "hello"}
	want, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if out != string(want) {
		t.Fatalf("got %x, want %x", out, want)
	}
	if _, err := runTool(t, nil, "message", "-index", "3"); err == nil {
		t.Error("an empty message was accepted")
	}
	if _, err := runTool(t, nil, "nonsense"); err == nil {
		t.Error("an unknown command was accepted")
	}
}

func TestVerifyDeviceSignature(t *testing.T) {
	out, err := runTool(t, fixture(t, "message-signature.ur"), "verify", "-m", "dcrairgap simulator check")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out, "DsWVD9Ra5bV5aoBF4LB7uQCBAg3GYs1jS69\n") {
		t.Fatalf("printed %q", out)
	}
	if _, err := runTool(t, fixture(t, "message-signed.dcrmsg"), "verify", "-m", "another message"); err == nil {
		t.Error("signature verified for another message")
	}
	out, err = runTool(t, fixture(t, "message-signed.dcrmsg"), "decode")
	if err != nil || !strings.Contains(out, `"kind": "message signature"`) {
		t.Fatalf("decode gave %q (%v)", out, err)
	}
}

// scanned returns the payload of the codes in a fixture.
func scanned(t *testing.T, name string) string {
	t.Helper()
	_, payload, err := ur.Decode(strings.Fields(string(fixture(t, name)))...)
	if err != nil {
		t.Fatal(err)
	}
	return string(payload)
}

func TestDeviceFlagWritesWhatTheKeystoneAccepted(t *testing.T) {
	out, err := runTool(t, fixture(t, "keystone-request.json"), "request", "-device", "keystone")
	if err != nil {
		t.Fatal(err)
	}
	if out != scanned(t, "keystone-request.ur") {
		t.Errorf("request payload differs from the scanned series: %x", out)
	}
	plain, err := runTool(t, fixture(t, "keystone-request.json"), "request")
	if err != nil || plain != string(fixture(t, "keystone-request.dcrtx")) {
		t.Errorf("request without a device is not the bare request: %v", err)
	}
	out, err = runTool(t, nil, "message", "-device", "keystone", "-m", "dcrpulse keystone check", "-fp", "34038f53")
	if err != nil {
		t.Fatal(err)
	}
	if out != scanned(t, "keystone-message.ur") {
		t.Errorf("message payload differs from the scanned code: %x", out)
	}
	if _, err := runTool(t, nil, "message", "-device", "ledger", "-m", "m"); err == nil {
		t.Error("an unknown device was accepted")
	}
	if _, err := runTool(t, nil, "message", "-device", "keystone", "-m", "m", "-address", "DsWFQxDjiMVEanqnZgsg4P4KSbEQ7qSfXM8"); err == nil {
		t.Error("an expected address was accepted for the Keystone")
	}
}

func TestVerifyKeystoneSignature(t *testing.T) {
	const address = "DsWFQxDjiMVEanqnZgsg4P4KSbEQ7qSfXM8"
	out, err := runTool(t, fixture(t, "keystone-signature.ur"), "verify", "-m", "dcrpulse keystone check", "-address", address)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out, address+"\n") {
		t.Errorf("output %q", out)
	}
	if _, err := runTool(t, fixture(t, "keystone-signature.ur"), "verify", "-m", "another message", "-address", address); err == nil {
		t.Error("the signature verified another message")
	}
	if _, err := runTool(t, fixture(t, "keystone-signature.ur"), "verify", "-m", "dcrpulse keystone check"); err == nil {
		t.Error("the signature verified without an address")
	}
}

func TestDecodeDescribesKeystoneCodes(t *testing.T) {
	type view struct {
		Kind   string
		Device string
		Data   json.RawMessage
	}
	decode := func(name string) view {
		t.Helper()
		out, err := runTool(t, fixture(t, name), "decode")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var v view
		if err := json.Unmarshal([]byte(out), &v); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return v
	}
	for name, kind := range map[string]string{
		"keystone-accounts.ur":  "accounts",
		"keystone-request.ur":   "sign request",
		"keystone-signed.ur":    "signed transaction",
		"keystone-message.ur":   "message request",
		"keystone-signature.ur": "message signature",
	} {
		if v := decode(name); v.Kind != kind || v.Device != "keystone" {
			t.Errorf("%s: kind %q device %q", name, v.Kind, v.Device)
		}
	}
	// The Passport's codes stay without a device, its pairing names it.
	for name, device := range map[string]string{
		"account.ur": "passport", "request-part1.ur": "", "message-signature.ur": "", "send-signed-frames.txt": "",
	} {
		input := name
		if name == "request-part1.ur" {
			out, err := runTool(t, []byte(string(fixture(t, "request-part1.ur"))+"\n"+string(fixture(t, "request-part2.ur"))), "decode")
			if err != nil {
				t.Fatal(err)
			}
			var v view
			if err := json.Unmarshal([]byte(out), &v); err != nil || v.Device != device {
				t.Errorf("%s: device %q (%v)", input, v.Device, err)
			}
			continue
		}
		if v := decode(name); v.Device != device {
			t.Errorf("%s: device %q, want %q", name, v.Device, device)
		}
	}

	var req struct {
		Account   uint32
		AccountFp string
		Fee       int64
		Valid     string
		PrevTxs   string
	}
	if err := json.Unmarshal(decode("keystone-request.ur").Data, &req); err != nil {
		t.Fatal(err)
	}
	if req.AccountFp != "34038f53" || req.Fee != 10000 || req.Valid != "ok" || req.PrevTxs != "ok" {
		t.Errorf("sign request %+v", req)
	}
	var msg struct {
		Network, Message, AccountFp string
		Index                       uint32
	}
	if err := json.Unmarshal(decode("keystone-message.ur").Data, &msg); err != nil {
		t.Fatal(err)
	}
	if msg.Network != "mainnet" || msg.Message != "dcrpulse keystone check" || msg.AccountFp != "34038f53" {
		t.Errorf("message request %+v", msg)
	}
	var sig struct{ Signature string }
	if err := json.Unmarshal(decode("keystone-signature.ur").Data, &sig); err != nil || len(sig.Signature) != 88 {
		t.Errorf("signature %q (%v)", sig.Signature, err)
	}
}
