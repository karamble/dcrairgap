// Copyright (c) 2015-2026 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package dcrairgap

import (
	"bytes"
	"strings"
	"testing"

	"github.com/decred/dcrd/chaincfg/v3"
	"github.com/decred/dcrd/txscript/v4"
	"github.com/decred/dcrd/wire"
)

// wideRequest returns a valid request with the given numbers of inputs and
// outputs, each input funded by a transaction of its own.
func wideRequest(t *testing.T, inputs, outputs int) *SignRequest {
	t.Helper()
	base := deviceRequest(t)
	script := base.Inputs[0].PrevScript
	const each = 1_000_000
	req := &SignRequest{TxVersion: 1, AccountFP: base.AccountFP}
	for i := range inputs {
		funding := wire.NewMsgTx()
		funding.LockTime = uint32(i)
		funding.AddTxOut(wire.NewTxOut(each, script))
		prefix, err := funding.BytesPrefix()
		if err != nil {
			t.Fatal(err)
		}
		req.Inputs = append(req.Inputs, Input{PrevHash: funding.TxHash(), Sequence: wire.MaxTxInSequenceNum,
			ValueIn: each, Index: uint32(i), PrevScript: script, PrevTxPrefix: prefix})
	}
	total := int64(inputs)*each - 10000
	for i := range outputs {
		value := total / int64(outputs)
		if i == 0 {
			value += total % int64(outputs)
		}
		req.Outputs = append(req.Outputs, Output{Value: value, PkScript: base.Outputs[0].PkScript})
	}
	return req
}

func TestDeviceInputAndOutputLimits(t *testing.T) {
	if err := wideRequest(t, DeviceMaxInputs, DeviceMaxOutputs).Validate(); err != nil {
		t.Fatalf("request at both limits refused: %v", err)
	}
	err := wideRequest(t, DeviceMaxInputs+1, 2).Validate()
	if err == nil || !strings.Contains(err.Error(), "65 inputs") {
		t.Errorf("65 inputs: %v", err)
	}
	err = wideRequest(t, 2, DeviceMaxOutputs+1).Validate()
	if err == nil || !strings.Contains(err.Error(), "65 outputs") {
		t.Errorf("65 outputs: %v", err)
	}
	// The format itself still carries what the device no longer signs.
	wide := wideRequest(t, DeviceMaxInputs+1, 2)
	back, err := DecodeSignRequest(wide.Encode())
	if err != nil || len(back.Inputs) != DeviceMaxInputs+1 {
		t.Errorf("decode of 65 inputs: %v", err)
	}
}

func TestDataOutputWithAnAmountIsRefused(t *testing.T) {
	data := []byte{txscript.OP_RETURN, 4, 'm', 'e', 'm', 'o'}
	req := deviceRequest(t)
	req.Outputs = append(req.Outputs, Output{PkScript: data})
	if err := req.Validate(); err != nil {
		t.Fatalf("data output without an amount refused: %v", err)
	}
	req.Outputs[0].Value -= 5000
	req.Outputs[2].Value = 5000
	if err := req.Validate(); err == nil {
		t.Fatal("data output with an amount accepted")
	}
}

func TestNetworkField(t *testing.T) {
	plain := read(t, "request.dcrtx")
	for net, params := range map[WireNetwork]*chaincfg.Params{WireMainnet: chaincfg.MainNetParams(), WireTestnet3: chaincfg.TestNet3Params()} {
		got, err := WireNetworkOf(params)
		if err != nil || got != net {
			t.Fatalf("%s: network %d (%v)", params.Name, got, err)
		}
		req := deviceRequest(t)
		req.Network = &got
		enc := req.Encode()
		// Nine fields, the eight of the plain request and the network last.
		want := append(append([]byte{0x89}, plain[1:]...), byte(net))
		if !bytes.Equal(enc, want) {
			t.Fatalf("%s: unexpected bytes", params.Name)
		}
		back, err := DecodeSignRequest(enc)
		if err != nil || back.Network == nil || *back.Network != net || *back.AccountFP != *req.AccountFP {
			t.Fatalf("%s: round trip: %v", params.Name, err)
		}
		if err := back.Validate(); err != nil {
			t.Fatalf("%s: %v", params.Name, err)
		}
		// Without a fingerprint the eighth field is null.
		req.AccountFP = nil
		enc = req.Encode()
		if enc[0] != 0x89 || enc[len(enc)-2] != 0xf6 || enc[len(enc)-1] != byte(net) {
			t.Fatalf("%s: unexpected tail % x", params.Name, enc[len(enc)-2:])
		}
		back, err = DecodeSignRequest(enc)
		if err != nil || back.AccountFP != nil || back.Network == nil || *back.Network != net {
			t.Fatalf("%s: round trip without fingerprint: %v", params.Name, err)
		}
	}
	if _, err := WireNetworkOf(chaincfg.SimNetParams()); err == nil {
		t.Error("simnet got a network number")
	}

	nine := append(append([]byte{0x89}, plain[1:]...), 0xf6)
	if req, err := DecodeSignRequest(nine); err != nil || req.Network != nil {
		t.Errorf("null network: %v", err)
	}
	for name, in := range map[string][]byte{
		"simnet":          append(append([]byte{0x89}, plain[1:]...), 2),
		"network as text": append(append([]byte{0x89}, plain[1:]...), 0x61, 'm'),
		"ten fields":      append(append([]byte{0x8a}, plain[1:]...), 0, 0),
	} {
		if _, err := DecodeSignRequest(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	req := deviceRequest(t)
	unknown := WireNetwork(2)
	req.Network = &unknown
	if err := req.Validate(); err == nil {
		t.Error("unknown network number passed validation")
	}
	// A request that names no network is the bytes it always was.
	if req.Network = nil; !bytes.Equal(req.Encode(), plain) {
		t.Error("request without a network changed")
	}
}

// The hardened device app signed a request that names its network and showed
// the answer as a fountain stream.
func TestDeviceSignsRequestNamingItsNetwork(t *testing.T) {
	req, err := DecodeSignRequest(read(t, "net.dcrtx"))
	if err != nil || req.Network == nil || *req.Network != WireMainnet {
		t.Fatalf("request: %v", err)
	}
	for _, name := range []string{"net-signed.dcrtx", "net-signed-stream.txt"} {
		tx, err := ParseSignedTx(read(t, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := req.VerifySignatures(tx); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// padFunding returns in spending a funding transaction that carries a data
// output of pad besides the one it spends.
func padFunding(t *testing.T, in Input, pad []byte) Input {
	t.Helper()
	funding := wire.NewMsgTx()
	funding.LockTime = in.Index
	funding.AddTxOut(wire.NewTxOut(in.ValueIn, in.PrevScript))
	funding.AddTxOut(wire.NewTxOut(0, pad))
	prefix, err := funding.BytesPrefix()
	if err != nil {
		t.Fatal(err)
	}
	in.PrevHash, in.PrevTxPrefix = funding.TxHash(), prefix
	return in
}
