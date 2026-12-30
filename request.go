// Copyright (c) 2015-2026 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package dcrairgap

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/decred/dcrd/chaincfg/chainhash"
	"github.com/decred/dcrd/chaincfg/v3"
	"github.com/decred/dcrd/dcrutil/v4"
	"github.com/decred/dcrd/txscript/v4"
	"github.com/decred/dcrd/wire"

	"github.com/karamble/dcrairgap/internal/cbor"
)

// Limits of a sign request, as dcr-rs airgap format 3 and the device enforce
// them.
const (
	FormatVersion = 3
	MaxInputs     = 1000
	MaxOutputs    = 1000
	// DeviceMaxInputs and DeviceMaxOutputs are what the Passport app signs,
	// below what the format allows.
	DeviceMaxInputs  = 64
	DeviceMaxOutputs = 64
	// MaxRequestSize is the largest request the device reads.
	MaxRequestSize = 256 << 10
	// FeeAlwaysAllowed is the fee in atoms accepted whatever its share.
	FeeAlwaysAllowed = 100000
	// MaxFeeDivisor refuses a larger fee above one part in it of the inputs.
	MaxFeeDivisor = 20

	maxDecodeSize = 512 << 10
	maxScriptSize = 16 << 10
	branchExt     = 0
	branchInt     = 1
)

// Input is one output to spend, with what only the wallet knows about it.
type Input struct {
	PrevHash   chainhash.Hash
	PrevIndex  uint32
	Tree       int8
	Sequence   uint32
	ValueIn    int64
	Branch     uint32
	Index      uint32
	PrevScript []byte
	// PrevTxPrefix is the funding transaction serialized without witness. The
	// device hashes it to check the amount and script it is asked to sign for.
	PrevTxPrefix []byte
}

// Path is the branch and index of an address below the account.
type Path struct {
	Branch uint32
	Index  uint32
}

// Output is one output to create. A change output carries its Path, which the
// device derives to confirm the output pays its own keys.
type Output struct {
	Value    int64
	Version  uint16
	PkScript []byte
	Change   *Path
}

// SignRequest is a transaction for the device to sign.
type SignRequest struct {
	TxVersion uint16
	Account   uint32
	LockTime  uint32
	Expiry    uint32
	Inputs    []Input
	Outputs   []Output
	AccountFP *[4]byte
	// Network, when set, has the device refuse the request while it is
	// switched to another network.
	Network *WireNetwork
}

// WireNetwork is the number a sign request names its network by.
type WireNetwork uint8

// Networks the device signs for.
const (
	WireMainnet  WireNetwork = 0
	WireTestnet3 WireNetwork = 1
)

// WireNetworkOf returns the number of chain parameters in a sign request.
func WireNetworkOf(params *chaincfg.Params) (WireNetwork, error) {
	switch params.Net {
	case chaincfg.MainNetParams().Net:
		return WireMainnet, nil
	case chaincfg.TestNet3Params().Net:
		return WireTestnet3, nil
	}
	return 0, errors.New("unsupported network " + params.Name)
}

// Encode returns the request as the device reads it from a .dcrtx file or a
// UR:DCR-SIGN-REQUEST code.
func (r *SignRequest) Encode() []byte {
	var w cbor.Writer
	switch {
	case r.Network != nil:
		w.Array(9)
	case r.AccountFP != nil:
		w.Array(8)
	default:
		w.Array(7)
	}
	w.Uint(FormatVersion)
	w.Uint(uint64(r.TxVersion))
	w.Uint(uint64(r.Account))
	w.Uint(uint64(r.LockTime))
	w.Uint(uint64(r.Expiry))
	w.Array(len(r.Inputs))
	for i := range r.Inputs {
		in := &r.Inputs[i]
		w.Array(9)
		w.ByteString(in.PrevHash[:])
		w.Uint(uint64(in.PrevIndex))
		w.Uint(uint64(uint8(in.Tree)))
		w.Uint(uint64(in.Sequence))
		w.Int(in.ValueIn)
		w.Uint(uint64(in.Branch))
		w.Uint(uint64(in.Index))
		w.ByteString(in.PrevScript)
		w.ByteString(in.PrevTxPrefix)
	}
	w.Array(len(r.Outputs))
	for i := range r.Outputs {
		out := &r.Outputs[i]
		if out.Change != nil {
			w.Array(6)
		} else {
			w.Array(4)
		}
		w.Int(out.Value)
		w.Uint(uint64(out.Version))
		w.ByteString(out.PkScript)
		w.Bool(out.Change != nil)
		if out.Change != nil {
			w.Uint(uint64(out.Change.Branch))
			w.Uint(uint64(out.Change.Index))
		}
	}
	if r.AccountFP != nil {
		w.ByteString(r.AccountFP[:])
	} else if r.Network != nil {
		w.Null()
	}
	if r.Network != nil {
		w.Uint(uint64(*r.Network))
	}
	return w.Bytes()
}

func uint32Field(r *cbor.Reader) (uint32, error) {
	v, err := r.Uint()
	if err != nil {
		return 0, err
	}
	if v > 0xffffffff {
		return 0, errors.New("value out of range")
	}
	return uint32(v), nil
}

// DecodeSignRequest reads an encoded request. Only format 3 is accepted.
func DecodeSignRequest(data []byte) (*SignRequest, error) {
	if len(data) > maxDecodeSize {
		return nil, errors.New("sign request too large")
	}
	fail := func(err error) (*SignRequest, error) { return nil, fmt.Errorf("sign request: %w", err) }
	r := cbor.NewReader(data)
	n, err := r.Array()
	if err != nil {
		return fail(err)
	}
	if n < 7 {
		return fail(errors.New("too few fields"))
	}
	if n > 9 {
		return fail(errors.New("too many fields"))
	}
	version, err := r.Uint()
	if err != nil {
		return fail(err)
	}
	if version != FormatVersion {
		return fail(fmt.Errorf("unsupported format version %d", version))
	}
	req := &SignRequest{}
	txVersion, err := r.Uint()
	if err != nil || txVersion > 0xffff {
		return fail(errors.New("malformed transaction version"))
	}
	req.TxVersion = uint16(txVersion)
	if req.Account, err = uint32Field(r); err != nil {
		return fail(err)
	}
	if req.LockTime, err = uint32Field(r); err != nil {
		return fail(err)
	}
	if req.Expiry, err = uint32Field(r); err != nil {
		return fail(err)
	}
	nIn, err := r.Array()
	if err != nil || nIn > MaxInputs {
		return fail(errors.New("malformed or too many inputs"))
	}
	req.Inputs = make([]Input, nIn)
	for i := range req.Inputs {
		if err := decodeInput(r, &req.Inputs[i]); err != nil {
			return fail(fmt.Errorf("input %d: %w", i, err))
		}
	}
	nOut, err := r.Array()
	if err != nil || nOut > MaxOutputs {
		return fail(errors.New("malformed or too many outputs"))
	}
	req.Outputs = make([]Output, nOut)
	for i := range req.Outputs {
		if err := decodeOutput(r, &req.Outputs[i]); err != nil {
			return fail(fmt.Errorf("output %d: %w", i, err))
		}
	}
	if n > 7 && !r.Null() {
		fp, err := r.ByteString(4)
		if err != nil || len(fp) != 4 {
			return fail(errors.New("malformed account fingerprint"))
		}
		req.AccountFP = (*[4]byte)(fp)
	}
	if n > 8 && !r.Null() {
		net, err := r.Uint()
		if err != nil || net > uint64(WireTestnet3) {
			return fail(errors.New("unsupported network"))
		}
		req.Network = new(WireNetwork)
		*req.Network = WireNetwork(net)
	}
	if !r.Done() {
		return fail(errors.New("trailing bytes"))
	}
	return req, nil
}

func decodeInput(r *cbor.Reader, in *Input) error {
	n, err := r.Array()
	if err != nil {
		return err
	}
	if n < 8 {
		return errors.New("too few fields")
	}
	hash, err := r.ByteString(chainhash.HashSize)
	if err != nil || len(hash) != chainhash.HashSize {
		return errors.New("malformed previous hash")
	}
	copy(in.PrevHash[:], hash)
	if in.PrevIndex, err = uint32Field(r); err != nil {
		return err
	}
	tree, err := r.Uint()
	if err != nil || tree > 0xff {
		return errors.New("malformed tree")
	}
	in.Tree = int8(tree)
	if in.Sequence, err = uint32Field(r); err != nil {
		return err
	}
	if in.ValueIn, err = r.Int(); err != nil {
		return err
	}
	if in.Branch, err = uint32Field(r); err != nil {
		return err
	}
	if in.Index, err = uint32Field(r); err != nil {
		return err
	}
	if in.PrevScript, err = r.ByteString(maxScriptSize); err != nil {
		return err
	}
	if n > 8 && !r.Null() {
		if in.PrevTxPrefix, err = r.ByteString(maxDecodeSize); err != nil {
			return err
		}
	}
	return r.SkipRest(n, 9)
}

func decodeOutput(r *cbor.Reader, out *Output) error {
	n, err := r.Array()
	if err != nil {
		return err
	}
	if n < 4 {
		return errors.New("too few fields")
	}
	if out.Value, err = r.Int(); err != nil {
		return err
	}
	version, err := r.Uint()
	if err != nil || version > 0xffff {
		return errors.New("malformed script version")
	}
	out.Version = uint16(version)
	if out.PkScript, err = r.ByteString(maxScriptSize); err != nil {
		return err
	}
	isChange, err := r.Bool()
	if err != nil {
		return err
	}
	var path [2]*uint32
	for i := 0; i < 2 && n > 4+i; i++ {
		if r.Null() {
			continue
		}
		v, err := uint32Field(r)
		if err != nil {
			return err
		}
		path[i] = &v
	}
	if (path[0] == nil) != (path[1] == nil) {
		return errors.New("branch and index must both be present or both absent")
	}
	if isChange != (path[0] != nil) {
		return errors.New("change output must carry its derivation path")
	}
	if isChange {
		out.Change = &Path{Branch: *path[0], Index: *path[1]}
	}
	return r.SkipRest(n, 6)
}

// InputTotal returns the sum of the input amounts.
func (r *SignRequest) InputTotal() int64 {
	var t int64
	for i := range r.Inputs {
		t += r.Inputs[i].ValueIn
	}
	return t
}

// OutputTotal returns the sum of the output amounts.
func (r *SignRequest) OutputTotal() int64 {
	var t int64
	for i := range r.Outputs {
		t += r.Outputs[i].Value
	}
	return t
}

func knownBranch(b uint32) bool { return b == branchExt || b == branchInt }

// Validate reports the first reason a Passport would refuse the request. It
// needs no keys.
func (r *SignRequest) Validate() error { return r.ValidateFor(DevicePassport) }

// ValidateFor reports the first reason the device would refuse the request.
func (r *SignRequest) ValidateFor(d Device) error {
	if !d.known() {
		return errors.New("unknown signing device")
	}
	limits := d.Limits()
	if len(r.Inputs) == 0 || len(r.Outputs) == 0 {
		return errors.New("transaction has no inputs or outputs")
	}
	if len(r.Inputs) > limits.Inputs {
		return fmt.Errorf("transaction has %d inputs, the device signs at most %d", len(r.Inputs), limits.Inputs)
	}
	if len(r.Outputs) > limits.Outputs {
		return fmt.Errorf("transaction has %d outputs, the device signs at most %d", len(r.Outputs), limits.Outputs)
	}
	if r.Network != nil && *r.Network > WireTestnet3 {
		return errors.New("unsupported network")
	}
	if r.TxVersion != 1 {
		return errors.New("unsupported transaction version")
	}
	if r.Account >= hardened {
		return errors.New("hardened account number")
	}
	var inTotal, outTotal int64
	var opReturns int
	seen := make(map[wire.OutPoint]bool, len(r.Inputs))
	for i := range r.Inputs {
		in := &r.Inputs[i]
		switch {
		case in.ValueIn <= 0:
			return errors.New("non-positive input amount")
		case in.ValueIn > dcrutil.MaxAmount:
			return errors.New("input amount exceeds max supply")
		case !knownBranch(in.Branch):
			return errors.New("unknown derivation branch")
		case in.Index >= hardened:
			return errors.New("hardened address index")
		case in.Tree != wire.TxTreeRegular:
			return errors.New("only regular-tree outputs can be spent")
		case len(in.PrevTxPrefix) == 0:
			return errors.New("input without its funding transaction")
		}
		op := wire.OutPoint{Hash: in.PrevHash, Index: in.PrevIndex, Tree: in.Tree}
		if seen[op] {
			return errors.New("same coin listed twice")
		}
		seen[op] = true
		inTotal += in.ValueIn
		if inTotal > dcrutil.MaxAmount {
			return errors.New("input total exceeds max supply")
		}
	}
	for i := range r.Outputs {
		out := &r.Outputs[i]
		switch {
		case out.Value < 0:
			return errors.New("negative output amount")
		case out.Value > dcrutil.MaxAmount:
			return errors.New("output amount exceeds max supply")
		case out.Version != 0:
			return errors.New("unsupported output script version")
		case out.Value > 0 && len(out.PkScript) > 0 && out.PkScript[0] == txscript.OP_RETURN:
			return errors.New("data output carries an amount that would be burned")
		case out.Change != nil && !knownBranch(out.Change.Branch):
			return errors.New("unknown output derivation branch")
		case out.Change != nil && out.Change.Index >= hardened:
			return errors.New("hardened output address index")
		}
		if len(out.PkScript) > 0 && out.PkScript[0] == txscript.OP_RETURN {
			opReturns++
		}
		outTotal += out.Value
		if outTotal > dcrutil.MaxAmount {
			return errors.New("output total exceeds max supply")
		}
	}
	if inTotal < outTotal {
		return errors.New("outputs exceed inputs")
	}
	if fee := inTotal - outTotal; fee > FeeAlwaysAllowed && fee*MaxFeeDivisor > inTotal {
		return errors.New("fee is implausibly large")
	}
	if err := r.VerifyPrevTxs(); err != nil {
		return err
	}
	if limits.OpReturns > 0 && opReturns > limits.OpReturns {
		return fmt.Errorf("transaction has %d data outputs, the device signs at most %d", opReturns, limits.OpReturns)
	}
	if len(r.Encode()) > limits.RequestSize {
		return errors.New("sign request too large for the device")
	}
	return nil
}

// Payload returns the request as the payload of a UR:DCR-SIGN-REQUEST code
// for the device.
func (r *SignRequest) Payload(d Device) ([]byte, error) {
	if err := r.ValidateFor(d); err != nil {
		return nil, err
	}
	if d == DeviceKeystone {
		return wrapBytes(r.Encode()), nil
	}
	return r.Encode(), nil
}

// VerifyPrevTxs checks every input's amount and script against the funding
// transaction supplied with it.
func (r *SignRequest) VerifyPrevTxs() error {
	for i := range r.Inputs {
		in := &r.Inputs[i]
		var funding wire.MsgTx
		rd := bytes.NewReader(in.PrevTxPrefix)
		if err := funding.Deserialize(rd); err != nil || rd.Len() != 0 || funding.SerType != wire.TxSerializeNoWitness {
			return fmt.Errorf("input %d: unparseable funding transaction", i)
		}
		if chainhash.HashH(in.PrevTxPrefix) != in.PrevHash {
			return fmt.Errorf("input %d: funding transaction does not hash to the declared output", i)
		}
		if int(in.PrevIndex) >= len(funding.TxOut) {
			return fmt.Errorf("input %d: output index past the end of the funding transaction", i)
		}
		out := funding.TxOut[in.PrevIndex]
		if out.Value != in.ValueIn {
			return fmt.Errorf("input %d: amount does not match the funding output", i)
		}
		if !bytes.Equal(out.PkScript, in.PrevScript) {
			return fmt.Errorf("input %d: script does not match the funding output", i)
		}
	}
	return nil
}

// UnsignedTx returns the transaction the request describes, without
// signatures.
func (r *SignRequest) UnsignedTx() *wire.MsgTx {
	tx := wire.NewMsgTx()
	tx.Version = r.TxVersion
	tx.LockTime = r.LockTime
	tx.Expiry = r.Expiry
	for i := range r.Inputs {
		in := &r.Inputs[i]
		txIn := wire.NewTxIn(wire.NewOutPoint(&in.PrevHash, in.PrevIndex, in.Tree), in.ValueIn, nil)
		txIn.Sequence = in.Sequence
		tx.AddTxIn(txIn)
	}
	for i := range r.Outputs {
		out := &r.Outputs[i]
		tx.AddTxOut(wire.NewTxOut(out.Value, append([]byte(nil), out.PkScript...)))
		tx.TxOut[i].Version = out.Version
	}
	return tx
}
