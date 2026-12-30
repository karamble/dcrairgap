// Copyright (c) 2015-2026 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package dcrairgap

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/decred/dcrd/txscript/v4"
	"github.com/decred/dcrd/wire"

	"github.com/karamble/dcrairgap/ur"
)

const maxSignedTxSize = 512 << 10

func deserializeTx(b []byte) (*wire.MsgTx, bool) {
	var tx wire.MsgTx
	rd := bytes.NewReader(b)
	if err := tx.Deserialize(rd); err != nil || rd.Len() != 0 || tx.SerType != wire.TxSerializeFull {
		return nil, false
	}
	if len(tx.TxIn) == 0 || len(tx.TxOut) == 0 {
		return nil, false
	}
	return &tx, true
}

// ParseSignedTx reads what the device returns for a sign request: the bytes
// of a <stem>-signed.dcrtx file, the scanned parts of a UR:DCR-SIGNED-TX code
// separated by white space, or the transaction as hex.
func ParseSignedTx(data []byte) (*wire.MsgTx, error) {
	if len(data) == 0 || len(data) > maxSignedTxSize {
		return nil, errors.New("signed transaction is empty or too large")
	}
	if tx, ok := deserializeTx(data); ok {
		return tx, nil
	}
	text := strings.TrimSpace(string(data))
	if len(text) > 3 && strings.EqualFold(text[:3], "ur:") {
		urType, payload, err := ur.Decode(strings.Fields(text)...)
		if err != nil {
			return nil, err
		}
		if urType != URSignedTx {
			return nil, fmt.Errorf("code is %q, not a signed transaction", urType)
		}
		if tx, ok := deserializeTx(payload); ok {
			return tx, nil
		}
		if inner, ok := unwrapBytes(payload); ok {
			if tx, ok := deserializeTx(inner); ok {
				return tx, nil
			}
		}
		return nil, errors.New("code holds no signed transaction")
	}
	if raw, err := hex.DecodeString(text); err == nil {
		if tx, ok := deserializeTx(raw); ok {
			return tx, nil
		}
	}
	return nil, errors.New("not a signed transaction")
}

// Matches reports whether a signed transaction is the one the request asked
// for: the same version, inputs, outputs, lock time and expiry, byte for byte.
func (r *SignRequest) Matches(tx *wire.MsgTx) error {
	want, err := r.UnsignedTx().BytesPrefix()
	if err != nil {
		return err
	}
	got, err := tx.BytesPrefix()
	if err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return errors.New("signed transaction differs from the request")
	}
	return nil
}

// VerifySignatures runs every input of a signed transaction against the
// script and amount the request declared for it.
func (r *SignRequest) VerifySignatures(tx *wire.MsgTx) error {
	if err := r.Matches(tx); err != nil {
		return err
	}
	const flags = txscript.ScriptVerifyCleanStack | txscript.ScriptVerifySigPushOnly
	for i := range r.Inputs {
		in := &r.Inputs[i]
		if tx.TxIn[i].ValueIn != in.ValueIn {
			return fmt.Errorf("input %d: committed amount differs from the request", i)
		}
		vm, err := txscript.NewEngine(in.PrevScript, tx, i, flags, 0, nil)
		if err != nil {
			return fmt.Errorf("input %d: %w", i, err)
		}
		if err := vm.Execute(); err != nil {
			return fmt.Errorf("input %d: signature does not verify: %w", i, err)
		}
	}
	return nil
}
