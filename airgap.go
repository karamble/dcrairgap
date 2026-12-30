// Copyright (c) 2015-2026 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

// Package dcrairgap implements the host side of the air-gapped exchange with
// the Decred app for the Foundation Passport Prime: account pairing, sign
// requests, signed transactions, balance display and message signing, as
// files and as UR codes. The formats are those of dcr-rs airgap format 3 and
// of passport-decred. The package holds no keys and talks to no wallet.
package dcrairgap

import (
	"errors"

	"github.com/decred/dcrd/chaincfg/v3"
	"github.com/decred/dcrd/hdkeychain/v3"
)

// UR types of the exchange.
const (
	URAccount     = "dcr-account"
	URAccounts    = "dcr-accounts"
	URSignRequest = "dcr-sign-request"
	URSignedTx    = "dcr-signed-tx"
	URSignMessage = "dcr-sign-message"
	URSignature   = "dcr-signature"
	URBalance     = "dcr-balance"
)

// File names of the exchange. The device writes its answer beside a request as
// <stem>-signed<ext>.
const (
	ExtAccount  = ".dcracct"
	ExtTx       = ".dcrtx"
	ExtMessage  = ".dcrmsg"
	BalanceFile = "balance.dcr"
)

// Network names as the device writes them.
const (
	Mainnet  = "mainnet"
	Testnet3 = "testnet3"
)

// hardened is the first hardened child index.
const hardened = hdkeychain.HardenedKeyStart

// Params returns the chain parameters of a network name.
func Params(network string) (*chaincfg.Params, error) {
	switch network {
	case Mainnet:
		return chaincfg.MainNetParams(), nil
	case Testnet3, "testnet":
		return chaincfg.TestNet3Params(), nil
	}
	return nil, errors.New("unsupported network " + network)
}

// NetworkName returns the name the device uses for chain parameters.
func NetworkName(params *chaincfg.Params) (string, error) {
	switch params.Net {
	case chaincfg.MainNetParams().Net:
		return Mainnet, nil
	case chaincfg.TestNet3Params().Net:
		return Testnet3, nil
	}
	return "", errors.New("unsupported network " + params.Name)
}
