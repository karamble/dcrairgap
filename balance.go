// Copyright (c) 2015-2026 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package dcrairgap

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/decred/dcrd/dcrutil/v4"
)

const (
	balanceVersion = 1
	maxBalanceSize = 2048
	maxViaSize     = 20
	maxAsOfSize    = 28
	maxCurrency    = 8
)

// Balance is what a host sends for the device's balance card. The device only
// displays it.
type Balance struct {
	Network   string
	AccountFP *[4]byte
	Atoms     int64
	// Fiat is the value of the balance in Currency; zero leaves it out.
	Fiat     float64
	Currency string
	// Via names the sender and AsOf the moment, both shown as given.
	Via  string
	AsOf string
	// NextIndex, when set, is the index of the next receive address the host
	// will hand out for the account. A device app that reads it shows that
	// address next; one that does not ignores the line.
	NextIndex *uint32
}

func plainText(s string, max int) bool {
	if len(s) > max {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '=' {
			return false
		}
	}
	return true
}

// Text returns the balance as the key=value lines the device reads from
// balance.dcr or from a UR:DCR-BALANCE code.
func (b *Balance) Text() ([]byte, error) {
	if _, err := Params(b.Network); err != nil {
		return nil, err
	}
	if b.Atoms < 0 || b.Atoms > dcrutil.MaxAmount {
		return nil, errors.New("balance out of range")
	}
	if math.IsNaN(b.Fiat) || math.IsInf(b.Fiat, 0) || b.Fiat < 0 || b.Fiat >= 1e12 {
		return nil, errors.New("fiat value out of range")
	}
	currency := b.Currency
	if currency == "" {
		currency = "USD"
	}
	if len(currency) > maxCurrency || strings.ContainsFunc(currency, func(r rune) bool { return r < 'A' || r > 'Z' }) {
		return nil, errors.New("currency must be upper case letters")
	}
	if !plainText(b.Via, maxViaSize) || !plainText(b.AsOf, maxAsOfSize) {
		return nil, errors.New("via or asof too long or not plain text")
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "version=%d\nnetwork=%s\n", balanceVersion, b.Network)
	if b.AccountFP != nil {
		fmt.Fprintf(&sb, "account_fp=%s\n", hex.EncodeToString(b.AccountFP[:]))
	}
	fmt.Fprintf(&sb, "dcr=%s\n", strconv.FormatFloat(dcrutil.Amount(b.Atoms).ToCoin(), 'f', 8, 64))
	if b.Fiat > 0 {
		fmt.Fprintf(&sb, "fiat=%s\ncurrency=%s\n", strconv.FormatFloat(b.Fiat, 'f', 2, 64), currency)
	}
	if b.Via != "" {
		fmt.Fprintf(&sb, "via=%s\n", b.Via)
	}
	if b.AsOf != "" {
		fmt.Fprintf(&sb, "asof=%s\n", b.AsOf)
	}
	if b.NextIndex != nil {
		if *b.NextIndex >= hardened {
			return nil, errors.New("next address index out of range")
		}
		fmt.Fprintf(&sb, "next_index=%d\n", *b.NextIndex)
	}
	if sb.Len() > maxBalanceSize {
		return nil, errors.New("balance text too large")
	}
	return []byte(sb.String()), nil
}

// ParseBalance reads balance text as the device does.
func ParseBalance(text []byte) (*Balance, error) {
	if len(text) > maxBalanceSize {
		return nil, errors.New("balance text too large")
	}
	b := &Balance{Currency: "USD"}
	var dcr string
	for _, line := range strings.Split(string(text), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "dcr":
			dcr = v
		case "fiat", "usd":
			b.Fiat, _ = strconv.ParseFloat(v, 64)
		case "currency":
			b.Currency = strings.ToUpper(v)
		case "via":
			b.Via = v
		case "asof":
			b.AsOf = v
		case "network":
			b.Network = v
		case "account_fp":
			if fp, err := hex.DecodeString(v); err == nil && len(fp) == 4 {
				b.AccountFP = (*[4]byte)(fp)
			}
		case "next_index":
			if v == "" {
				continue
			}
			n, err := strconv.ParseUint(v, 10, 32)
			if err != nil || n >= hardened {
				return nil, errors.New("balance text has an invalid next_index")
			}
			idx := uint32(n)
			b.NextIndex = &idx
		}
	}
	coins, err := strconv.ParseFloat(dcr, 64)
	if err != nil {
		return nil, errors.New("balance text has no dcr amount")
	}
	amt, err := dcrutil.NewAmount(coins)
	if err != nil || amt < 0 || amt > dcrutil.MaxAmount {
		return nil, errors.New("balance out of range")
	}
	b.Atoms = int64(amt)
	return b, nil
}
