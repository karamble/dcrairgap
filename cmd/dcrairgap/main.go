// Copyright (c) 2015-2026 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

// Command dcrairgap reads and writes the files and UR codes exchanged with
// the Decred app on a Foundation Passport Prime.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"strings"

	"github.com/decred/dcrd/txscript/v4/stdaddr"
	"github.com/decred/dcrd/wire"

	"github.com/karamble/dcrairgap"
	"github.com/karamble/dcrairgap/ur"
)

const usage = `usage: dcrairgap <command> [flags] [file]

  decode [file]                    describe a file or scanned UR codes as JSON
  ur -type <type> [file]           print a file as UR code(s), one per line
  request [-device d] [spec.json]  write a sign request built from a JSON spec
  check <request> <signed>         check a signed transaction against its request
  balance -atoms <n> [flags]       write the balance text for the device
  message -m <text> [flags]        write a message signing request (-device d)
  verify -m <text> [signature]     check a message signature from the device

Input comes from the file or from standard input; -o names an output file.
-device is passport (default) or keystone and selects the payload of the
code that device reads.
`

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "dcrairgap:", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	out := fs.String("o", "", "output file")
	input := func() ([]byte, error) {
		if fs.NArg() > 0 && fs.Arg(0) != "-" {
			return os.ReadFile(fs.Arg(0))
		}
		return io.ReadAll(stdin)
	}
	write := func(b []byte) error {
		if *out != "" {
			return os.WriteFile(*out, b, 0o644)
		}
		_, err := stdout.Write(b)
		return err
	}
	writeJSON := func(v any) error {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		return write(append(b, '\n'))
	}

	switch args[0] {
	case "decode":
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		data, err := input()
		if err != nil {
			return err
		}
		v, err := describe(data)
		if err != nil {
			return err
		}
		return writeJSON(v)

	case "ur":
		urType := fs.String("type", "", "UR type, such as dcr-sign-request")
		fragment := fs.Int("fragment", ur.MaxFragment, "bytes per part")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *urType == "" || *fragment < 1 {
			return errors.New("ur needs -type and a positive -fragment")
		}
		data, err := input()
		if err != nil {
			return err
		}
		parts := ur.EncodeParts(*urType, data, *fragment)
		return write([]byte(strings.Join(parts, "\n") + "\n"))

	case "request":
		deviceName := fs.String("device", "passport", "signing device")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		device, err := dcrairgap.ParseDevice(*deviceName)
		if err != nil {
			return err
		}
		data, err := input()
		if err != nil {
			return err
		}
		req, err := buildRequest(data)
		if err != nil {
			return err
		}
		payload, err := req.Payload(device)
		if err != nil {
			return err
		}
		return write(payload)

	case "check":
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 2 {
			return errors.New("check needs a request and a signed transaction")
		}
		reqBytes, err := os.ReadFile(fs.Arg(0))
		if err != nil {
			return err
		}
		signed, err := os.ReadFile(fs.Arg(1))
		if err != nil {
			return err
		}
		req, err := decodeRequest(reqBytes)
		if err != nil {
			return err
		}
		tx, err := dcrairgap.ParseSignedTx(signed)
		if err != nil {
			return err
		}
		if err := req.VerifySignatures(tx); err != nil {
			return err
		}
		return write([]byte(tx.TxHash().String() + "\n"))

	case "balance":
		b := dcrairgap.Balance{}
		fs.StringVar(&b.Network, "network", dcrairgap.Mainnet, "network")
		fs.Int64Var(&b.Atoms, "atoms", 0, "balance in atoms")
		fs.Float64Var(&b.Fiat, "fiat", 0, "value in the currency")
		fs.StringVar(&b.Currency, "currency", "", "currency code")
		fs.StringVar(&b.Via, "via", "", "sender shown on the device")
		fs.StringVar(&b.AsOf, "asof", "", "moment shown on the device")
		fp := fs.String("fp", "", "account fingerprint, hex")
		next := fs.Int64("next-index", -1, "index of the next receive address, left out when negative")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		var err error
		if b.AccountFP, err = fingerprint(*fp); err != nil {
			return err
		}
		if *next >= 0 {
			if *next > math.MaxUint32 {
				return errors.New("next address index out of range")
			}
			idx := uint32(*next)
			b.NextIndex = &idx
		}
		text, err := b.Text()
		if err != nil {
			return err
		}
		return write(text)

	case "message":
		m := dcrairgap.MessageRequest{}
		var account, branch, index uint
		fs.StringVar(&m.Network, "network", dcrairgap.Mainnet, "network")
		fs.UintVar(&account, "account", 0, "account")
		fs.UintVar(&branch, "branch", 0, "branch")
		fs.UintVar(&index, "index", 0, "address index")
		fs.StringVar(&m.Message, "m", "", "message")
		fs.StringVar(&m.ExpectedAddress, "address", "", "address the device must sign with")
		fp := fs.String("fp", "", "account fingerprint, hex")
		deviceName := fs.String("device", "passport", "signing device")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		device, err := dcrairgap.ParseDevice(*deviceName)
		if err != nil {
			return err
		}
		if account > 1<<31 || branch > 1<<31 || index > 1<<31 {
			return errors.New("path out of range")
		}
		m.Account, m.Branch, m.Index = uint32(account), uint32(branch), uint32(index)
		if m.AccountFP, err = fingerprint(*fp); err != nil {
			return err
		}
		b, err := m.Payload(device)
		if err != nil {
			return err
		}
		return write(b)

	case "verify":
		message := fs.String("m", "", "message")
		address := fs.String("address", "", "address asked to sign, for a signature that names none")
		network := fs.String("network", dcrairgap.Mainnet, "network of that address")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		data, err := input()
		if err != nil {
			return err
		}
		sig, err := dcrairgap.ParseMessageSignature(data)
		if err != nil {
			return err
		}
		sig.Bind(*network, *address)
		if err := sig.Verify(*message); err != nil {
			return err
		}
		return write([]byte(sig.Address + "\n" + sig.Base64() + "\n"))
	}
	return errors.New(usage)
}

func fingerprint(s string) (*[4]byte, error) {
	if s == "" {
		return nil, nil
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 4 {
		return nil, errors.New("fingerprint must be 8 hex characters")
	}
	return (*[4]byte)(b), nil
}

// unwrap returns the payload of UR codes, or the data itself when it holds
// none.
func unwrap(data []byte) (urType string, payload []byte, err error) {
	text := strings.TrimSpace(string(data))
	if len(text) < 3 || !strings.EqualFold(text[:3], "ur:") {
		return "", data, nil
	}
	return ur.Decode(strings.Fields(text)...)
}

func decodeRequest(data []byte) (*dcrairgap.SignRequest, error) {
	_, payload, err := unwrap(data)
	if err != nil {
		return nil, err
	}
	return dcrairgap.DecodeSignRequest(payload)
}

type txView struct {
	Hash    string    `json:"hash"`
	Hex     string    `json:"hex"`
	Inputs  []string  `json:"inputs"`
	Outputs []outView `json:"outputs"`
}

type outView struct {
	Value    int64  `json:"value"`
	PkScript string `json:"pkScript"`
	Change   string `json:"change,omitempty"`
}

func viewTx(tx *wire.MsgTx) txView {
	b, _ := tx.Bytes()
	v := txView{Hash: tx.TxHash().String(), Hex: hex.EncodeToString(b)}
	for _, in := range tx.TxIn {
		v.Inputs = append(v.Inputs, in.PreviousOutPoint.String())
	}
	for _, out := range tx.TxOut {
		v.Outputs = append(v.Outputs, outView{Value: out.Value, PkScript: hex.EncodeToString(out.PkScript)})
	}
	return v
}

// describe names what data is and returns its contents for printing.
func describe(data []byte) (any, error) {
	type result struct {
		Kind   string `json:"kind"`
		Device string `json:"device,omitempty"`
		Data   any    `json:"data"`
	}
	urType, payload, err := unwrap(data)
	if err != nil {
		return nil, err
	}
	// A Keystone carries its bytes in a map; what is described is the bytes.
	device := dcrairgap.DevicePassport
	switch urType {
	case dcrairgap.URSignRequest, dcrairgap.URSignMessage, dcrairgap.URSignature:
		if inner, ok := dcrairgap.UnwrapPayload(payload); ok {
			payload, device = inner, dcrairgap.DeviceKeystone
		}
	}
	named := ""
	if device == dcrairgap.DeviceKeystone {
		named = device.String()
	}
	trimmed := bytes.TrimSpace(data)
	if urType == dcrairgap.URAccount || urType == dcrairgap.URAccounts || (urType == "" && (bytes.HasPrefix(trimmed, []byte("{")) || bytes.HasPrefix(trimmed, []byte("dpub")) || bytes.HasPrefix(trimmed, []byte("tpub")))) {
		pairing, err := dcrairgap.ParsePairing(data)
		if err != nil {
			return nil, err
		}
		accounts := pairing.Accounts
		views := make([]map[string]any, len(accounts))
		for i, a := range accounts {
			views[i] = map[string]any{"network": a.Network, "index": a.Index, "name": a.Name, "xpub": a.XPub,
				"fingerprint": hex.EncodeToString(a.Fingerprint[:]), "passphraseActive": a.PassphraseActive, "device": a.Device}
		}
		return result{"accounts", pairing.Device.String(), views}, nil
	}
	if urType == dcrairgap.URSignRequest || urType == "" {
		if req, err := dcrairgap.DecodeSignRequest(payload); err == nil {
			type requestView struct {
				Account   uint32 `json:"account"`
				AccountFP string `json:"accountFp,omitempty"`
				Network   string `json:"network,omitempty"`
				Fee       int64  `json:"fee"`
				Valid     string `json:"valid"`
				PrevTxs   string `json:"prevTxs"`
				Tx        txView `json:"tx"`
			}
			v := requestView{Account: req.Account, Fee: req.InputTotal() - req.OutputTotal(), Valid: "ok", PrevTxs: "ok", Tx: viewTx(req.UnsignedTx())}
			if req.AccountFP != nil {
				v.AccountFP = hex.EncodeToString(req.AccountFP[:])
			}
			if req.Network != nil {
				v.Network = map[dcrairgap.WireNetwork]string{
					dcrairgap.WireMainnet: dcrairgap.Mainnet, dcrairgap.WireTestnet3: dcrairgap.Testnet3}[*req.Network]
			}
			if err := req.ValidateFor(device); err != nil {
				v.Valid = err.Error()
			}
			if err := req.VerifyPrevTxs(); err != nil {
				v.PrevTxs = err.Error()
			}
			for i, out := range req.Outputs {
				if out.Change != nil {
					v.Tx.Outputs[i].Change = fmt.Sprintf("%d/%d", out.Change.Branch, out.Change.Index)
				}
			}
			return result{"sign request", named, v}, nil
		} else if urType != "" {
			return nil, err
		}
	}
	if urType == dcrairgap.URSignMessage || urType == "" {
		decode := dcrairgap.DecodeMessageRequest
		if device == dcrairgap.DeviceKeystone {
			decode = dcrairgap.DecodeKeystoneMessageRequest
		}
		if m, err := decode(payload); err == nil {
			v := map[string]any{"network": m.Network, "account": m.Account, "branch": m.Branch, "index": m.Index, "message": m.Message}
			if m.AccountFP != nil {
				v["accountFp"] = hex.EncodeToString(m.AccountFP[:])
			}
			if m.ExpectedAddress != "" {
				v["expectedAddress"] = m.ExpectedAddress
			}
			return result{"message request", named, v}, nil
		} else if urType != "" {
			return nil, err
		}
	}
	if urType == dcrairgap.URSignature && device == dcrairgap.DeviceKeystone {
		sig, err := dcrairgap.ParseMessageSignature(data)
		if err != nil {
			return nil, err
		}
		return result{"message signature", named, map[string]string{"signature": sig.Base64()}}, nil
	}
	if urType == dcrairgap.URSignature || urType == "" {
		if sig, err := dcrairgap.DecodeMessageSignature(payload); err == nil {
			return result{"message signature", "", map[string]string{
				"network":   sig.Network,
				"address":   sig.Address,
				"signature": sig.Base64(),
				"accountFp": hex.EncodeToString(sig.AccountFP[:]),
			}}, nil
		} else if urType != "" {
			return nil, err
		}
	}
	if urType == dcrairgap.URSignedTx || urType == "" {
		if tx, err := dcrairgap.ParseSignedTx(data); err == nil {
			wrapped := ""
			if _, ok := dcrairgap.UnwrapPayload(payload); ok && urType != "" {
				wrapped = dcrairgap.DeviceKeystone.String()
			}
			return result{"signed transaction", wrapped, viewTx(tx)}, nil
		} else if urType != "" {
			return nil, err
		}
	}
	if urType == dcrairgap.URBalance || urType == "" {
		if b, err := dcrairgap.ParseBalance(payload); err == nil {
			v := map[string]any{"network": b.Network, "atoms": b.Atoms, "fiat": b.Fiat, "currency": b.Currency, "via": b.Via, "asof": b.AsOf}
			if b.AccountFP != nil {
				v["accountFp"] = hex.EncodeToString(b.AccountFP[:])
			}
			if b.NextIndex != nil {
				v["nextIndex"] = *b.NextIndex
			}
			return result{"balance", "", v}, nil
		} else if urType != "" {
			return nil, err
		}
	}
	if urType != "" {
		return result{urType, "", hex.EncodeToString(payload)}, nil
	}
	return nil, errors.New("not a file or code of the exchange")
}

// requestSpec is the JSON the request command reads. Amounts and scripts of
// the inputs are taken from the funding transactions.
type requestSpec struct {
	Network   string `json:"network"`
	Account   uint32 `json:"account"`
	AccountFP string `json:"accountFp"`
	// NameNetwork writes the network into the request, for the device to
	// refuse it on another network.
	NameNetwork bool   `json:"nameNetwork"`
	LockTime    uint32 `json:"lockTime"`
	Expiry      uint32 `json:"expiry"`
	Inputs      []struct {
		PrevTx    string  `json:"prevTx"`
		PrevIndex uint32  `json:"prevIndex"`
		Sequence  *uint32 `json:"sequence"`
		Branch    uint32  `json:"branch"`
		Index     uint32  `json:"index"`
	} `json:"inputs"`
	Outputs []struct {
		Address  string          `json:"address"`
		PkScript string          `json:"pkScript"`
		Value    int64           `json:"value"`
		Change   *dcrairgap.Path `json:"change"`
	} `json:"outputs"`
}

func buildRequest(spec []byte) (*dcrairgap.SignRequest, error) {
	var s requestSpec
	dec := json.NewDecoder(bytes.NewReader(spec))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("request spec: %w", err)
	}
	if s.Network == "" {
		s.Network = dcrairgap.Mainnet
	}
	params, err := dcrairgap.Params(s.Network)
	if err != nil {
		return nil, err
	}
	req := &dcrairgap.SignRequest{TxVersion: wire.TxVersion, Account: s.Account, LockTime: s.LockTime, Expiry: s.Expiry}
	if req.AccountFP, err = fingerprint(s.AccountFP); err != nil {
		return nil, err
	}
	if s.NameNetwork {
		net, err := dcrairgap.WireNetworkOf(params)
		if err != nil {
			return nil, err
		}
		req.Network = &net
	}
	for i, in := range s.Inputs {
		raw, err := hex.DecodeString(in.PrevTx)
		if err != nil {
			return nil, fmt.Errorf("input %d: funding transaction is not hex", i)
		}
		var funding wire.MsgTx
		if err := funding.Deserialize(bytes.NewReader(raw)); err != nil {
			return nil, fmt.Errorf("input %d: %w", i, err)
		}
		if int(in.PrevIndex) >= len(funding.TxOut) {
			return nil, fmt.Errorf("input %d: the funding transaction has no output %d", i, in.PrevIndex)
		}
		prefix, err := funding.BytesPrefix()
		if err != nil {
			return nil, fmt.Errorf("input %d: %w", i, err)
		}
		spent := funding.TxOut[in.PrevIndex]
		sequence := wire.MaxTxInSequenceNum
		if in.Sequence != nil {
			sequence = *in.Sequence
		}
		req.Inputs = append(req.Inputs, dcrairgap.Input{
			PrevHash:     funding.TxHash(),
			PrevIndex:    in.PrevIndex,
			Tree:         wire.TxTreeRegular,
			Sequence:     sequence,
			ValueIn:      spent.Value,
			Branch:       in.Branch,
			Index:        in.Index,
			PrevScript:   spent.PkScript,
			PrevTxPrefix: prefix,
		})
	}
	for i, out := range s.Outputs {
		var script []byte
		switch {
		case out.Address != "" && out.PkScript == "":
			addr, err := stdaddr.DecodeAddress(out.Address, params)
			if err != nil {
				return nil, fmt.Errorf("output %d: %w", i, err)
			}
			var version uint16
			if version, script = addr.PaymentScript(); version != 0 {
				return nil, fmt.Errorf("output %d: unsupported script version", i)
			}
		case out.PkScript != "" && out.Address == "":
			if script, err = hex.DecodeString(out.PkScript); err != nil {
				return nil, fmt.Errorf("output %d: script is not hex", i)
			}
		default:
			return nil, fmt.Errorf("output %d: needs an address or a script", i)
		}
		req.Outputs = append(req.Outputs, dcrairgap.Output{Value: out.Value, PkScript: script, Change: out.Change})
	}
	if err := req.Validate(); err != nil {
		return nil, err
	}
	if err := req.VerifyPrevTxs(); err != nil {
		return nil, err
	}
	return req, nil
}
