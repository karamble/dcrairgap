# dcrairgap

Go package for the host side of the air-gapped exchange with a Decred signing
device: the Decred app on a Foundation Passport Prime, and the Decred firmware
for the Keystone 3 Pro. A wallet on a networked machine prepares what the
device needs, the device signs offline, and the answer travels back as a file
or as QR codes. The package holds no keys and talks to no wallet.

The formats are those of [dcr-rs](https://github.com/jzbz/dcr-rs) airgap
format 3, of [passport-decred](https://github.com/jzbz/passport-decred) and of
the `decred` branch of
[keystone3-firmware](https://github.com/jzbz/keystone3-firmware).

## What it covers

| Exchange | Direction | File | UR type |
|---|---|---|---|
| Account pairing | device to host | `*.dcracct` | `dcr-account` |
| Sign request | host to device | `*.dcrtx` | `dcr-sign-request` |
| Signed transaction | device to host | `*-signed.dcrtx` | `dcr-signed-tx` |
| Balance display | host to device | `balance.dcr` | `dcr-balance` |
| Message request | host to device | `*.dcrmsg` | `dcr-sign-message` |
| Message signature | device to host | `*-signed.dcrmsg` | `dcr-signature` |

Package `ur` turns a payload into one UR code or a series of parts for an
animated QR code, and collects scanned frames back into the payload. The
device shows a long answer as an endless stream: each part once, then frames
that mix several parts. `ur.Decoder` completes from any sufficient set of
them, so a frame the camera missed does not matter. The mixing follows
BCR-2020-005. The code that selects and resolves the mixed frames lives in
`internal/fountain`; it is adapted from the public domain implementation of
seedhammer.com and checked against the standard's vectors and against frames
recorded off the device. The decoder bounds the size of a series and the
number of frames it keeps.

The module depends on the dcrd modules and, for reading CBOR, on
`fxamacker/cbor`.

A message signing request carries a message of at most 4096 bytes of text,
the most the device signs. `MessageRequest.Encode` writes one and
`DecodeMessageRequest` reads one back, accepting what the device accepts.

## Devices

`Device` names the device an exchange is held with. `ParsePairing` tells it
from what the device exports, and `SignRequest.Payload` and
`MessageRequest.Payload` write the code that device reads. Answers of either
device are read by the same functions.

| | Passport Prime | Keystone 3 Pro |
|---|---|---|
| Pairing | `dcr-account`, one account, or a `.dcracct` file | `dcr-accounts`, accounts 0 to 4 of mainnet and testnet in one code |
| Code payload | the bytes themselves | the bytes in a CBOR map `{1: bytes}` |
| Sign request | dcr-rs format 3 | the same |
| Message request | its own layout, may name the expected address | the dcr-rs layout, the signature comes back alone |
| Balance display, files | yes | no |
| Largest request | 64 inputs, 64 outputs | 32 inputs, 32 outputs, 4 data outputs, 16 KiB |
| Largest message | 4096 bytes | 2048 bytes |

## Use

```go
// Pair: read what the device exported.
accounts, err := dcrairgap.ParseAccounts(input)

// Ask for a signature. The wallet supplies the coins, their funding
// transactions and the path of the change address.
req := &dcrairgap.SignRequest{
	TxVersion: 1,
	Account:   accounts[0].Index,
	AccountFP: &accounts[0].Fingerprint,
	Network:   &network, // optional, see below
	Inputs:    inputs,
	Outputs:   outputs,
}
if err := req.Validate(); err != nil {
	// The device would refuse it for this reason.
}
file := req.Encode()
codes := ur.EncodeParts(dcrairgap.URSignRequest, file, ur.MaxFragment)

// Take the answer, a file or the scanned codes. VerifySignatures also makes
// sure it is the transaction that was asked for, byte for byte.
tx, err := dcrairgap.ParseSignedTx(answer)
if err == nil {
	err = req.VerifySignatures(tx)
}
```

`Validate` applies the rules of the device: at most 64 inputs and 64 outputs,
regular tree only, script version 0, a path on every change output and on no
other, no coin spent twice, no amount on a data output, and a fee that is at
most 100000 atoms or at most 5% of the inputs.

A balance can carry `NextIndex`, the index of the next receive address the
host will hand out for the account (the `next_index` line of the balance text).
A device app that reads it moves its Receive screen to that address; one that
does not ignores the line.

A request that sets `Network` (`dcrairgap.WireNetworkOf(params)`) is refused
by the device while it is switched to another network. Without it the request
is the eight fields of dcr-rs airgap format 3.

## Command line tool

```
go install github.com/karamble/dcrairgap/cmd/dcrairgap@latest

dcrairgap decode account.dcracct
dcrairgap request -o send.dcrtx spec.json
dcrairgap ur -type dcr-sign-request send.dcrtx
dcrairgap check send.dcrtx send-signed.dcrtx
```

`decode` also takes scanned UR codes, one per line. Run `dcrairgap` without
arguments for the full list of commands.

## Keys and recovery

The device derives its Decred keys from a seed that belongs to the app, not
from the BIP39 words of the Passport backup. The accounts cannot be restored by
typing those words into another Decred wallet; recovery goes through the
Passport and its app.

## Tests

`testdata` holds files and codes made by the device app in Foundation's KeyOS
simulator; see `testdata/README.md`.

## License

ISC, see `LICENSE`.
