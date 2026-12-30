# Test data

Made on 2026-12-27 with `passport-decred` (commit 8ed4460, dcr-rs 0.6.3) running
in Foundation's KeyOS SDK 1.1.0 simulator. The account belongs to the simulator's
default seed; nothing here is secret.

| File | Made by | What |
|---|---|---|
| `account.ur` | device | pairing code `UR:DCR-ACCOUNT` of account 0 |
| `account.dcracct` | device | the same account as a file |
| `request.dcrtx` | dcr-rs 0.6.3 | format 3 sign request spending a made-up 1 DCR output |
| `signed.dcrtx` | device | the transaction the device signed for it |
| `signed-frames.txt` | device | two captured frames of its `UR:DCR-SIGNED-TX` series |
| `request-part1.ur`, `request-part2.ur` | host | the request as a two-part series the device scanned |
| `balance.ur` | host | a `UR:DCR-BALANCE` the device scanned and showed |
| `send.dcrtx` | host | a sign request built with `cmd/dcrairgap` |
| `send-signed-frames.txt` | device | the whole `UR:DCR-SIGNED-TX` loop it showed for `send.dcrtx`, two parts and two repair frames, repair frames first |
| `net.dcrtx` | host | a sign request that names its network, built with `cmd/dcrairgap` |
| `net-signed.dcrtx` | device | the transaction the hardened app (passport-decred `f3d5e96`) signed for it |
| `net-signed-stream.txt` | device | five frames of the endless `UR:DCR-SIGNED-TX` stream it showed for it, all numbered above the part count |
| `message.dcrmsg` | host | a request to sign "dcrairgap simulator check" with address 0/3 |
| `message-expected.dcrmsg` | host | a request to sign "dcrpulse drill" with address 0/0, naming the address it expects; the device signed it |
| `message-signed.dcrmsg` | device | its answer to `message.dcrmsg` as a file |
| `message-signature.ur` | device | the same answer scanned from its `UR:DCR-SIGNATURE` code |

## Keystone

Made on 2026-12-30 with the simulator build of `jzbz/keystone3-firmware`, branch
`decred` (commit 55e518c, dcr-rs 0.7.0). The accounts belong to a seed made in
the simulator for this purpose; nothing here is secret.

| File | Made by | What |
|---|---|---|
| `keystone-accounts.ur` | device | frames of its `UR:DCR-ACCOUNTS` pairing series, eight parts |
| `keystone-request.json` | host | the spec `cmd/dcrairgap request` built the request from |
| `keystone-request.dcrtx` | host | a sign request spending a made-up 1 DCR output of account 0, built with `cmd/dcrairgap` |
| `keystone-request.ur` | host | the same request as the two-part `UR:DCR-SIGN-REQUEST` series the device scanned and accepted |
| `keystone-signed.ur` | device | frames of the `UR:DCR-SIGNED-TX` series it showed for it |
| `keystone-message.ur` | host | a `UR:DCR-SIGN-MESSAGE` asking address 0/0 to sign "dcrpulse keystone check"; the device signed it |
| `keystone-signature.ur` | device | its `UR:DCR-SIGNATURE` answer |
