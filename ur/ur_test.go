// Copyright (c) 2015-2026 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package ur

import (
	"bytes"
	"fmt"
	"hash/crc32"
	"os"
	"strings"
	"testing"

	"github.com/karamble/dcrairgap/internal/cbor"
)

func read(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("../testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDecodeDeviceAccountCode(t *testing.T) {
	code := strings.TrimSpace(string(read(t, "account.ur")))
	typ, payload, err := Decode(code)
	if err != nil {
		t.Fatal(err)
	}
	if typ != "dcr-account" || len(payload) != 153 || payload[0] != 0x88 {
		t.Fatalf("type %q, %d bytes, first %#x", typ, len(payload), payload[0])
	}
	if got := Encode(typ, payload); got != code {
		t.Fatalf("re-encoded code differs from the device's")
	}
}

func TestDeviceSeriesReassembles(t *testing.T) {
	want := read(t, "signed.dcrtx")
	frames := strings.Fields(string(read(t, "signed-frames.txt")))
	// The capture holds part 2 and one repair frame numbered above the part
	// count. Part 2 alone leaves the series open; the repair frame closes it.
	var d Decoder
	if done, err := d.Receive(frames[0]); err != nil || done {
		t.Fatalf("part 2 alone: done %v, err %v", done, err)
	}
	if _, _, err := d.Result(); err == nil {
		t.Fatal("incomplete series returned a result")
	}
	if done, err := d.Receive(frames[1]); err != nil || !done {
		t.Fatalf("with the repair frame: done %v, err %v", done, err)
	}
	typ, got, err := d.Result()
	if err != nil || typ != "dcr-signed-tx" || !bytes.Equal(got, want) {
		t.Fatalf("type %q, equal %v, err %v", typ, bytes.Equal(got, want), err)
	}
	parts := EncodeParts("dcr-signed-tx", want, MaxFragment)
	if len(parts) != 2 {
		t.Fatalf("%d parts, want 2", len(parts))
	}
	if parts[1] != frames[0] {
		t.Fatal("our part 2 differs from the device's part 2")
	}
}

func TestEncodePartsMatchesScannedRequest(t *testing.T) {
	req := read(t, "request.dcrtx")
	parts := EncodeParts("dcr-sign-request", req, MaxFragment)
	for i, name := range []string{"request-part1.ur", "request-part2.ur"} {
		if parts[i] != strings.TrimSpace(string(read(t, name))) {
			t.Fatalf("part %d differs from the one the device scanned", i+1)
		}
	}
	typ, got, err := Decode(parts[1], parts[0])
	if err != nil || typ != "dcr-sign-request" || !bytes.Equal(got, req) {
		t.Fatalf("round trip: type %q, err %v", typ, err)
	}
}

func TestDecoderRefusesDamage(t *testing.T) {
	code := strings.TrimSpace(string(read(t, "account.ur")))
	// Swap one byteword for another valid one, so only the checksum can tell.
	word := "AE"
	if code[len(code)-10:len(code)-8] == word {
		word = "AD"
	}
	flipped := code[:len(code)-10] + word + code[len(code)-8:]
	if _, _, err := Decode(flipped); err == nil {
		t.Error("damaged code decoded")
	}
	parts := EncodeParts("dcr-sign-request", read(t, "request.dcrtx"), MaxFragment)
	other := EncodeParts("dcr-sign-request", read(t, "signed.dcrtx"), MaxFragment)
	if _, _, err := Decode(parts[0], other[1]); err == nil {
		t.Error("parts of two series decoded together")
	}
	if _, _, err := Decode(parts[0], strings.Replace(parts[1], "DCR-SIGN-REQUEST", "DCR-SIGNED-TX", 1)); err == nil {
		t.Error("parts of two types decoded together")
	}
}

func TestSingleCodeForSmallPayload(t *testing.T) {
	payload := bytes.Repeat([]byte{7}, MaxFragment)
	parts := EncodeParts("dcr-balance", payload, MaxFragment)
	if len(parts) != 1 || strings.Count(parts[0], "/") != 1 {
		t.Fatalf("payload at the limit gave %d parts", len(parts))
	}
	if n := len(EncodeParts("dcr-balance", append(payload, 1), MaxFragment)); n != 2 {
		t.Fatalf("payload over the limit gave %d parts", n)
	}
}

func TestSeriesChecksumIsChecked(t *testing.T) {
	msg := bytes.Repeat([]byte{1, 2, 3, 4}, 100)
	part := func(seq int, frag []byte) string {
		var w cbor.Writer
		w.Array(5)
		w.Uint(uint64(seq))
		w.Uint(2)
		w.Uint(uint64(len(msg)))
		w.Uint(uint64(crc32.ChecksumIEEE(msg)))
		w.ByteString(frag)
		return fmt.Sprintf("ur:dcr-signed-tx/%d-2/%s", seq, encodeMinimal(w.Bytes()))
	}
	if _, got, err := Decode(part(1, msg[:200]), part(2, msg[200:])); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("honest series: %v", err)
	}
	swapped := append([]byte(nil), msg[200:]...)
	swapped[0] ^= 1
	if _, _, err := Decode(part(1, msg[:200]), part(2, swapped)); err == nil {
		t.Fatal("series with a changed fragment decoded")
	}
}
