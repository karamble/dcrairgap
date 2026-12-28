// Copyright (c) 2015-2026 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package ur

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"strings"
	"testing"

	"github.com/karamble/dcrairgap/internal/cbor"
	"github.com/karamble/dcrairgap/internal/fountain"
)

// testMessage returns n bytes that do not repeat.
func testMessage(n int) []byte {
	var out []byte
	for i := uint32(0); len(out) < n; i++ {
		h := sha256.Sum256(binary.BigEndian.AppendUint32(nil, i))
		out = append(out, h[:]...)
	}
	return out[:n]
}

// seriesShape returns the part count and fragment length of a message.
func seriesShape(msgLen int) (total, fragLen int) {
	total = (msgLen + MaxFragment - 1) / MaxFragment
	return total, (msgLen + total - 1) / total
}

// fountainFrame returns frame seqNum of the series of msg as the display's
// library builds it, plain for the first parts and mixed after them.
func fountainFrame(urType string, msg []byte, seqNum int) string {
	total, _ := seriesShape(len(msg))
	return fmt.Sprintf("ur:%s/%d-%d/%s", urType, seqNum, total, encodeMinimal(frameBody(msg, seqNum, total)))
}

// frameBody returns the CBOR of frame seqNum as the standard lays it out:
// frame number, part count, message length, checksum, data.
func frameBody(msg []byte, seqNum, total int) []byte {
	var w cbor.Writer
	w.Array(5)
	w.Uint(uint64(seqNum))
	w.Uint(uint64(total))
	w.Uint(uint64(len(msg)))
	w.Uint(uint64(crc32.ChecksumIEEE(msg)))
	w.ByteString(fountain.Mix(msg, uint32(seqNum), total))
	return w.Bytes()
}

// rawFrame returns a frame with exactly the given numbers.
func rawFrame(seqText string, seq, total, msgLen, sum uint64, frag []byte) string {
	var w cbor.Writer
	w.Array(5)
	w.Uint(seq)
	w.Uint(total)
	w.Uint(msgLen)
	w.Uint(sum)
	w.ByteString(frag)
	return fmt.Sprintf("ur:dcr-signed-tx/%s/%s", seqText, encodeMinimal(w.Bytes()))
}

func TestSeriesFromFountainFramesOnly(t *testing.T) {
	for _, size := range []int{161, 700, 5000, 14000} {
		msg := testMessage(size)
		total, _ := seriesShape(size)
		var d Decoder
		done := false
		fed := 0
		// No plain part is shown: every frame is numbered above the count.
		for seq := total + 1; !done; seq++ {
			if fed++; fed > maxFrames(total) {
				t.Fatalf("%d bytes: not complete after %d frames", size, fed-1)
			}
			var err error
			if done, err = d.Receive(fountainFrame("dcr-signed-tx", msg, seq)); err != nil {
				t.Fatalf("%d bytes, frame %d: %v", size, seq, err)
			}
			if p := d.Progress(); (done && p != 1) || (!done && (p <= 0 || p >= 1)) {
				t.Fatalf("%d bytes: progress %v, done %v", size, p, done)
			}
		}
		typ, got, err := d.Result()
		if err != nil || typ != "dcr-signed-tx" || !bytes.Equal(got, msg) {
			t.Fatalf("%d bytes: type %q, equal %v, err %v", size, typ, bytes.Equal(got, msg), err)
		}
	}
}

// The capture is what the hardened device app shows for a signed transaction
// of two parts: an endless stream in which the plain parts appear once. These
// five frames were read long after them.
func TestDeviceFountainStream(t *testing.T) {
	want := read(t, "net-signed.dcrtx")
	frames := strings.Fields(string(read(t, "net-signed-stream.txt")))
	_, fragLen := seriesShape(len(want))
	padded := append(append([]byte(nil), want...), make([]byte, 2*fragLen-len(want))...)
	mixed := 0
	for _, f := range frames {
		var seq, total int
		if _, err := fmt.Sscanf(strings.SplitN(f, "/", 3)[1], "%d-%d", &seq, &total); err != nil || seq <= total {
			t.Fatalf("frame %q is not numbered above the part count", f[:30])
		}
		body, err := decodeMinimal(strings.ToLower(strings.SplitN(f, "/", 3)[2]))
		if err != nil {
			t.Fatal(err)
		}
		data := body[len(body)-fragLen:]
		// The device's frame is the one the standard gives for its number.
		if !bytes.Equal(body, frameBody(want, seq, total)) {
			t.Fatalf("frame %d differs from the standard's frame", seq)
		}
		if !bytes.Equal(data, padded[:fragLen]) && !bytes.Equal(data, padded[fragLen:]) {
			mixed++
		}
	}
	if mixed == 0 {
		t.Fatal("the capture holds no mixed frame")
	}
	typ, got, err := Decode(frames...)
	if err != nil || typ != "dcr-signed-tx" || !bytes.Equal(got, want) {
		t.Fatalf("type %q, equal %v, err %v", typ, bytes.Equal(got, want), err)
	}
}

func TestSeriesInAnyOrderWithRepeats(t *testing.T) {
	msg := testMessage(5000)
	total, _ := seriesShape(len(msg))
	var frames []string
	for seq := 3 * total; seq > total/2; seq-- {
		f := fountainFrame("dcr-signed-tx", msg, seq)
		frames = append(frames, f, f, strings.ToUpper(f))
	}
	_, got, err := Decode(frames...)
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("equal %v, err %v", bytes.Equal(got, msg), err)
	}
}

func TestProgressOfNothingAndOfOneCode(t *testing.T) {
	var d Decoder
	if p := d.Progress(); p != 0 {
		t.Fatalf("progress %v before any code", p)
	}
	if done, err := d.Receive(Encode("dcr-balance", []byte("dcr=1"))); err != nil || !done || d.Progress() != 1 {
		t.Fatalf("done %v, err %v, progress %v", done, err, d.Progress())
	}
}

func TestDecoderRefusesBadFrames(t *testing.T) {
	msg := testMessage(400)
	sum := uint64(crc32.ChecksumIEEE(msg))
	good := rawFrame("1-2", 1, 2, 400, sum, msg[:200])
	if _, err := new(Decoder).Receive(good); err != nil {
		t.Fatalf("honest frame: %v", err)
	}
	big := make([]byte, maxFragmentLen)
	alone := map[string]string{
		"part count zero":              rawFrame("1-0", 1, 0, 400, sum, msg[:200]),
		"frame number zero":            rawFrame("0-2", 0, 2, 400, sum, msg[:200]),
		"frame number above 32 bits":   rawFrame("4294967296-2", 4294967296, 2, 400, sum, msg[:200]),
		"part count above the cap":     rawFrame("1-513", 1, maxParts+1, (maxParts+1)*200, sum, msg[:200]),
		"part count at odds with size": rawFrame("1-3", 1, 3, 400, sum, msg[:200]),
		"too few parts for the size":   rawFrame("1-1", 1, 1, 400, sum, msg[:200]),
		"message above the cap":        rawFrame("1-257", 1, 257, maxMessage+1, sum, big),
		"fragment above the cap":       rawFrame("1-2", 1, 2, 2*maxFragmentLen+2, sum, append(big, 0)),
		"empty fragment":               rawFrame("1-2", 1, 2, 400, sum, nil),
		"empty message":                rawFrame("1-1", 1, 1, 0, sum, msg[:200]),
		"checksum above 32 bits":       rawFrame("1-2", 1, 2, 400, 1<<32, msg[:200]),
		"numbers unlike the text":      rawFrame("2-2", 1, 2, 400, sum, msg[:200]),
		"count unlike the text":        rawFrame("1-2", 1, 3, 400, sum, msg[:200]),
	}
	for name, frame := range alone {
		if _, err := new(Decoder).Receive(frame); err == nil {
			t.Errorf("%s: frame accepted", name)
		}
	}
	// A cap that is reached is still inside it.
	atCap := rawFrame("1-512", 1, maxParts, maxParts*200, sum, msg[:200])
	if _, err := new(Decoder).Receive(atCap); err != nil {
		t.Errorf("part count at the cap: %v", err)
	}
	after := map[string]string{
		"other fragment length": rawFrame("2-2", 2, 2, 400, sum, make([]byte, 250)),
		"other checksum":        rawFrame("2-2", 2, 2, 400, sum^1, msg[200:]),
		"other message length":  rawFrame("2-2", 2, 2, 399, sum, msg[200:]),
		"single code":           Encode("dcr-signed-tx", msg[:100]),
	}
	for name, frame := range after {
		var d Decoder
		if _, err := d.Receive(good); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Receive(frame); err == nil {
			t.Errorf("%s: frame accepted into the series", name)
		}
		// The series itself is not spoiled by a stray frame.
		if done, err := d.Receive(rawFrame("2-2", 2, 2, 400, sum, msg[200:])); err != nil || !done {
			t.Errorf("%s: series did not complete afterwards: %v", name, err)
		}
	}
}

func TestFrameCapEndsAStarvedSeries(t *testing.T) {
	msg := testMessage(320)
	total, fragLen := seriesShape(len(msg))
	if total != 2 {
		t.Fatalf("%d parts, want 2", total)
	}
	// Frames that all carry the first fragment never complete the series.
	var starving []string
	for seq := total + 1; len(starving) <= maxFrames(total); seq++ {
		if bytes.Equal(fountain.Mix(msg, uint32(seq), total), msg[:fragLen]) {
			starving = append(starving, fountainFrame("dcr-signed-tx", msg, seq))
		}
	}
	var d Decoder
	for i, f := range starving[:maxFrames(total)] {
		// Repeats do not count against the cap.
		for range 3 {
			if done, err := d.Receive(f); err != nil || done {
				t.Fatalf("frame %d: done %v, err %v", i, done, err)
			}
		}
	}
	if _, err := d.Receive(starving[maxFrames(total)]); err == nil || !strings.Contains(err.Error(), "start again") {
		t.Fatalf("frame beyond the cap: %v", err)
	}
	if done, err := d.Receive(fountainFrame("dcr-signed-tx", msg, 2)); err == nil || done {
		t.Fatal("failed decoder took another frame")
	}
	if _, _, err := d.Result(); err == nil {
		t.Fatal("failed decoder returned a result")
	}
}

func TestMixedFrameWithChangedDataFailsTheChecksum(t *testing.T) {
	msg := testMessage(320)
	total, fragLen := seriesShape(len(msg))
	sum := uint64(crc32.ChecksumIEEE(msg))
	bad := append([]byte(nil), msg[fragLen:]...)
	bad[3] ^= 0x40
	var d Decoder
	if _, err := d.Receive(fountainFrame("dcr-signed-tx", msg, 1)); err != nil {
		t.Fatal(err)
	}
	if done, err := d.Receive(rawFrame("2-2", 2, uint64(total), uint64(len(msg)), sum, bad)); err == nil || done {
		t.Fatalf("changed fragment completed the series: done %v", done)
	}
	// The failure stays, also for a frame the decoder has seen.
	if _, err := d.Receive(fountainFrame("dcr-signed-tx", msg, 1)); err == nil {
		t.Fatal("failed decoder took a frame again")
	}
}

// feedFuzz reads frames out of data and gives them to one decoder.
func feedFuzz(t *testing.T, data []byte) {
	var d Decoder
	for len(data) >= 16 {
		seq := uint64(binary.BigEndian.Uint32(data))
		total := uint64(binary.BigEndian.Uint16(data[4:]))
		msgLen := uint64(binary.BigEndian.Uint32(data[6:]) >> 8)
		sum := uint64(binary.BigEndian.Uint32(data[10:]))
		n := int(binary.BigEndian.Uint16(data[14:])) % (maxFragmentLen + 2)
		data = data[16:]
		n = min(n, len(data))
		frag := data[:n]
		data = data[n:]
		done, _ := d.Receive(rawFrame(fmt.Sprintf("%d-%d", seq, total), seq, total, msgLen, sum, frag))
		if p := d.Progress(); p < 0 || p > 1 || (p == 1) != done {
			t.Fatalf("progress %v, done %v", p, done)
		}
		if len(d.seen) > maxFrames(maxParts) || (d.total > 0 && len(d.seen) > maxFrames(d.total)) {
			t.Fatalf("%d frames kept for %d parts", len(d.seen), d.total)
		}
		if done {
			_, msg, err := d.Result()
			if err != nil || len(msg) != d.msgLen || crc32.ChecksumIEEE(msg) != d.checksum {
				t.Fatalf("result of %d bytes, err %v", len(msg), err)
			}
			return
		}
	}
}

// fuzzFrame writes one frame the way feedFuzz reads it.
func fuzzFrame(seq uint32, total uint16, msgLen, sum uint32, frag []byte) []byte {
	b := binary.BigEndian.AppendUint32(nil, seq)
	b = binary.BigEndian.AppendUint16(b, total)
	b = binary.BigEndian.AppendUint32(b, msgLen<<8)
	b = binary.BigEndian.AppendUint32(b[:9], sum)
	b = append(b[:13], 0)
	b = binary.BigEndian.AppendUint16(b[:14], uint16(len(frag)))
	return append(b, frag...)
}

func FuzzDecoderFrames(f *testing.F) {
	msg := testMessage(700)
	total, _ := seriesShape(len(msg))
	sum := crc32.ChecksumIEEE(msg)
	var plain, mixed []byte
	for i := 0; i < total; i++ {
		plain = append(plain, fuzzFrame(uint32(i+1), uint16(total), uint32(len(msg)), sum, fountain.Mix(msg, uint32(i+1), total))...)
	}
	for seq := total + 1; seq < 4*total; seq++ {
		mixed = append(mixed, fuzzFrame(uint32(seq), uint16(total), uint32(len(msg)), sum, fountain.Mix(msg, uint32(seq), total))...)
	}
	f.Add(plain)
	f.Add(mixed)
	f.Add(fuzzFrame(7, 2, 400, 1, make([]byte, 200)))
	f.Add(fuzzFrame(1<<31, maxParts, maxParts*3, 9, []byte{1, 2, 3}))
	f.Fuzz(feedFuzz)
}

func FuzzDecoderText(f *testing.F) {
	msg := testMessage(700)
	f.Add(fountainFrame("dcr-signed-tx", msg, 1) + "\n" + fountainFrame("dcr-signed-tx", msg, 9))
	f.Add(Encode("dcr-balance", []byte("dcr=1")))
	f.Add("ur:x/1-2/")
	f.Fuzz(func(t *testing.T, text string) {
		var d Decoder
		for _, code := range strings.Split(text, "\n") {
			d.Receive(code)
			if p := d.Progress(); p < 0 || p > 1 {
				t.Fatalf("progress %v", p)
			}
		}
	})
}
