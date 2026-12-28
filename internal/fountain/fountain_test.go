// The vectors and the tests TestDecoding, TestChooseDegree and
// TestChooseFragments are adapted from seedhammer.com v1.4.1
// (bc/fountain/fountain_test.go), which its authors released into the public
// domain under the Unlicense. The vectors are those of BCR-2020-005.
//
// Changes made here are licensed like the rest of this module:
//
// Copyright (c) 2015-2026 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package fountain

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"testing"

	"github.com/karamble/dcrairgap/internal/cbor"
	"github.com/karamble/dcrairgap/internal/fountain/xoshiro256"
)

// frame is one CBOR frame of a series, split into its fields.
type frame struct {
	seqNum, parts, messageLen, checksum uint64
	data                                []byte
}

func readFrame(t *testing.T, hexFrame string) frame {
	t.Helper()
	raw, err := hex.DecodeString(hexFrame)
	if err != nil {
		t.Fatal(err)
	}
	r := cbor.NewReader(raw)
	var f frame
	n, e0 := r.Array()
	var e1, e2, e3, e4, e5 error
	f.seqNum, e1 = r.Uint()
	f.parts, e2 = r.Uint()
	f.messageLen, e3 = r.Uint()
	f.checksum, e4 = r.Uint()
	f.data, e5 = r.ByteString(MaxFragmentLen)
	if err := errors.Join(e0, e1, e2, e3, e4, e5); err != nil || n != 5 || !r.Done() {
		t.Fatalf("vector frame does not read: %v", err)
	}
	return f
}

// writeFrame lays a frame out as the standard does.
func writeFrame(message []byte, seqNum uint32, parts int) string {
	var w cbor.Writer
	w.Array(5)
	w.Uint(uint64(seqNum))
	w.Uint(uint64(parts))
	w.Uint(uint64(len(message)))
	w.Uint(uint64(Checksum(message)))
	w.ByteString(Mix(message, seqNum, parts))
	return hex.EncodeToString(w.Bytes())
}

func TestDecoding(t *testing.T) {
	tests := []struct {
		parts   []string
		want    string
		seqLen  int
		seqNums []int
	}{
		{
			[]string{
				"85010319022b1a2f972da558b95902282320426c756557616c6c6574204d756c74697369672073657475702066696c650a2320746869732066696c6520636f6e7461696e73206f6e6c79207075626c6963206b65797320616e64206973207361666520746f0a23206469737472696275746520616d6f6e6720636f7369676e6572730a230a4e616d653a2073680a506f6c6963793a2032206f6620330a44657269766174696f6e3a206d2f3438272f30272f30272f32270a466f726d61743a2050325753480a",
				"85020319022b1a2f972da558b90a35413038303445333a207870756236463134384c6e6a556847724866454e36506138566b7746384c36464a7159414c78416b75486661636656684d4c5659344d527555564d7872397067754176363744487831594678716f4b4e38733451665a74443973523278524366665471693945384669464c41596b380a0a44443446414445453a207870756236446e656469557559385063633646656a385974325a6e745043794664706248426b4e56374561776573524d626336",
				"85030319022b1a2f972da558b969394d4b4b4d684b4576344a4d4d7a77444a636b615634637a42764e646336696b774c695a716455714d64355a4b5147596151543463584d65566a660a0a39424143443543303a2078707562364565667243724d416475684e776e734862336441733844595a53773466363357795236446145427955486a777650446468637a6a31354679424247347462454a74663476524b5476316e67355350506e57763150766531663135454a66694259356f59444e36564c45430a0a",
			},
			"5902282320426c756557616c6c6574204d756c74697369672073657475702066696c650a2320746869732066696c6520636f6e7461696e73206f6e6c79207075626c6963206b65797320616e64206973207361666520746f0a23206469737472696275746520616d6f6e6720636f7369676e6572730a230a4e616d653a2073680a506f6c6963793a2032206f6620330a44657269766174696f6e3a206d2f3438272f30272f30272f32270a466f726d61743a2050325753480a0a35413038303445333a207870756236463134384c6e6a556847724866454e36506138566b7746384c36464a7159414c78416b75486661636656684d4c5659344d527555564d7872397067754176363744487831594678716f4b4e38733451665a74443973523278524366665471693945384669464c41596b380a0a44443446414445453a207870756236446e656469557559385063633646656a385974325a6e745043794664706248426b4e56374561776573524d62633669394d4b4b4d684b4576344a4d4d7a77444a636b615634637a42764e646336696b774c695a716455714d64355a4b5147596151543463584d65566a660a0a39424143443543303a2078707562364565667243724d416475684e776e734862336441733844595a53773466363357795236446145427955486a777650446468637a6a31354679424247347462454a74663476524b5476316e67355350506e57763150766531663135454a66694259356f59444e36564c45430a0a",
			3,
			[]int{1, 2, 3},
		},
		{
			[]string{
				"85190571021901671a16c6621158b4c36133f5ca04a4efa107339a9e31069fad2b597ce0dab85c2ac34ea8c33b716b56ce8d0e5d196e908b2cd339e572d4b092d55a726ca9b623dfe01699d89d365207dbd6d05be4f0e0791c73fb5fae547df74c39957d21d81616d3d80b2a6f731550356242d31f79d27534ad2060b3bc11667dbfabce24b8515fbd6726ed918d3944a913974a6bbf3260f27b68c786df273de82e727696801112d6d33c14f972761fab67badf8409c53ed198234786e5ecd70e4fd1",
				"8519057d021901671a16c6621158b4c36133f5ca04a4efa107339a9e31069fad2b597ce0dab85c2ac34ea8c33b716b56ce8d0e5d196e908b2cd339e572d4b092d55a726ca9b623dfe01699d89d365207dbd6d05be4f0e0791c73fb5fae547df74c39957d21d81616d3d80b2a6f731550356242d31f79d27534ad2060b3bc11667dbfabce24b8515fbd6726ed918d3944a913974a6bbf3260f27b68c786df273de82e727696801112d6d33c14f972761fab67badf8409c53ed198234786e5ecd70e4fd1",
				"85190581021901671a16c6621158b41a60a22ccb9306eea305b0439f1ea09d5928015de373811605d90131a20100020006d90130a301881830f500f500f502f5021add4fadee0304081a22969377d9012fa602f403582102fb72507fc20ddba92991b17c4bb466130ad93a886e73175033bb43e3bc785a6d04582095b34913937fa5f1c6205b525bb57de1517625e04586b595be68e71362d3edc505d90131a20100020006d90130a301881830f500f500f502f5021a9bacd5c00304081a97ec38f900",
			},
			"d90191d90197a201020283d9012fa602f403582103a9394a2f1a4f99613a716956c8540f6dba6f18931c2639107221b267d740af23045820dbe80cbb4e0e418b06f470d2afe7a8c17be701ab206c59a65e65a824016a6c7005d90131a20100020006d90130a301881830f500f500f502f5021a5a0804e30304081ac7bce7a8d9012fa602f4035821022196adc25fde169fe92e70769059102275d2b40cc98776eaab92b82a86135e92045820438eff7b3b36b6d11a60a22ccb9306eea305b0439f1ea09d5928015de373811605d90131a20100020006d90130a301881830f500f500f502f5021add4fadee0304081a22969377d9012fa602f403582102fb72507fc20ddba92991b17c4bb466130ad93a886e73175033bb43e3bc785a6d04582095b34913937fa5f1c6205b525bb57de1517625e04586b595be68e71362d3edc505d90131a20100020006d90130a301881830f500f500f502f5021a9bacd5c00304081a97ec38f9",
			2,
			[]int{1393, 1405, 1409},
		},
		{
			[]string{
				"8505091901031aeda0ae73581dd60b3ec4bbff1b9ffe8a9e7240129377b9d3711ed38d412fbb4442256f",
				"850c091901031aeda0ae73581db7808bff2e4ccec832643eed6ff0af2598cfc3e31a52fe92e2e380b829",
				"850d091901031aeda0ae73581d967bd87a541717f538efe54f485b524df71fa3fba8b608a717165b8240",
				"850e091901031aeda0ae73581db1fef1e29ee79c118af6f09c736d28a630240a268d731476c010889334",
				"850f091901031aeda0ae73581df690a82dffe4bf0bb344b560b48b526c8e96ebb8dc5ac74c0f05b1f427",
				"8510091901031aeda0ae73581dee4a760e94d565cdb186ca5f9c79669d58fbd76ace6bd8bfd1937db7bf",
				"8511091901031aeda0ae73581d988d3a03f5afeec0b45e2bd89ad468692090d61c087689dcc0a3636363",
				"8512091901031aeda0ae73581d590100916ec65cf77cadf55cd7f9cda1a1030026ddd42e905b77adc36e",
				"8513091901031aeda0ae73581d287d220470a36cac2a0e8532e97f26a06900bbdfc80c204c8d3ae0c36e",
				"8514091901031aeda0ae73581df8adb7348a03b1ccc0ba7a1942746c51382e8af075774e8ab0b7d9d9fc",
			},
			"590100916ec65cf77cadf55cd7f9cda1a1030026ddd42e905b77adc36e4f2d3ccba44f7f04f2de44f42d84c374a0e149136f25b01852545961d55f7f7a8cde6d0e2ec43f3b2dcb644a2209e8c9e34af5c4747984a5e873c9cf5f965e25ee29039fdf8ca74f1c769fc07eb7ebaec46e0695aea6cbd60b3ec4bbff1b9ffe8a9e7240129377b9d3711ed38d412fbb4442256f1e6f595e0fc57fed451fb0a0101fb76b1fb1e1b88cfdfdaa946294a47de8fff173f021c0e6f65b05c0a494e50791270a0050a73ae69b6725505a2ec8a5791457c9876dd34aadd192a53aa0dc66b556c0c215c7ceb8248b717c22951e65305b56a3706e3e86eb01c803bbf915d80edcd64d4d",
			9,
			[]int{5, 12, 13, 14, 15, 16, 17, 18, 19, 20},
		},
	}
	for _, test := range tests {
		w, err := hex.DecodeString(test.want)
		if err != nil {
			t.Fatal(err)
		}
		for i, seqNum := range test.seqNums {
			if got := writeFrame(w, uint32(seqNum), test.seqLen); test.parts[i] != got {
				t.Errorf("seqNum %d of %s is %s expected %s", seqNum, test.want, got, test.parts[i])
			}
		}
		var d *Decoder
		for _, p := range test.parts {
			f := readFrame(t, p)
			if d == nil {
				if d, err = NewDecoder(int(f.parts), len(f.data), int(f.messageLen), uint32(f.checksum)); err != nil {
					t.Fatal(err)
				}
			}
			if err := d.Add(uint32(f.seqNum), f.data); err != nil {
				t.Error(err)
			}
		}
		v, err := d.Result()
		if err != nil {
			t.Error(err)
		}
		if v == nil {
			t.Fatal("not enough fragments to decode")
		}
		if !bytes.Equal(w, v) {
			t.Error("mismatched decoded value")
		}
	}
}

func TestChooseDegree(t *testing.T) {
	const seqLen = 11
	var degrees []int
	for nonce := 1; nonce <= 200; nonce++ {
		rng := new(xoshiro256.Source)
		h := sha256.Sum256(fmt.Appendf(nil, "Wolf-%d", nonce))
		rng.Seed(h)
		degree, ok := chooseDegree(seqLen, rng)
		if !ok {
			t.Fatalf("no degree for nonce %d", nonce)
		}
		degrees = append(degrees, degree)
	}
	want := []int{11, 3, 6, 5, 2, 1, 2, 11, 1, 3, 9, 10, 10, 4, 2, 1, 1, 2, 1, 1, 5, 2, 4, 10, 3, 2, 1, 1, 3, 11, 2, 6, 2, 9, 9, 2, 6, 7, 2, 5, 2, 4, 3, 1, 6, 11, 2, 11, 3, 1, 6, 3, 1, 4, 5, 3, 6, 1, 1, 3, 1, 2, 2, 1, 4, 5, 1, 1, 9, 1, 1, 6, 4, 1, 5, 1, 2, 2, 3, 1, 1, 5, 2, 6, 1, 7, 11, 1, 8, 1, 5, 1, 1, 2, 2, 6, 4, 10, 1, 2, 5, 5, 5, 1, 1, 4, 1, 1, 1, 3, 5, 5, 5, 1, 4, 3, 3, 5, 1, 11, 3, 2, 8, 1, 2, 1, 1, 4, 5, 2, 1, 1, 1, 5, 6, 11, 10, 7, 4, 7, 1, 5, 3, 1, 1, 9, 1, 2, 5, 5, 2, 2, 3, 10, 1, 3, 2, 3, 3, 1, 1, 2, 1, 3, 2, 2, 1, 3, 8, 4, 1, 11, 6, 3, 1, 1, 1, 1, 1, 3, 1, 2, 1, 10, 1, 1, 8, 2, 7, 1, 2, 1, 9, 2, 10, 2, 1, 3, 4, 10}
	if !slices.Equal(degrees, want) {
		t.Errorf("mismatched degrees")
	}
}

func TestChooseFragments(t *testing.T) {
	const seqLen = 11
	const checksum = 790229947
	var indexes [][]int
	for seqNum := uint32(1); seqNum <= 30; seqNum++ {
		set, ok := Fragments(seqNum, seqLen, checksum)
		if !ok {
			t.Fatalf("no fragments for frame %d", seqNum)
		}
		sort.Ints(set)
		indexes = append(indexes, set)
	}
	want := [][]int{
		{0},
		{1},
		{2},
		{3},
		{4},
		{5},
		{6},
		{7},
		{8},
		{9},
		{10},
		{9},
		{2, 5, 6, 8, 9, 10},
		{8},
		{1, 5},
		{1},
		{0, 2, 4, 5, 8, 10},
		{5},
		{2},
		{2},
		{0, 1, 3, 4, 5, 7, 9, 10},
		{0, 1, 2, 3, 5, 6, 8, 9, 10},
		{0, 2, 4, 5, 7, 8, 9, 10},
		{3, 5},
		{4},
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10},
		{0, 1, 3, 4, 5, 6, 7, 9, 10},
		{6},
		{5, 6},
		{7},
	}
	if !reflect.DeepEqual(indexes, want) {
		t.Errorf("mismatched fragment indexes")
	}
}

// testMessage returns n bytes that do not repeat.
func testMessage(n int) []byte {
	var out []byte
	for i := 0; len(out) < n; i++ {
		h := sha256.Sum256(fmt.Appendf(nil, "message-%d", i))
		out = append(out, h[:]...)
	}
	return out[:n]
}

func TestNewDecoderRefusesWhatIsNoSeries(t *testing.T) {
	if _, err := NewDecoder(MaxParts, MaxFragmentLen, MaxParts*MaxFragmentLen, 1); err != nil {
		t.Fatalf("the largest series: %v", err)
	}
	if _, err := NewDecoder(1, 5, 5, 1); err != nil {
		t.Fatalf("the smallest series: %v", err)
	}
	for name, c := range map[string][3]int{
		"no parts":                {0, 100, 100},
		"nothing at all":          {0, 100, 0},
		"too many parts":          {MaxParts + 1, 100, (MaxParts + 1) * 100},
		"empty fragments":         {2, 0, 100},
		"fragments too long":      {2, MaxFragmentLen + 1, 2 * (MaxFragmentLen + 1)},
		"empty message":           {1, 100, 0},
		"more parts than needed":  {3, 100, 200},
		"fewer parts than needed": {1, 100, 200},
	} {
		if _, err := NewDecoder(c[0], c[1], c[2], 1); err == nil {
			t.Errorf("%s: a decoder was made", name)
		}
	}
}

func TestDecoderRefusesFramesThatDoNotFit(t *testing.T) {
	msg := testMessage(300)
	const parts, fragLen = 2, 150
	d, err := NewDecoder(parts, fragLen, len(msg), Checksum(msg))
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"one byte short": msg[:fragLen-1],
		"one byte long":  msg[:fragLen+1],
		"empty":          nil,
	} {
		if err := d.Add(1, data); err == nil {
			t.Errorf("%s: frame taken", name)
		}
	}
	if err := d.Add(0, msg[:fragLen]); err == nil {
		t.Error("frame number 0 taken")
	}
	// Refused frames leave the decoder as it was.
	if err := d.Add(1, msg[:fragLen]); err != nil {
		t.Fatal(err)
	}
	if err := d.Add(2, msg[fragLen:]); err != nil {
		t.Fatal(err)
	}
	if got, err := d.Result(); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("message after refused frames: equal %v, err %v", bytes.Equal(got, msg), err)
	}
}

func TestDecoderTakesNoMoreThanItsFrames(t *testing.T) {
	msg := testMessage(300)
	const parts, fragLen = 2, 150
	d, err := NewDecoder(parts, fragLen, len(msg), Checksum(msg))
	if err != nil {
		t.Fatal(err)
	}
	// Frames that all carry the first fragment never complete the message.
	taken := 0
	seqNum := uint32(parts)
	for taken < MaxFrames(parts) {
		seqNum++
		if !bytes.Equal(Mix(msg, seqNum, parts), msg[:fragLen]) {
			continue
		}
		if err := d.Add(seqNum, msg[:fragLen]); err != nil {
			t.Fatalf("frame %d of %d: %v", taken+1, MaxFrames(parts), err)
		}
		taken++
	}
	if err := d.Add(2, msg[fragLen:]); !errors.Is(err, ErrTooManyFrames) {
		t.Fatalf("frame beyond the bound: %v", err)
	}
	if got, err := d.Result(); got != nil || err != nil {
		t.Fatalf("starved decoder has a result: %v", err)
	}
}

func TestDecoderReportsAWrongChecksum(t *testing.T) {
	msg := testMessage(300)
	d, err := NewDecoder(2, 150, len(msg), Checksum(msg)^1)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(d.Add(1, msg[:150]), d.Add(2, msg[150:])); err != nil {
		t.Fatal(err)
	}
	if got, err := d.Result(); err == nil {
		t.Fatalf("message of another checksum returned (%d bytes)", len(got))
	}
}

// A series is recovered from mixed frames alone, in any order.
func TestDecoderFromMixedFramesOnly(t *testing.T) {
	for _, size := range []int{161, 1000, 5000} {
		msg := testMessage(size)
		parts := (size + 159) / 160
		fragLen := (size + parts - 1) / parts
		d, err := NewDecoder(parts, fragLen, size, Checksum(msg))
		if err != nil {
			t.Fatal(err)
		}
		mixed := 0
		var got []byte
		// The decoder works on its own copies: what it was given stays as is.
		var given, kept [][]byte
		for seqNum := uint32(4 * parts); got == nil; seqNum-- {
			if seqNum <= uint32(parts) {
				t.Fatalf("%d bytes: not complete from the frames above the parts", size)
			}
			if set, _ := Fragments(seqNum, parts, Checksum(msg)); len(set) > 1 {
				mixed++
			}
			data := Mix(msg, seqNum, parts)
			given, kept = append(given, data), append(kept, bytes.Clone(data))
			if err := d.Add(seqNum, data); err != nil {
				t.Fatal(err)
			}
			if p := d.Progress(); p <= 0 || p > 1 {
				t.Fatalf("progress %v", p)
			}
			if got, err = d.Result(); err != nil {
				t.Fatal(err)
			}
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("%d bytes: another message", size)
		}
		if !reflect.DeepEqual(given, kept) {
			t.Fatalf("%d bytes: the decoder changed the data it was given", size)
		}
		// Two parts can come from plain repeats alone; more parts cannot.
		if parts > 2 && mixed == 0 {
			t.Fatalf("%d bytes: no mixed frame was needed", size)
		}
	}
}

func TestFragmentsOutOfRange(t *testing.T) {
	for name, c := range map[string][2]int{"frame 0": {0, 5}, "no parts": {7, 0}, "too many parts": {7, MaxParts + 1}} {
		if set, ok := Fragments(uint32(c[0]), c[1], 1); ok {
			t.Errorf("%s: selected %v", name, set)
		}
	}
	if Mix([]byte("abc"), 0, 2) != nil {
		t.Error("frame 0 has data")
	}
	if set, ok := Fragments(1<<32-1, MaxParts, 1<<32-1); !ok || len(set) < 1 || len(set) > MaxParts {
		t.Errorf("the last frame number selects %d fragments", len(set))
	}
}

// The generator's float can round up to 1. The selection then lands one past
// its list, which is reported, not indexed.
func TestSampleReportsADrawPastItsList(t *testing.T) {
	probs := []float64{1, 0.5, 0.25}
	if _, ok := sample(probs, func() float64 { return 1 }); ok {
		t.Error("a draw of 1 selected an entry")
	}
	if i, ok := sample(probs, func() float64 { return 0.999 }); !ok || i < 0 || i >= len(probs) {
		t.Errorf("a draw below 1 gave %d, %v", i, ok)
	}
}
