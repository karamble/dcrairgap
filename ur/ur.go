// Copyright (c) 2015-2026 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

// Package ur encodes and decodes Uniform Resources (BCR-2020-005) as the
// Foundation Passport scanner and display use them: minimal Bytewords with a
// CRC32, either as one code or as a series of parts.
package ur

import (
	"errors"
	"fmt"
	"hash/crc32"
	"strconv"
	"strings"

	"github.com/karamble/dcrairgap/internal/cbor"
)

// bytewords is the BCR-2020-012 word list, 256 four-letter words.
const bytewords = "ableacidalsoapexaquaarchatomauntawayaxisbackbaldbarnbeltbetabiasbluebodybragbrewbulbbuzzcalmcashcatschefcityclawcodecolacookcostcruxcurlcuspcyandarkdatadaysdelidicedietdoordowndrawdropdrumdulldutyeacheasyechoedgeepicevenexamexiteyesfactfairfernfigsfilmfishfizzflapflewfluxfoxyfreefrogfuelfundgalagamegeargemsgiftgirlglowgoodgraygrimgurugushgyrohalfhanghardhawkheathelphighhillholyhopehornhutsicedideaidleinchinkyintoirisironitemjadejazzjoinjoltjowljudojugsjumpjunkjurykeepkenokeptkeyskickkilnkingkitekiwiknoblamblavalazyleaflegsliarlimplionlistlogoloudloveluaulucklungmainmanymathmazememomenumeowmildmintmissmonknailnavyneednewsnextnoonnotenumbobeyoboeomitonyxopenovalowlspaidpartpeckplaypluspoempoolposepuffpumapurrquadquizraceramprealredorichroadrockroofrubyruinrunsrustsafesagascarsetssilkskewslotsoapsolosongstubsurfswantacotasktaxitenttiedtimetinytoiltombtoystriptunatwinuglyundouniturgeuservastveryvetovialvibeviewvisavoidvowswallwandwarmwaspwavewaxywebswhatwhenwhizwolfworkyankyawnyellyogayurtzapszerozestzinczonezoom"

// MaxFragment is the fragment size the Passport app uses for a series.
const MaxFragment = 160

// maxParts bounds the part count accepted from a scanned series.
const maxParts = 4096

var minimalIndex = func() map[[2]byte]byte {
	m := make(map[[2]byte]byte, 256)
	for i := 0; i < 256; i++ {
		m[[2]byte{bytewords[i*4], bytewords[i*4+3]}] = byte(i)
	}
	return m
}()

func encodeMinimal(data []byte) string {
	sum := crc32.ChecksumIEEE(data)
	data = append(append([]byte(nil), data...), byte(sum>>24), byte(sum>>16), byte(sum>>8), byte(sum))
	var sb strings.Builder
	sb.Grow(len(data) * 2)
	for _, b := range data {
		sb.WriteByte(bytewords[int(b)*4])
		sb.WriteByte(bytewords[int(b)*4+3])
	}
	return sb.String()
}

func decodeMinimal(s string) ([]byte, error) {
	if len(s)%2 != 0 || len(s) < 8 {
		return nil, errors.New("ur: malformed bytewords")
	}
	out := make([]byte, len(s)/2)
	for i := range out {
		b, ok := minimalIndex[[2]byte{s[i*2], s[i*2+1]}]
		if !ok {
			return nil, errors.New("ur: unknown byteword")
		}
		out[i] = b
	}
	body, sum := out[:len(out)-4], out[len(out)-4:]
	want := crc32.ChecksumIEEE(body)
	if sum[0] != byte(want>>24) || sum[1] != byte(want>>16) || sum[2] != byte(want>>8) || sum[3] != byte(want) {
		return nil, errors.New("ur: checksum mismatch")
	}
	return body, nil
}

// Encode returns payload as one code of the given type, in upper case as a QR
// code encodes it most densely.
func Encode(urType string, payload []byte) string {
	return strings.ToUpper("ur:" + urType + "/" + encodeMinimal(payload))
}

// EncodeParts returns payload as a series of parts of at most maxFragment
// bytes each, or as one code when it fits. The series holds the plain parts
// 1-N to N-N, shown in a loop.
func EncodeParts(urType string, payload []byte, maxFragment int) []string {
	if maxFragment <= 0 {
		maxFragment = MaxFragment
	}
	if len(payload) <= maxFragment {
		return []string{Encode(urType, payload)}
	}
	n := (len(payload) + maxFragment - 1) / maxFragment
	fragLen := (len(payload) + n - 1) / n
	sum := crc32.ChecksumIEEE(payload)
	parts := make([]string, n)
	for i := 0; i < n; i++ {
		frag := make([]byte, fragLen)
		copy(frag, payload[i*fragLen:min((i+1)*fragLen, len(payload))])
		var w cbor.Writer
		w.Array(5)
		w.Uint(uint64(i + 1))
		w.Uint(uint64(n))
		w.Uint(uint64(len(payload)))
		w.Uint(uint64(sum))
		w.ByteString(frag)
		parts[i] = strings.ToUpper(fmt.Sprintf("ur:%s/%d-%d/%s", urType, i+1, n, encodeMinimal(w.Bytes())))
	}
	return parts
}

// Decoder collects the codes of one resource. A single code completes it at
// once. Of a series it takes the plain parts and ignores the mixed repair
// frames, which a looping display makes redundant.
type Decoder struct {
	urType   string
	total    int
	msgLen   int
	checksum uint32
	parts    map[int][]byte
	payload  []byte
	done     bool
}

// Receive takes one scanned code and reports whether the resource is complete.
func (d *Decoder) Receive(code string) (bool, error) {
	if d.done {
		return true, nil
	}
	s := strings.ToLower(strings.TrimSpace(code))
	if !strings.HasPrefix(s, "ur:") {
		return false, errors.New("ur: not a UR code")
	}
	fields := strings.Split(s[3:], "/")
	if len(fields) != 2 && len(fields) != 3 {
		return false, errors.New("ur: malformed code")
	}
	urType := fields[0]
	if urType == "" || (d.urType != "" && urType != d.urType) {
		return false, errors.New("ur: unexpected type")
	}
	body, err := decodeMinimal(fields[len(fields)-1])
	if err != nil {
		return false, err
	}
	if len(fields) == 2 {
		d.urType, d.payload, d.done = urType, body, true
		return true, nil
	}
	seq := strings.Split(fields[1], "-")
	if len(seq) != 2 {
		return false, errors.New("ur: malformed sequence")
	}
	seqNum, err1 := strconv.Atoi(seq[0])
	total, err2 := strconv.Atoi(seq[1])
	if err1 != nil || err2 != nil || seqNum < 1 || total < 1 || total > maxParts {
		return false, errors.New("ur: malformed sequence")
	}
	r := cbor.NewReader(body)
	n, err := r.Array()
	if err != nil || n != 5 {
		return false, errors.New("ur: malformed part")
	}
	pSeq, e1 := r.Uint()
	pTotal, e2 := r.Uint()
	msgLen, e3 := r.Uint()
	sum, e4 := r.Uint()
	frag, e5 := r.ByteString(1 << 20)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil || !r.Done() {
		return false, errors.New("ur: malformed part")
	}
	if pSeq != uint64(seqNum) || pTotal != uint64(total) || msgLen > uint64(total*len(frag)) || sum > 0xffffffff {
		return false, errors.New("ur: inconsistent part")
	}
	if d.parts == nil {
		d.urType, d.total, d.msgLen, d.checksum = urType, total, int(msgLen), uint32(sum)
		d.parts = make(map[int][]byte, total)
	} else if total != d.total || int(msgLen) != d.msgLen || uint32(sum) != d.checksum {
		return false, errors.New("ur: part of another series")
	}
	if seqNum > total {
		return false, nil
	}
	d.parts[seqNum] = frag
	if len(d.parts) < d.total {
		return false, nil
	}
	var msg []byte
	for i := 1; i <= d.total; i++ {
		msg = append(msg, d.parts[i]...)
	}
	if len(msg) < d.msgLen {
		return false, errors.New("ur: series shorter than its length")
	}
	msg = msg[:d.msgLen]
	if crc32.ChecksumIEEE(msg) != d.checksum {
		return false, errors.New("ur: series checksum mismatch")
	}
	d.payload, d.done = msg, true
	return true, nil
}

// Progress returns the plain parts collected and the parts the series has.
func (d *Decoder) Progress() (have, total int) {
	if d.done && d.total == 0 {
		return 1, 1
	}
	return len(d.parts), d.total
}

// Result returns the type and payload of a completed resource.
func (d *Decoder) Result() (urType string, payload []byte, err error) {
	if !d.done {
		return "", nil, errors.New("ur: resource is not complete")
	}
	return d.urType, d.payload, nil
}

// Decode decodes the codes of one resource, in any order.
func Decode(codes ...string) (urType string, payload []byte, err error) {
	var d Decoder
	for _, c := range codes {
		if _, err := d.Receive(c); err != nil {
			return "", nil, err
		}
	}
	return d.Result()
}
