// This file is adapted from seedhammer.com v1.4.1 (bc/fountain/fountain.go),
// which its authors released into the public domain under the Unlicense.
//
// Changes made here are licensed like the rest of this module:
//
// Copyright (c) 2015-2026 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

// Package fountain implements the fountain encoding used by
// the Uniform Resources (UR) format described in [BCR-2020-005].
//
// The selection of fragments (the generator, the degree weighting and the
// shuffle) and the reduction of mixed frames are seedhammer's. This package
// differs from the original in three ways: it reads no CBOR and works on the
// plain values of a frame, the decoder is told the shape of its series when
// it is made and refuses a frame that does not fit it, and a selection that
// would index past its list is reported instead of crashing.
//
// [BCR-2020-005]: https://github.com/BlockchainCommons/Research/blob/master/papers/bcr-2020-005-ur.md
package fountain

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/karamble/dcrairgap/internal/fountain/xoshiro256"
)

// Bounds of a series the decoder takes: its part count and the length of one
// fragment in bytes.
const (
	MaxParts       = 512
	MaxFragmentLen = 1024
)

// MaxFrames is the number of frames a decoder takes for a series of that many
// parts. It bounds the memory and the work of reducing them.
func MaxFrames(parts int) int { return 4*parts + 32 }

// ErrTooManyFrames is returned once a decoder took MaxFrames frames without
// completing its message.
var ErrTooManyFrames = errors.New("fountain: too many frames without a result")

// Decoder collects the frames of one series and reduces the mixed ones as
// fragments become known.
type Decoder struct {
	parts      int
	fragLen    int
	messageLen int
	checksum   uint32
	frames     int
	queue      []*part
	mixed      map[string]*part
	completed  map[int]*part
}

type part struct {
	data      []byte
	fragments []int
}

// NewDecoder returns a decoder for a series of parts fragments of
// fragmentLen bytes each, carrying a message of messageLen bytes with the
// given CRC32. The part count must be the one the two lengths give.
func NewDecoder(parts, fragmentLen, messageLen int, checksum uint32) (*Decoder, error) {
	if parts > MaxParts || fragmentLen < 1 || fragmentLen > MaxFragmentLen || messageLen < 1 {
		return nil, errors.New("fountain: series out of range")
	}
	if (messageLen+fragmentLen-1)/fragmentLen != parts {
		return nil, errors.New("fountain: part count does not follow from the lengths")
	}
	return &Decoder{
		parts:      parts,
		fragLen:    fragmentLen,
		messageLen: messageLen,
		checksum:   checksum,
		mixed:      make(map[string]*part),
		completed:  make(map[int]*part),
	}, nil
}

// Mix returns the data of frame seqNum of the series that carries message in
// parts fragments: one fragment for the first parts frames, the XOR of the
// selected fragments after them. It returns nil for a frame number or part
// count that selects nothing.
func Mix(message []byte, seqNum uint32, parts int) []byte {
	fragments, ok := Fragments(seqNum, parts, Checksum(message))
	if !ok {
		return nil
	}
	n := (len(message) + parts - 1) / parts
	payload := make([]byte, n)
	for _, idx := range fragments {
		start := idx * n
		if start > len(message) {
			continue
		}
		frag := message[start:]
		if len(frag) > len(payload) {
			frag = frag[:len(payload)]
		}
		for i, b := range frag {
			payload[i] = payload[i] ^ b
		}
	}
	return payload
}

// Progress estimates how far the decoder is, from 0 to 1.
func (d *Decoder) Progress() float64 {
	estimated := float64(d.parts) * 1.75
	p := float64(len(d.completed)+len(d.mixed)) / estimated
	if p > 1 {
		p = 1
	}
	return p
}

// Add takes the data of frame seqNum. The data must be exactly one fragment
// long.
func (d *Decoder) Add(seqNum uint32, data []byte) error {
	if len(data) != d.fragLen {
		return errors.New("fountain: frame of another fragment length")
	}
	if d.frames >= MaxFrames(d.parts) {
		return ErrTooManyFrames
	}
	fragments, ok := Fragments(seqNum, d.parts, d.checksum)
	if !ok {
		return errors.New("fountain: frame selects no fragments")
	}
	d.frames++
	d.queue = append(d.queue, &part{data: slices.Clone(data), fragments: fragments})

	for len(d.queue) > 0 {
		p := d.queue[len(d.queue)-1]
		d.queue = d.queue[:len(d.queue)-1]
		if len(p.fragments) == 1 {
			d.completed[p.fragments[0]] = p
			d.reduceMixed(p)
		} else {
			for _, other := range d.completed {
				reducePart(p, other)
			}
			for _, other := range d.mixed {
				reducePart(p, other)
			}
			if len(p.fragments) == 1 {
				d.queue = append(d.queue, p)
			} else {
				d.reduceMixed(p)
				d.mixed[mixedKey(p.fragments)] = p
			}
		}
	}
	return nil
}

func reducePart(a, b *part) {
	// return if b is not a strict subset of a.
	if len(b.fragments) >= len(a.fragments) {
		return
	}
	m := make(map[int]bool)
	for _, f := range a.fragments {
		m[f] = true
	}
	for _, f := range b.fragments {
		if !m[f] {
			return
		}
		delete(m, f)
	}

	// Subtract b from a.
	a.fragments = nil
	for f := range m {
		a.fragments = append(a.fragments, f)
	}
	for i := range a.data {
		a.data[i] ^= b.data[i]
	}
}

func (d *Decoder) reduceMixed(p *part) {
	for k, other := range d.mixed {
		delete(d.mixed, k)
		reducePart(other, p)
		if len(other.fragments) == 1 {
			d.queue = append(d.queue, other)
		} else {
			d.mixed[mixedKey(other.fragments)] = other
		}
	}
}

func mixedKey(ids []int) string {
	sort.Ints(ids)
	strs := make([]string, len(ids))
	for i, id := range ids {
		strs[i] = strconv.Itoa(id)
	}
	return strings.Join(strs, "|")
}

// Result returns the message once every fragment is known, and nil before
// that. A message that does not match the series' checksum is an error.
func (d *Decoder) Result() ([]byte, error) {
	if len(d.completed) != d.parts {
		return nil, nil
	}
	var sorted []*part
	for _, p := range d.completed {
		sorted = append(sorted, p)
	}
	slices.SortFunc(sorted, func(part1, part2 *part) int {
		return part1.fragments[0] - part2.fragments[0]
	})
	var msg []byte
	for _, p := range sorted {
		msg = append(msg, p.data...)
	}
	if len(msg) < d.messageLen {
		return nil, errors.New("fountain: message too short")
	}
	msg = msg[:d.messageLen]
	if Checksum(msg) != d.checksum {
		return nil, errors.New("fountain: mismatched checksum")
	}
	return msg, nil
}

// Checksum returns the CRC32 a series carries for its message.
func Checksum(data []byte) uint32 {
	return crc32.ChecksumIEEE(data)
}

// Fragments returns the indexes of the fragments that frame seqNum of a
// series of parts fragments mixes: one fragment for the first parts frames,
// a selection the standard derives from the frame number and the checksum
// after them. It reports false for a frame number or part count out of range
// and for a selection that cannot be made.
func Fragments(seqNum uint32, parts int, checksum uint32) ([]int, bool) {
	if seqNum < 1 || parts < 1 || parts > MaxParts {
		return nil, false
	}
	if seqNum <= uint32(parts) {
		return []int{int(seqNum - 1)}, true
	}
	seed := binary.BigEndian.AppendUint32(nil, seqNum)
	seed = binary.BigEndian.AppendUint32(seed, checksum)
	h := sha256.Sum256(seed)
	rng := new(xoshiro256.Source)
	rng.Seed(h)
	degree, ok := chooseDegree(parts, rng)
	if !ok {
		return nil, false
	}
	indexes := make([]int, parts)
	for i := range indexes {
		indexes[i] = i
	}
	shuffled, ok := shuffle(indexes, rng)
	if !ok {
		return nil, false
	}
	return shuffled[:degree], true
}

func shuffle(items []int, rng *xoshiro256.Source) ([]int, bool) {
	var result []int
	for len(items) > 0 {
		idx := rng.Intn(len(items))
		// The generator's float can round up to 1, which lands one past
		// the end.
		if idx >= len(items) {
			return nil, false
		}
		it := items[idx]
		items = append(items[:idx], items[idx+1:]...)
		result = append(result, it)
	}
	return result, true
}

func chooseDegree(seqLen int, rng *xoshiro256.Source) (int, bool) {
	probs := make([]float64, seqLen)
	for i := range probs {
		probs[i] = 1. / float64(i+1)
	}
	i, ok := sample(probs, rng.Float64)
	return i + 1, ok
}

func sample(probs []float64, rng func() float64) (int, bool) {
	var sum float64
	for _, p := range probs {
		sum += p
	}

	n := len(probs)
	P := make([]float64, n)
	for i, p := range probs {
		P[i] = p * float64(n) / sum
	}

	var S, L []int

	for i := n - 1; i >= 0; i-- {
		if P[i] < 1 {
			S = append(S, i)
		} else {
			L = append(L, i)
		}
	}

	probs = make([]float64, n)
	aliases := make([]int, n)
	for len(S) > 0 && len(L) > 0 {
		a := S[len(S)-1]
		S = S[:len(S)-1]
		g := L[len(L)-1]
		L = L[:len(L)-1]
		probs[a] = P[a]
		aliases[a] = g
		P[g] += P[a] - 1
		if P[g] < 1 {
			S = append(S, g)
		} else {
			L = append(L, g)
		}
	}

	for len(L) > 0 {
		g := L[len(L)-1]
		L = L[:len(L)-1]
		probs[g] = 1
	}

	for len(S) > 0 {
		a := S[len(S)-1]
		S = S[:len(S)-1]
		probs[a] = 1
	}

	r1 := rng()
	r2 := rng()
	i := int(float64(n) * r1)
	// The generator's float can round up to 1, which lands one past the end.
	if i >= n {
		return 0, false
	}
	if r2 < probs[i] {
		return i, true
	} else {
		return aliases[i], true
	}
}
