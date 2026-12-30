// Copyright (c) 2015-2026 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

// Package cbor is the small subset of CBOR the air-gap formats use: definite
// lengths, unsigned and negative integers, byte and text strings, arrays,
// booleans and null.
package cbor

import (
	"errors"
	"fmt"
	"unicode/utf8"
)

// Major types.
const (
	majorUint  = 0
	majorNeg   = 1
	majorBytes = 2
	majorText  = 3
	majorArray = 4
	majorMap   = 5
	majorOther = 7
)

const (
	simpleFalse = 20
	simpleTrue  = 21
	simpleNull  = 22
)

// maxArray bounds an array length read from untrusted input.
const maxArray = 1 << 20

// Writer appends CBOR items to a buffer.
type Writer struct {
	buf []byte
}

// Bytes returns the encoded items.
func (w *Writer) Bytes() []byte { return w.buf }

func (w *Writer) head(major byte, n uint64) {
	switch {
	case n < 24:
		w.buf = append(w.buf, major<<5|byte(n))
	case n <= 0xff:
		w.buf = append(w.buf, major<<5|24, byte(n))
	case n <= 0xffff:
		w.buf = append(w.buf, major<<5|25, byte(n>>8), byte(n))
	case n <= 0xffffffff:
		w.buf = append(w.buf, major<<5|26, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	default:
		w.buf = append(w.buf, major<<5|27, byte(n>>56), byte(n>>48), byte(n>>40), byte(n>>32),
			byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
}

// Uint writes an unsigned integer.
func (w *Writer) Uint(n uint64) { w.head(majorUint, n) }

// Int writes a signed integer.
func (w *Writer) Int(i int64) {
	if i >= 0 {
		w.head(majorUint, uint64(i))
		return
	}
	w.head(majorNeg, uint64(-(i + 1)))
}

// Array writes the head of an array of n items.
func (w *Writer) Array(n int) { w.head(majorArray, uint64(n)) }

// Map starts a map of n pairs.
func (w *Writer) Map(n int) { w.head(majorMap, uint64(n)) }

// ByteString writes a byte string.
func (w *Writer) ByteString(b []byte) {
	w.head(majorBytes, uint64(len(b)))
	w.buf = append(w.buf, b...)
}

// Text writes a text string.
func (w *Writer) Text(s string) {
	w.head(majorText, uint64(len(s)))
	w.buf = append(w.buf, s...)
}

// Bool writes a boolean.
func (w *Writer) Bool(b bool) {
	if b {
		w.buf = append(w.buf, majorOther<<5|simpleTrue)
		return
	}
	w.buf = append(w.buf, majorOther<<5|simpleFalse)
}

// Null writes null.
func (w *Writer) Null() { w.buf = append(w.buf, majorOther<<5|simpleNull) }

// Reader reads CBOR items from a buffer.
type Reader struct {
	buf []byte
	pos int
}

// NewReader returns a reader over b.
func NewReader(b []byte) *Reader { return &Reader{buf: b} }

// Done reports whether every byte was consumed.
func (r *Reader) Done() bool { return r.pos == len(r.buf) }

func (r *Reader) head() (byte, byte, uint64, error) {
	if r.pos >= len(r.buf) {
		return 0, 0, 0, errors.New("truncated CBOR")
	}
	ib := r.buf[r.pos]
	r.pos++
	major, ai := ib>>5, ib&0x1f
	switch {
	case ai < 24:
		return major, ai, uint64(ai), nil
	case ai <= 27:
		n := 1 << (ai - 24)
		if r.pos+n > len(r.buf) {
			return 0, 0, 0, errors.New("truncated CBOR head")
		}
		var v uint64
		for i := 0; i < n; i++ {
			v = v<<8 | uint64(r.buf[r.pos+i])
		}
		r.pos += n
		return major, ai, v, nil
	default:
		return 0, 0, 0, fmt.Errorf("unsupported CBOR additional info %d", ai)
	}
}

// Uint reads an unsigned integer.
func (r *Reader) Uint() (uint64, error) {
	major, _, v, err := r.head()
	if err != nil {
		return 0, err
	}
	if major != majorUint {
		return 0, fmt.Errorf("expected unsigned integer, got major %d", major)
	}
	return v, nil
}

// Int reads a signed integer.
func (r *Reader) Int() (int64, error) {
	major, _, v, err := r.head()
	if err != nil {
		return 0, err
	}
	if v > 1<<63-1 {
		return 0, errors.New("integer out of range")
	}
	switch major {
	case majorUint:
		return int64(v), nil
	case majorNeg:
		return -int64(v) - 1, nil
	}
	return 0, fmt.Errorf("expected integer, got major %d", major)
}

// Array reads the head of an array and returns its length.
func (r *Reader) Array() (int, error) {
	major, _, v, err := r.head()
	if err != nil {
		return 0, err
	}
	if major != majorArray {
		return 0, fmt.Errorf("expected array, got major %d", major)
	}
	if v > maxArray {
		return 0, errors.New("array too large")
	}
	return int(v), nil
}

func (r *Reader) str(major byte, max int) ([]byte, error) {
	got, _, v, err := r.head()
	if err != nil {
		return nil, err
	}
	if got != major {
		return nil, fmt.Errorf("expected major %d, got major %d", major, got)
	}
	if v > uint64(max) {
		return nil, fmt.Errorf("string too long (%d bytes)", v)
	}
	if v > uint64(len(r.buf)-r.pos) {
		return nil, errors.New("truncated string")
	}
	b := r.buf[r.pos : r.pos+int(v)]
	r.pos += int(v)
	return b, nil
}

// ByteString reads a byte string of at most max bytes.
func (r *Reader) ByteString(max int) ([]byte, error) {
	b, err := r.str(majorBytes, max)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), b...), nil
}

// Text reads a text string of at most max bytes.
func (r *Reader) Text(max int) (string, error) {
	b, err := r.str(majorText, max)
	if err != nil {
		return "", err
	}
	if !utf8.Valid(b) {
		return "", errors.New("invalid UTF-8 in text string")
	}
	return string(b), nil
}

// Bool reads a boolean.
func (r *Reader) Bool() (bool, error) {
	major, ai, _, err := r.head()
	if err != nil {
		return false, err
	}
	if major != majorOther || (ai != simpleFalse && ai != simpleTrue) {
		return false, errors.New("expected boolean")
	}
	return ai == simpleTrue, nil
}

// Null consumes a null and reports true, or leaves the reader untouched.
func (r *Reader) Null() bool {
	if r.pos < len(r.buf) && r.buf[r.pos] == majorOther<<5|simpleNull {
		r.pos++
		return true
	}
	return false
}

// Skip advances over one item of any supported shape, so a decoder can ignore
// fields appended by a later format version.
func (r *Reader) Skip() error {
	major, _, v, err := r.head()
	if err != nil {
		return err
	}
	switch major {
	case majorUint, majorNeg, majorOther:
		return nil
	case majorBytes, majorText:
		if v > uint64(len(r.buf)-r.pos) {
			return errors.New("truncated string in skip")
		}
		r.pos += int(v)
		return nil
	case majorArray:
		if v > uint64(len(r.buf)-r.pos) {
			return errors.New("truncated array in skip")
		}
		for i := uint64(0); i < v; i++ {
			if err := r.Skip(); err != nil {
				return err
			}
		}
		return nil
	case majorMap:
		if v > uint64(len(r.buf)-r.pos)/2 {
			return errors.New("truncated map in skip")
		}
		for i := uint64(0); i < 2*v; i++ {
			if err := r.Skip(); err != nil {
				return err
			}
		}
		return nil
	}
	return fmt.Errorf("cannot skip CBOR major %d", major)
}

// SkipRest skips the items left of an array of n items after read were read.
func (r *Reader) SkipRest(n, read int) error {
	for ; read < n; read++ {
		if err := r.Skip(); err != nil {
			return err
		}
	}
	return nil
}
