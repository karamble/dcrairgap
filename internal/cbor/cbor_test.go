// Copyright (c) 2015-2026 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package cbor

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestWriterMatchesRFC8949(t *testing.T) {
	tests := []struct {
		name  string
		write func(w *Writer)
		want  string
	}{
		{"zero", func(w *Writer) { w.Uint(0) }, "00"},
		{"23", func(w *Writer) { w.Uint(23) }, "17"},
		{"24", func(w *Writer) { w.Uint(24) }, "1818"},
		{"1000", func(w *Writer) { w.Uint(1000) }, "1903e8"},
		{"1000000", func(w *Writer) { w.Uint(1000000) }, "1a000f4240"},
		{"1000000000000", func(w *Writer) { w.Uint(1000000000000) }, "1b000000e8d4a51000"},
		{"-1", func(w *Writer) { w.Int(-1) }, "20"},
		{"-1000", func(w *Writer) { w.Int(-1000) }, "3903e7"},
		{"positive int", func(w *Writer) { w.Int(100) }, "1864"},
		{"bytes", func(w *Writer) { w.ByteString([]byte{1, 2, 3, 4}) }, "4401020304"},
		{"text", func(w *Writer) { w.Text("IETF") }, "6449455446"},
		{"array", func(w *Writer) { w.Array(3); w.Uint(1); w.Uint(2); w.Uint(3) }, "83010203"},
		{"false", func(w *Writer) { w.Bool(false) }, "f4"},
		{"true", func(w *Writer) { w.Bool(true) }, "f5"},
		{"null", func(w *Writer) { w.Null() }, "f6"},
	}
	for _, tc := range tests {
		var w Writer
		tc.write(&w)
		if got := hex.EncodeToString(w.Bytes()); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestReaderRoundTrip(t *testing.T) {
	var w Writer
	w.Array(7)
	w.Uint(1 << 40)
	w.Int(-5)
	w.ByteString([]byte{9, 8})
	w.Text("dcr")
	w.Bool(true)
	w.Null()
	w.Uint(7)

	r := NewReader(w.Bytes())
	if n, err := r.Array(); err != nil || n != 7 {
		t.Fatalf("array: %d %v", n, err)
	}
	if v, err := r.Uint(); err != nil || v != 1<<40 {
		t.Fatalf("uint: %d %v", v, err)
	}
	if v, err := r.Int(); err != nil || v != -5 {
		t.Fatalf("int: %d %v", v, err)
	}
	if v, err := r.ByteString(2); err != nil || !bytes.Equal(v, []byte{9, 8}) {
		t.Fatalf("bytes: %x %v", v, err)
	}
	if v, err := r.Text(3); err != nil || v != "dcr" {
		t.Fatalf("text: %q %v", v, err)
	}
	if v, err := r.Bool(); err != nil || !v {
		t.Fatalf("bool: %v %v", v, err)
	}
	if r.Done() {
		t.Fatal("done before the end")
	}
	if !r.Null() {
		t.Fatal("null not read")
	}
	if r.Null() {
		t.Fatal("an integer read as null")
	}
	if v, err := r.Uint(); err != nil || v != 7 {
		t.Fatalf("last: %d %v", v, err)
	}
	if !r.Done() {
		t.Fatal("not done at the end")
	}
}

func TestReaderRefusals(t *testing.T) {
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	tests := []struct {
		name string
		data string
		read func(r *Reader) error
	}{
		{"empty", "", func(r *Reader) error { _, err := r.Uint(); return err }},
		{"truncated head", "1903", func(r *Reader) error { _, err := r.Uint(); return err }},
		{"text as uint", "6161", func(r *Reader) error { _, err := r.Uint(); return err }},
		{"negative as uint", "20", func(r *Reader) error { _, err := r.Uint(); return err }},
		{"int over int64", "1bffffffffffffffff", func(r *Reader) error { _, err := r.Int(); return err }},
		{"bytes as text", "4161", func(r *Reader) error { _, err := r.Text(8); return err }},
		{"text as bytes", "6161", func(r *Reader) error { _, err := r.ByteString(8); return err }},
		{"bytes over max", "43010203", func(r *Reader) error { _, err := r.ByteString(2); return err }},
		{"truncated bytes", "430102", func(r *Reader) error { _, err := r.ByteString(8); return err }},
		{"invalid UTF-8", "62c328", func(r *Reader) error { _, err := r.Text(8); return err }},
		{"uint as bool", "01", func(r *Reader) error { _, err := r.Bool(); return err }},
		{"null as bool", "f6", func(r *Reader) error { _, err := r.Bool(); return err }},
		{"uint as array", "01", func(r *Reader) error { _, err := r.Array(); return err }},
		{"huge array", "9b00000000ffffffff", func(r *Reader) error { _, err := r.Array(); return err }},
		{"indefinite length", "9f01ff", func(r *Reader) error { _, err := r.Array(); return err }},
		{"skip truncated array", "8301", func(r *Reader) error { return r.Skip() }},
		{"skip truncated text", "6561", func(r *Reader) error { return r.Skip() }},
		{"skip tag", "c101", func(r *Reader) error { return r.Skip() }},
	}
	for _, tc := range tests {
		if err := tc.read(NewReader(unhex(tc.data))); err == nil {
			t.Errorf("%s: accepted", tc.name)
		}
	}
}

func TestByteStringIsCopied(t *testing.T) {
	data := []byte{0x42, 1, 2}
	b, err := NewReader(data).ByteString(2)
	if err != nil {
		t.Fatal(err)
	}
	data[1] = 9
	if b[0] != 1 {
		t.Fatal("byte string shares the input")
	}
}

func TestSkipRest(t *testing.T) {
	var w Writer
	w.Array(5)
	w.Uint(1)
	w.Text("later")
	w.Array(2)
	w.ByteString([]byte{1})
	w.Null()
	w.Bool(false)
	w.Int(-3)
	w.Uint(99)

	r := NewReader(w.Bytes())
	n, err := r.Array()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Uint(); err != nil {
		t.Fatal(err)
	}
	if err := r.SkipRest(n, 1); err != nil {
		t.Fatal(err)
	}
	if v, err := r.Uint(); err != nil || v != 99 {
		t.Fatalf("after skip: %d %v", v, err)
	}
	if !r.Done() {
		t.Fatal("not done")
	}
}
