// Package testpdf writes small PDF files, with incremental updates, and signs them, for tests.
// It writes exactly what a test asks for, broken or not: a test that needs a /ByteRange
// pointing at the wrong bytes gets one.
package testpdf

import (
	"bytes"
	"encoding/asn1"
	"math/big"
	"sort"
)

// DER building blocks. Each returns a complete element.

func tlv(tag byte, parts ...[]byte) []byte {
	body := bytes.Join(parts, nil)
	out := []byte{tag}
	l := len(body)
	switch {
	case l < 0x80:
		out = append(out, byte(l))
	case l < 0x100:
		out = append(out, 0x81, byte(l))
	case l < 0x10000:
		out = append(out, 0x82, byte(l>>8), byte(l))
	default:
		out = append(out, 0x83, byte(l>>16), byte(l>>8), byte(l))
	}
	return append(out, body...)
}

func seq(parts ...[]byte) []byte { return tlv(0x30, parts...) }

// set encodes a SET OF with its elements sorted, as DER requires.
func set(parts ...[]byte) []byte {
	sorted := append([][]byte{}, parts...)
	sort.Slice(sorted, func(i, j int) bool { return bytes.Compare(sorted[i], sorted[j]) < 0 })
	return tlv(0x31, sorted...)
}

func explicit(n byte, parts ...[]byte) []byte { return tlv(0xa0|n, parts...) }

func oid(o asn1.ObjectIdentifier) []byte {
	b, err := asn1.Marshal(o)
	if err != nil {
		panic(err)
	}
	return b
}

func octets(b []byte) []byte { return tlv(0x04, b) }

func integer(v *big.Int) []byte {
	b, err := asn1.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func small(v int) []byte { return integer(big.NewInt(int64(v))) }

func null() []byte { return []byte{0x05, 0x00} }

func algID(o asn1.ObjectIdentifier, withNull bool) []byte {
	if withNull {
		return seq(oid(o), null())
	}
	return seq(oid(o))
}

func genTime(s string) []byte { return tlv(0x18, []byte(s)) }
