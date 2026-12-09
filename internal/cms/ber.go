// Package cms reads and verifies the CMS (RFC 5652) SignedData a PDF signature holds, and the
// RFC 3161 timestamp tokens inside it. It reads BER as well as DER, because signing software
// writes both, and keeps each element's bytes as received, because that is what was signed.
package cms

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"time"
)

const (
	classUniversal = 0
	classContext   = 2

	tagBoolean     = 1
	tagInteger     = 2
	tagBitString   = 3
	tagOctetString = 4
	tagNull        = 5
	tagOID         = 6
	tagSequence    = 16
	tagSet         = 17
	tagUTCTime     = 23
	tagGenTime     = 24
)

// maxNodeDepth bounds nesting, so a hostile encoding cannot exhaust the stack.
const maxNodeDepth = 64

// node is one BER element.
type node struct {
	class       int
	tag         int
	constructed bool
	// full is the whole element as received: identifier, length and contents.
	full []byte
	// content is the contents of a primitive or definite-length element.
	content []byte
	kids    []*node
	// der is false if this element or one inside it used an encoding DER forbids.
	der bool
}

func (n *node) is(class, tag int) bool { return n != nil && n.class == class && n.tag == tag }

// parseNode reads one element from b and returns it and the bytes after it.
func parseNode(b []byte, depth int) (*node, []byte, error) {
	if depth > maxNodeDepth {
		return nil, nil, errors.New("asn1: nested too deeply")
	}
	if len(b) < 2 {
		return nil, nil, errors.New("asn1: truncated element")
	}
	n := &node{der: true}
	i := 0
	n.class = int(b[0] >> 6)
	n.constructed = b[0]&0x20 != 0
	n.tag = int(b[0] & 0x1f)
	i++
	if n.tag == 0x1f {
		n.tag = 0
		for {
			if i >= len(b) || i > 5 {
				return nil, nil, errors.New("asn1: bad tag")
			}
			c := b[i]
			i++
			n.tag = n.tag<<7 | int(c&0x7f)
			if c&0x80 == 0 {
				break
			}
		}
		if n.tag < 0x1f {
			n.der = false
		}
	}
	if i >= len(b) {
		return nil, nil, errors.New("asn1: truncated length")
	}
	l := int(b[i])
	i++
	if l == 0x80 {
		if !n.constructed {
			return nil, nil, errors.New("asn1: indefinite length on a primitive element")
		}
		n.der = false
		rest := b[i:]
		for {
			if len(rest) >= 2 && rest[0] == 0 && rest[1] == 0 {
				rest = rest[2:]
				break
			}
			k, r, err := parseNode(rest, depth+1)
			if err != nil {
				return nil, nil, err
			}
			if !k.der {
				n.der = false
			}
			n.kids = append(n.kids, k)
			rest = r
		}
		n.full = b[:len(b)-len(rest)]
		return n, rest, nil
	}
	if l > 0x80 {
		nb := l & 0x7f
		if nb > 4 || i+nb > len(b) {
			return nil, nil, errors.New("asn1: bad length")
		}
		l = 0
		for j := 0; j < nb; j++ {
			l = l<<8 | int(b[i+j])
		}
		if l < 0x80 || b[i] == 0 {
			n.der = false
		}
		i += nb
	}
	if l < 0 || i+l > len(b) {
		return nil, nil, errors.New("asn1: element longer than its data")
	}
	n.content = b[i : i+l]
	n.full = b[:i+l]
	if n.constructed {
		rest := n.content
		for len(rest) > 0 {
			k, r, err := parseNode(rest, depth+1)
			if err != nil {
				return nil, nil, err
			}
			if !k.der {
				n.der = false
			}
			n.kids = append(n.kids, k)
			rest = r
		}
	}
	return n, b[i+l:], nil
}

// parseOne reads exactly one element; trailing bytes other than zero padding are an error.
func parseOne(b []byte) (*node, error) {
	n, rest, err := parseNode(b, 0)
	if err != nil {
		return nil, err
	}
	if len(bytes.Trim(rest, "\x00")) != 0 {
		return nil, errors.New("asn1: data after the element")
	}
	return n, nil
}

// Element splits b into its first BER element and what follows it. A PDF reserves more room
// in /Contents than the signature needs; what follows is usually zero padding.
func Element(b []byte) (elem, rest []byte, err error) {
	n, rest, err := parseNode(b, 0)
	if err != nil {
		return nil, nil, err
	}
	return n.full, rest, nil
}

// octets returns an OCTET STRING's value, joining the pieces of a constructed one.
func (n *node) octets() ([]byte, error) {
	if !n.is(classUniversal, tagOctetString) {
		return nil, errors.New("asn1: expected an OCTET STRING")
	}
	if !n.constructed {
		return n.content, nil
	}
	var out []byte
	for _, k := range n.kids {
		v, err := k.octets()
		if err != nil {
			return nil, err
		}
		out = append(out, v...)
	}
	return out, nil
}

func (n *node) oid() (asn1.ObjectIdentifier, error) {
	if !n.is(classUniversal, tagOID) || n.constructed || len(n.content) == 0 {
		return nil, errors.New("asn1: expected an OBJECT IDENTIFIER")
	}
	var o asn1.ObjectIdentifier
	// Build a DER form to hand to encoding/asn1: the length may have been written long.
	if _, err := asn1.Unmarshal(derOf(tagOID, n.content), &o); err != nil {
		return nil, err
	}
	return o, nil
}

func (n *node) integer() (*big.Int, error) {
	if !n.is(classUniversal, tagInteger) || n.constructed || len(n.content) == 0 {
		return nil, errors.New("asn1: expected an INTEGER")
	}
	v := new(big.Int).SetBytes(n.content)
	if n.content[0]&0x80 != 0 {
		v.Sub(v, new(big.Int).Lsh(big.NewInt(1), uint(8*len(n.content))))
	}
	return v, nil
}

// time reads a UTCTime or GeneralizedTime, with fractional seconds and offsets.
func (n *node) time() (time.Time, error) {
	if n == nil || n.class != classUniversal || n.constructed {
		return time.Time{}, errors.New("asn1: expected a time")
	}
	s := string(n.content)
	var layouts []string
	switch n.tag {
	case tagUTCTime:
		layouts = []string{"0601021504Z0700", "060102150405Z0700"}
	case tagGenTime:
		layouts = []string{"20060102150405Z0700", "20060102150405.999999999Z0700"}
	default:
		return time.Time{}, errors.New("asn1: expected a time")
	}
	for _, l := range layouts {
		if t, err := time.Parse(l, s); err == nil {
			if n.tag == tagUTCTime && t.Year() >= 2050 {
				t = t.AddDate(-100, 0, 0)
			}
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("asn1: cannot read time %q", s)
}

// derOf encodes a primitive universal element with a minimal length.
func derOf(tag int, content []byte) []byte {
	out := []byte{byte(tag)}
	return append(appendLength(out, len(content)), content...)
}

func appendLength(b []byte, l int) []byte {
	if l < 0x80 {
		return append(b, byte(l))
	}
	var tmp []byte
	for v := l; v > 0; v >>= 8 {
		tmp = append([]byte{byte(v)}, tmp...)
	}
	b = append(b, 0x80|byte(len(tmp)))
	return append(b, tmp...)
}

// algorithm is an AlgorithmIdentifier.
type algorithm struct {
	OID    asn1.ObjectIdentifier
	Params *node // nil if absent
}

func (n *node) algorithm() (algorithm, error) {
	if !n.is(classUniversal, tagSequence) || len(n.kids) == 0 {
		return algorithm{}, errors.New("asn1: expected an AlgorithmIdentifier")
	}
	o, err := n.kids[0].oid()
	if err != nil {
		return algorithm{}, err
	}
	a := algorithm{OID: o}
	if len(n.kids) > 1 && !n.kids[1].is(classUniversal, tagNull) {
		a.Params = n.kids[1]
	}
	return a, nil
}
