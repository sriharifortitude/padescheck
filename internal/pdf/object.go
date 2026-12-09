// Package pdf reads the object structure of a PDF file: its objects, its cross-reference
// sections and the revisions they make up. It does not render anything. It is written for
// checking signatures, so it keeps what a renderer would throw away (the byte position of a
// value, which revision defined an object) and is strict where a lenient reader would guess.
package pdf

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Object is one of Null, Bool, Int, Real, String, Name, Array, Dict, Ref or *Stream.
type Object any

// Null is the PDF null object.
type Null struct{}

// Bool is a PDF boolean.
type Bool bool

// Int is a PDF integer.
type Int int64

// Real is a PDF real number.
type Real float64

// String is a PDF string, literal or hexadecimal, with escapes decoded.
type String []byte

// Name is a PDF name without its slash, with #xx escapes decoded.
type Name string

// Array is a PDF array.
type Array []Object

// Dict is a PDF dictionary.
type Dict map[Name]Object

// Ref is an indirect reference, "Num Gen R".
type Ref struct {
	Num int
	Gen int
}

// Stream is a stream object: its dictionary and its bytes as stored (still encoded).
type Stream struct {
	Dict Dict
	Raw  []byte
	// Off is where the stream's bytes start in the file.
	Off int64
}

func (r Ref) String() string { return fmt.Sprintf("%d %d R", r.Num, r.Gen) }

// Name returns d[k] if it is a name, else "".
func (d Dict) Name(k Name) Name {
	n, _ := d[k].(Name)
	return n
}

// Keys returns the dictionary's keys in sorted order.
func (d Dict) Keys() []Name {
	ks := make([]Name, 0, len(d))
	for k := range d {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool { return ks[i] < ks[j] })
	return ks
}

// Format writes o in PDF syntax, shortened: strings longer than max bytes and stream data are
// elided. It is for messages, not for writing files.
func Format(o Object, max int) string {
	var b strings.Builder
	format(&b, o, max, 0)
	return b.String()
}

func format(b *strings.Builder, o Object, max, depth int) {
	if depth > 8 {
		b.WriteString("...")
		return
	}
	switch v := o.(type) {
	case nil, Null:
		b.WriteString("null")
	case Bool:
		b.WriteString(strconv.FormatBool(bool(v)))
	case Int:
		b.WriteString(strconv.FormatInt(int64(v), 10))
	case Real:
		b.WriteString(strconv.FormatFloat(float64(v), 'f', -1, 64))
	case String:
		s := []byte(v)
		cut := len(s) > max
		if cut {
			s = s[:max]
		}
		b.WriteByte('(')
		for _, c := range s {
			switch {
			case c == '(' || c == ')' || c == '\\':
				b.WriteByte('\\')
				b.WriteByte(c)
			case c >= 0x20 && c < 0x7f:
				b.WriteByte(c)
			default:
				fmt.Fprintf(b, "\\%03o", c)
			}
		}
		if cut {
			b.WriteString("...")
		}
		b.WriteByte(')')
	case Name:
		b.WriteByte('/')
		for i := 0; i < len(v); i++ {
			c := v[i]
			if c <= 0x20 || c >= 0x7f || c == '#' || isDelimiter(c) {
				fmt.Fprintf(b, "#%02X", c)
			} else {
				b.WriteByte(c)
			}
		}
	case Array:
		b.WriteByte('[')
		for i, e := range v {
			if i > 0 {
				b.WriteByte(' ')
			}
			if i >= 16 {
				b.WriteString("...")
				break
			}
			format(b, e, max, depth+1)
		}
		b.WriteByte(']')
	case Dict:
		b.WriteString("<<")
		for _, k := range v.Keys() {
			b.WriteByte(' ')
			format(b, k, max, depth+1)
			b.WriteByte(' ')
			format(b, v[k], max, depth+1)
		}
		b.WriteString(" >>")
	case Ref:
		b.WriteString(v.String())
	case *Stream:
		format(b, v.Dict, max, depth+1)
		fmt.Fprintf(b, " stream(%d bytes)", len(v.Raw))
	default:
		fmt.Fprintf(b, "%T", o)
	}
}
