package pdf

import (
	"fmt"
	"strings"
	"testing"
)

func TestParseObject(t *testing.T) {
	cases := []struct{ in, want string }{
		{"42", "42"},
		{"-17", "-17"},
		{"+3", "3"},
		{"3.25", "3.25"},
		{"-.5", "-0.5"},
		{"4.", "4"},
		{"99999999999999999999", "1e+20"},
		{"true", "true"},
		{"null", "null"},
		{"/Name", "/Name"},
		{"/A#20B", "/A B"},
		{"/A#2", "/A#2"},
		{"/", "/"},
		{"12 0 R", "12 0 R"},
		{"12 0", "12"}, // no R: only the first number is read
		{"-1 0 R", "-1"},
		{"(a(b)c)", "(a(b)c)"},
		{`(a\)b)`, "(a)b)"},
		{`(\101\60x)`, "(A0x)"},
		{`(\0053)`, "(\x053)"},
		{"(a\r\nb)", "(a\nb)"},
		{"(a\rb)", "(a\nb)"},
		{"(a\\\r\nb)", "(ab)"},
		{`(\q)`, "(q)"},
		{"<48 65 6C6c6F>", "(Hello)"},
		{"<7>", "(p)"},
		{"[1 2 0 R /x]", "[1 2 0 R /x]"},
		{"<< /A 1 /B [true] >>", "<< /A 1 /B [true] >> "},
		{"<< /A 1 /A null >>", "<< >> "},
		{"<</A%comment\n1>>", "<< /A 1 >> "},
	}
	for _, c := range cases {
		o, err := ParseObject([]byte(c.in))
		if err != nil {
			t.Errorf("%q: %v", c.in, err)
			continue
		}
		if got := show(o); got != c.want {
			t.Errorf("%q: got %q, want %q", c.in, got, c.want)
		}
	}
}

// show writes an object in a fixed form for comparison.
func show(o Object) string {
	switch v := o.(type) {
	case Null:
		return "null"
	case Bool:
		return fmt.Sprint(bool(v))
	case Int:
		return fmt.Sprint(int64(v))
	case Real:
		return fmt.Sprint(float64(v))
	case Name:
		return "/" + string(v)
	case String:
		return "(" + string(v) + ")"
	case Ref:
		return v.String()
	case Array:
		parts := make([]string, len(v))
		for i, x := range v {
			parts[i] = show(x)
		}
		return "[" + strings.Join(parts, " ") + "]"
	case Dict:
		var b strings.Builder
		b.WriteString("<< ")
		for _, k := range v.Keys() {
			fmt.Fprintf(&b, "/%s %s ", k, show(v[k]))
		}
		b.WriteString(">> ")
		return b.String()
	}
	return fmt.Sprintf("%T", o)
}

func TestParseObjectErrors(t *testing.T) {
	for _, in := range []string{
		"",
		"1.2.3",
		"--1",
		".",
		"1e5",
		"(unterminated",
		"<4G>",
		"<41",
		"[1 2",
		"<< /A >>",
		"<< 1 2 >>",
		"<< /A 1 >",
		"foo",
		")",
		"4294967297 0 R",
		"1 65536 R",
		strings.Repeat("[", 300) + strings.Repeat("]", 300),
	} {
		if o, err := ParseObject([]byte(in)); err == nil {
			t.Errorf("%q: parsed as %s, want an error", in, show(o))
		}
	}
}

func TestDuplicateKeys(t *testing.T) {
	var dups []Name
	p := &parser{b: []byte("<< /Type /A /Type /B /X 1 >>"), dup: func(k Name, _ int64) { dups = append(dups, k) }}
	o, err := p.object()
	if err != nil {
		t.Fatal(err)
	}
	if d := o.(Dict); d.Name("Type") != "B" || len(dups) != 1 || dups[0] != "Type" {
		t.Errorf("got %s, duplicates %v", show(o), dups)
	}
}

func TestSpans(t *testing.T) {
	in := "<< /Contents <0011> /Inner << /Contents (x) >> /ByteRange [0 1 2 3] >>"
	p := &parser{b: []byte(in), spans: map[Name]Span{}}
	if _, err := p.object(); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[Name]string{"Contents": "<0011>", "ByteRange": "[0 1 2 3]", "Inner": "<< /Contents (x) >>"} {
		sp := p.spans[k]
		if got := in[sp.Start:sp.End]; got != want {
			t.Errorf("%s: span %q, want %q", k, got, want)
		}
	}
	if len(p.spans) != 3 {
		t.Errorf("spans %v: only the outer dictionary's values should be recorded", p.spans)
	}
}
