package pdf

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/sriharifortitude/padescheck/internal/testpdf"
)

func open(t *testing.T, b []byte) *Doc {
	t.Helper()
	d, err := Open(b)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return d
}

// ends returns the offsets just after each %%EOF line the builder wrote.
func ends(b []byte) []int64 {
	var out []int64
	for i := 0; ; {
		j := bytes.Index(b[i:], []byte("%%EOF\n"))
		if j < 0 {
			return out
		}
		i += j + len("%%EOF\n")
		out = append(out, int64(i))
	}
}

func TestRevisions(t *testing.T) {
	for _, xs := range []bool{false, true} {
		f := testpdf.Basic()
		f.XrefStream = xs
		f.Put(testpdf.Content, testpdf.Stream("", "BT (two) Tj ET"))
		f.Commit(testpdf.Catalog)
		f.Put(testpdf.Font, "<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")
		f.Commit(testpdf.Catalog)
		b := f.Bytes()
		d := open(t, b)
		if len(d.Sections) != 3 || len(d.Problems) != 0 {
			t.Errorf("xref stream %v: %d sections, problems %v", xs, len(d.Sections), d.Problems)
		}
		if got, want := fmt.Sprint(d.RevisionEnds()), fmt.Sprint(ends(b)); got != want {
			t.Errorf("revision ends %s, want %s", got, want)
		}
		font, _ := d.R(Ref{Num: testpdf.Font}).(Dict)
		if font.Name("BaseFont") != "Courier" {
			t.Errorf("font %v: the newest revision's object should win", font)
		}
		st, _ := d.R(Ref{Num: testpdf.Content}).(*Stream)
		if st == nil || string(st.Raw) != "BT (two) Tj ET" {
			t.Errorf("content %v", st)
		}
		// Each revision opens by itself.
		for i, end := range ends(b) {
			if r := open(t, b[:end]); len(r.Sections) != i+1 {
				t.Errorf("revision %d has %d sections", i+1, len(r.Sections))
			}
		}
	}
}

// TestRevisionEndsIgnoresEmbeddedEOF: a %%EOF inside a stream (an embedded PDF) is not a
// revision of this file.
func TestRevisionEndsIgnoresEmbeddedEOF(t *testing.T) {
	f := testpdf.Basic()
	f.Add(testpdf.Stream("/Type /EmbeddedFile", "%PDF-1.4\nxref\ntrailer\n<<>>\nstartxref\n9\n%%EOF\n"))
	f.Commit(testpdf.Catalog)
	b := f.Bytes()
	all := ends(b) // the first revision's, the embedded file's, the second revision's
	if len(all) != 3 {
		t.Fatalf("%d %%%%EOF lines", len(all))
	}
	if got, want := fmt.Sprint(open(t, b).RevisionEnds()), fmt.Sprint([]int64{all[0], all[2]}); got != want {
		t.Errorf("revision ends %s, want %s", got, want)
	}
}

// build writes a file from objects and an xref stream that the test lays out by hand.
func objStmFile() []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	objs := []string{"<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [] /Count 0 /Note (in a stream) >>"}
	head := fmt.Sprintf("1 0 2 %d ", len(objs[0])+1)
	body := head + objs[0] + " " + objs[1]
	off3 := b.Len()
	fmt.Fprintf(&b, "3 0 obj\n<< /Type /ObjStm /N 2 /First %d /Length %d >>\nstream\n%s\nendstream\nendobj\n", len(head), len(body), body)
	off4 := b.Len()
	rows := []byte{
		0, 0, 0, 0, 0, 0xff, 0xff,
		2, 0, 0, 0, 3, 0, 0,
		2, 0, 0, 0, 3, 0, 1,
		1, 0, 0, 0, byte(off3), 0, 0,
		1, 0, 0, 0, byte(off4), 0, 0,
	}
	fmt.Fprintf(&b, "4 0 obj\n<< /Type /XRef /Size 5 /W [1 4 2] /Root 1 0 R /Length %d >>\nstream\n", len(rows))
	b.Write(rows)
	fmt.Fprintf(&b, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", off4)
	return b.Bytes()
}

func TestObjectStream(t *testing.T) {
	d := open(t, objStmFile())
	cat, err := d.Catalog()
	if err != nil {
		t.Fatal(err)
	}
	pages, _ := d.R(cat["Pages"]).(Dict)
	if s, _ := pages["Note"].(String); string(s) != "in a stream" {
		t.Errorf("pages %v", pages)
	}
	if !d.InObjectStream(Ref{Num: 2}) {
		t.Error("object 2 should be in an object stream")
	}
	if _, _, err := d.DictWithSpans(Ref{Num: 2}); err == nil || !strings.Contains(err.Error(), "object stream") {
		t.Errorf("DictWithSpans: %v", err)
	}
	if o, _ := d.Get(Ref{Num: 2, Gen: 1}); o != (Null{}) {
		t.Errorf("a generation other than 0 in an object stream should be null, got %v", o)
	}
}

func TestRepairs(t *testing.T) {
	good := testpdf.Basic()
	good.Put(testpdf.Content, testpdf.Stream("", "BT (two) Tj ET"))
	good.Commit(testpdf.Catalog)
	b := good.Bytes()
	last := bytes.LastIndex(b, []byte("startxref\n")) + len("startxref\n")
	lastOff := string(b[last : last+bytes.IndexByte(b[last:], '\n')])
	prev := bytes.LastIndex(b, []byte("/Prev "))
	prevOff := string(b[prev+6 : prev+6+bytes.IndexByte(b[prev+6:], ' ')])

	cases := []struct {
		name, old, new, problem string
	}{
		{"startxref off by one", "startxref\n" + lastOff + "\n%%EOF\n", fmt.Sprintf("startxref\n%0*s\n%%%%EOF\n", len(lastOff), bump(lastOff)), "startxref gives offset"},
		{"startxref past the end", "startxref\n" + lastOff + "\n%%EOF\n", "startxref\n99999999\n%%EOF\n", "startxref gives offset"},
		{"/Prev loops to itself", "/Prev " + prevOff + " ", "/Prev " + lastOff + " ", "/Prev gives offset"},
		{"/Prev 0", "/Prev " + prevOff + " ", "/Prev 0 " + strings.Repeat(" ", len(prevOff)-1), "/Prev gives offset"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := string(b)
			i := strings.LastIndex(s, c.old)
			if i < 0 {
				t.Fatalf("%q not in the file", c.old)
			}
			d := open(t, []byte(s[:i]+c.new+s[i+len(c.old):]))
			if len(d.Problems) == 0 || !strings.Contains(d.Problems[0], c.problem) {
				t.Errorf("problems %v, want one with %q", d.Problems, c.problem)
			}
			if _, err := d.Catalog(); err != nil {
				t.Errorf("catalog: %v", err)
			}
		})
	}
}

func bump(s string) string {
	var n int
	fmt.Sscan(s, &n)
	return fmt.Sprint(n + 1)
}

func TestWrongObjectOffset(t *testing.T) {
	f := testpdf.Basic()
	b := f.Bytes()
	// Shift every object after the header by two bytes that are not white space; the xref
	// offsets now all miss.
	i := bytes.Index(b, []byte("1 0 obj"))
	shifted := append(append(append([]byte{}, b[:i]...), "] "...), b[i:]...)
	// Keep startxref pointing at the moved table.
	s := string(shifted)
	k := strings.LastIndex(s, "startxref\n") + len("startxref\n")
	old := s[k : k+strings.IndexByte(s[k:], '\n')]
	s = s[:k] + bump(bump(old)) + s[k+len(old):]
	d := open(t, []byte(s))
	if _, err := d.Catalog(); err != nil {
		t.Fatal(err)
	}
	if len(d.Problems) == 0 || !strings.Contains(strings.Join(d.Problems, "\n"), "cross-reference offset") {
		t.Errorf("problems %v", d.Problems)
	}
}

func TestGenerationMismatch(t *testing.T) {
	d := open(t, testpdf.Basic().Bytes())
	if o, err := d.Get(Ref{Num: testpdf.Catalog, Gen: 1}); err != nil || o != (Null{}) {
		t.Errorf("got %v, %v; want null", o, err)
	}
	if _, _, err := d.DictWithSpans(Ref{Num: testpdf.Catalog, Gen: 1}); err == nil {
		t.Error("DictWithSpans should refuse another generation")
	}
	if _, _, err := d.DictWithSpans(Ref{Num: 99}); err == nil {
		t.Error("DictWithSpans should refuse a missing object")
	}
}

func TestSelfReference(t *testing.T) {
	f := testpdf.New()
	f.Put(1, "<< /Type /Catalog /Pages 2 0 R >>")
	f.Put(2, "<< /Type /Pages /Kids [] /Count 0 >>")
	f.Put(3, "<< /Length 3 0 R >>\nstream\nabc\nendstream")
	f.Put(4, "[4 0 R 5 0 R]")
	f.Put(5, "<< /Self 5 0 R /Up 4 0 R >>")
	f.Commit(1)
	d := open(t, f.Bytes())
	// A stream whose /Length is the stream itself: reading it must end, with the data or an
	// error, not recurse.
	if o, err := d.Get(Ref{Num: 3}); err == nil {
		if st, ok := o.(*Stream); !ok || string(st.Raw) != "abc" {
			t.Errorf("got %v", o)
		}
	}
	// Objects that refer to each other resolve one level at a time.
	if a, _ := d.R(Ref{Num: 4}).(Array); len(a) != 2 {
		t.Errorf("got %v", a)
	}
}

func TestNotPDF(t *testing.T) {
	for _, in := range []string{"", "hello", "%PDF-1.7\n", "%PDF-1.7\nstartxref\n", "%PDF-1.7\nstartxref\n5\n%%EOF"} {
		if _, err := Open([]byte(in)); err == nil {
			t.Errorf("%q opened", in)
		}
	}
}
