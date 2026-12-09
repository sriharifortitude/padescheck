package pdf

import (
	"testing"

	"github.com/sriharifortitude/padescheck/internal/testpdf"
)

// FuzzOpen reads arbitrary bytes as a PDF and resolves every object: it must return, without
// a panic, whatever the bytes are.
func FuzzOpen(f *testing.F) {
	basic := testpdf.Basic()
	f.Add(basic.Bytes())
	basic.XrefStream = true
	basic.Put(testpdf.Content, testpdf.Stream("/Filter /ASCIIHexDecode", "4142>"))
	basic.Commit(testpdf.Catalog)
	f.Add(basic.Bytes())
	f.Add(objStmFile())
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := Open(b)
		if err != nil {
			return
		}
		d.Catalog()
		d.RevisionEnds()
		for _, n := range d.Objects() {
			o, err := d.Get(Ref{Num: n})
			if err != nil {
				continue
			}
			if s, ok := o.(*Stream); ok {
				Decode(s)
			}
			d.DictWithSpans(Ref{Num: n})
		}
	})
}

func FuzzParseObject(f *testing.F) {
	for _, s := range []string{"<< /A [1 2 0 R (x) <41>] /B << /C true >> >>", `(a\)\101)`, "/N#41", "-.5"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		ParseObject(b)
	})
}
