package pades

import (
	"fmt"
	"strings"
	"testing"

	"github.com/sriharifortitude/padescheck/internal/testpdf"
)

// TestAnchorsCannotBeForged: an object is compared by identity only where it plays the same
// part in both revisions. Otherwise a later revision could list the page's content stream as
// an annotation, or as a signature field's value, and rewrite it unseen.
func TestAnchorsCannotBeForged(t *testing.T) {
	signers(t)
	cases := map[string]func(f *testpdf.File){
		"content stream listed as an annotation": func(f *testpdf.File) {
			rewriteContent(f)
			f.Put(testpdf.Page, strings.Replace(objBody(f, testpdf.Page), "/Annots [", "/Annots [4 0 R ", 1))
		},
		"content stream as a signature field's value": func(f *testpdf.File) {
			rewriteContent(f)
			n := f.Add("<< /FT /Sig /T (Decoy) /V 4 0 R >>")
			f.Put(testpdf.AcroForm, fmt.Sprintf("<< /Fields [%s %d 0 R] /SigFlags 3 >>", refList(f.Fields), n))
		},
		"font listed as an annotation": func(f *testpdf.File) {
			f.Put(testpdf.Font, "<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")
			f.Put(testpdf.Page, strings.Replace(objBody(f, testpdf.Page), "/Annots [", "/Annots [5 0 R ", 1))
		},
	}
	for name, forge := range cases {
		t.Run(name, func(t *testing.T) {
			f := testpdf.Basic()
			f.SignField("Signature1", plain())
			forge(f)
			f.Commit(testpdf.Catalog)
			rep := run(t, f, Options{})
			_, got := ids(rep)
			if len(got) == 0 || !has(got[0], "PAD020") {
				t.Errorf("got %v\n%s", got, dump(rep))
			}
		})
	}
}

func rewriteContent(f *testpdf.File) {
	f.Put(testpdf.Content, testpdf.Stream("", "BT /F1 24 Tf 72 700 Td (Pay 900 EUR) Tj ET"))
}

// TestAnchorPlantedBeforeSigning: the content stream was already listed in /Annots when the
// document was signed, so it plays the same part in both revisions; only dictionaries can be
// annotations, so it is still not compared by number alone.
func TestAnchorPlantedBeforeSigning(t *testing.T) {
	signers(t)
	f := testpdf.Basic()
	f.Annots = append(f.Annots, testpdf.Content) // SignField writes the page with it
	f.SignField("Signature1", plain())
	if !strings.Contains(objBody(f, testpdf.Page), "/Annots [4 0 R") {
		t.Fatal("the signed page does not list the content stream")
	}
	rewriteContent(f)
	f.Commit(testpdf.Catalog)
	rep := run(t, f, Options{})
	_, got := ids(rep)
	if len(got) == 0 || !has(got[0], "PAD020") {
		t.Errorf("got %v", got)
	}
}

// TestNonAnnotationPlantedBeforeSigning: a font listed in /Annots in the signed revision is
// still a font: rewriting it changes what the page shows.
func TestNonAnnotationPlantedBeforeSigning(t *testing.T) {
	signers(t)
	f := testpdf.Basic()
	f.Annots = append(f.Annots, testpdf.Font)
	f.SignField("Signature1", plain())
	f.Put(testpdf.Font, "<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")
	f.Commit(testpdf.Catalog)
	rep := run(t, f, Options{})
	_, got := ids(rep)
	if len(got) == 0 || !has(got[0], "PAD020") {
		t.Errorf("got %v", got)
	}
}
