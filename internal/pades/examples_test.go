package pades

import (
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sriharifortitude/padescheck/internal/testpdf"
)

// TestWriteExamples writes the files the README's examples check (testdata/examples) to
// $PADESCHECK_EXAMPLES. They are made once and committed: each run makes new keys.
func TestWriteExamples(t *testing.T) {
	dir := os.Getenv("PADESCHECK_EXAMPLES")
	if dir == "" {
		t.Skip("PADESCHECK_EXAMPLES is not set")
	}
	signers(t)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name string, b []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: keys.ca.Cert.Raw}))
	sig := func(extra string) testpdf.Sig {
		return testpdf.Sig{Signer: keys.signer, Size: 3072, CMS: testpdf.CMS{Timestamp: keys.tsa}, Extra: extra}
	}

	// Signed, then timestamped: what a PAdES B-T signature with an archive timestamp looks like.
	f := testpdf.Basic()
	f.SignField("Approval", sig("/Reason (Approved) /M (D:20260115100000Z)"))
	f.SignField("Archive", testpdf.Sig{Signer: keys.tsa, Timestamp: true, Size: 2048})
	write("signed.pdf", f.Bytes())

	// A shadow attack ("hide-and-replace"): the signed revision holds a second content stream
	// no page uses; after signing, the page is pointed at it.
	f = testpdf.Basic()
	f.Put(7, testpdf.Stream("", "BT /F1 24 Tf 72 700 Td (Pay 900 EUR) Tj ET"))
	f.Commit(testpdf.Catalog)
	f.SignField("Approval", sig("/Reason (Approved)"))
	f.Put(testpdf.Page, strings.Replace(objBody(f, testpdf.Page), "/Contents 4 0 R", "/Contents 7 0 R", 1))
	f.Commit(testpdf.Catalog)
	write("shadow.pdf", f.Bytes())

	// Certified to allow form filling only, then annotated and given a new /Reason.
	f = testpdf.Basic()
	_, s := f.SignField("Certification", sig(fmt.Sprintf(certify, 2)+" /Reason (Contract v3)"))
	f.Annots = append(f.Annots, f.Add("<< /Type /Annot /Subtype /FreeText /Rect [72 690 300 730] /Contents (Pay 900 EUR) /DA (/Helv 24 Tf) >>"))
	f.PutPage()
	f.Put(s, strings.Replace(objBody(f, s), "/Reason (Contract v3)", "/Reason (Contract v4)", 1))
	f.Commit(testpdf.Catalog)
	write("certified-then-changed.pdf", f.Bytes())
}
