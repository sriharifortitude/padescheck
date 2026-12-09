package pades

import (
	"testing"

	"github.com/sriharifortitude/padescheck/internal/testpdf"
)

// FuzzCheck runs the whole check on arbitrary bytes: it must return, without a panic.
func FuzzCheck(f *testing.F) {
	signers(f)
	a := testpdf.Basic()
	a.SignField("Signature1", testpdf.Sig{Signer: keys.signer, Extra: "/Reason (seed)", Size: 1200})
	a.Put(testpdf.Content, testpdf.Stream("", "BT (changed) Tj ET"))
	a.Commit(testpdf.Catalog)
	a.SignField("Timestamp1", testpdf.Sig{Signer: keys.tsa, Timestamp: true, Size: 1200})
	f.Add(a.Bytes())
	b := testpdf.Basic()
	b.XrefStream = true
	b.SignField("Signature1", testpdf.Sig{Signer: keys.rsa, Size: 1200, Extra: "/Reference [<< /TransformMethod /DocMDP /TransformParams << /P 1 >> >>]"})
	f.Add(b.Bytes())
	f.Fuzz(func(t *testing.T, data []byte) {
		Check(data, Options{})
	})
}
