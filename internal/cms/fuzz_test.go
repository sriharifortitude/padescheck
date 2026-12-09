package cms

import (
	"crypto"
	"testing"

	"github.com/sriharifortitude/padescheck/internal/testpdf"
)

// FuzzParse reads arbitrary bytes as a CMS signature and as a timestamp token and verifies
// them: it must return, without a panic.
func FuzzParse(f *testing.F) {
	signers(f)
	f.Add(keys.ec.Sign(content, testpdf.CMS{SigningTime: true, Timestamp: keys.tsa}))
	f.Add(keys.rsa.Sign(content, testpdf.CMS{PSS: true}))
	f.Add(keys.tsa.TimestampToken(content, crypto.SHA256))
	f.Fuzz(func(t *testing.T, b []byte) {
		Element(b)
		if sd, err := Parse(b); err == nil {
			for _, si := range sd.Signers {
				sd.Verify(si, content, nil)
				si.SigningTime()
				for _, tok := range si.TimestampTokens() {
					CheckTimestamp(tok, si.Signature)
				}
			}
		}
		CheckTimestamp(b, content)
	})
}
