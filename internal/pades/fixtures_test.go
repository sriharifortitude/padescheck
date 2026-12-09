package pades

import (
	"crypto"
	"os"
	"path/filepath"
	"testing"

	"github.com/sriharifortitude/padescheck/internal/testpdf"
)

// TestWriteFixtures writes signed files the generator makes to $PADESCHECK_FIXTURES, for
// scripts/differential.py to check against OpenSSL: the generator and the verifier are written
// by the same hand, and a bug they share would pass every test above.
func TestWriteFixtures(t *testing.T) {
	dir := os.Getenv("PADESCHECK_FIXTURES")
	if dir == "" {
		t.Skip("PADESCHECK_FIXTURES is not set")
	}
	signers(t)
	ed, err := testpdf.NewSigner("ed25519", "Dave Ed25519", keys.ca, false, false)
	if err != nil {
		t.Fatal(err)
	}
	one := func(s testpdf.Sig) func() *testpdf.File {
		return func() *testpdf.File {
			f := testpdf.Basic()
			f.SignField("Signature1", s)
			return f
		}
	}
	files := map[string]func() *testpdf.File{
		"ecdsa-sha256":      one(plain()),
		"ecdsa-sha384":      one(testpdf.Sig{Signer: keys.signer, CMS: testpdf.CMS{Hash: crypto.SHA384}}),
		"ecdsa-sha1":        one(testpdf.Sig{Signer: keys.signer, CMS: testpdf.CMS{Hash: crypto.SHA1}}),
		"rsa-pkcs1-sha256":  one(testpdf.Sig{Signer: keys.rsa}),
		"rsa-pss-sha256":    one(testpdf.Sig{Signer: keys.rsa, CMS: testpdf.CMS{PSS: true}}),
		"rsa-pss-sha512":    one(testpdf.Sig{Signer: keys.rsa, CMS: testpdf.CMS{PSS: true, Hash: crypto.SHA512}}),
		"ed25519":           one(testpdf.Sig{Signer: ed, CMS: testpdf.CMS{Hash: crypto.SHA512}}),
		"pkcs7-sha1":        one(testpdf.Sig{Signer: keys.signer, SubFilter: "adbe.pkcs7.sha1"}),
		"unsorted-attrs":    one(testpdf.Sig{Signer: keys.signer, CMS: testpdf.CMS{UnsortedAttrs: true}}),
		"wrong-digest":      one(testpdf.Sig{Signer: keys.signer, CMS: testpdf.CMS{WrongDigest: true}}),
		"signature-ts":      one(testpdf.Sig{Signer: keys.signer, CMS: testpdf.CMS{Timestamp: keys.tsa}}),
		"document-ts":       one(testpdf.Sig{Signer: keys.tsa, Timestamp: true}),
		"document-ts-other": one(testpdf.Sig{Signer: keys.tsa, Timestamp: true, Contents: func([]byte) []byte { return keys.tsa.TimestampToken([]byte("x"), crypto.SHA256) }}),
		"trailing-bytes":    one(testpdf.Sig{Signer: keys.signer, Contents: func(b []byte) []byte { return append(b, 1, 2, 3) }}),
		"tampered": func() *testpdf.File {
			f := one(plain())()
			f.Replace("(Pay 100 EUR)", "(Pay 900 EUR)")
			return f
		},
		"two-signatures-and-ts": func() *testpdf.File {
			f := one(plain())()
			f.SignField("Signature2", testpdf.Sig{Signer: keys.rsa, CMS: testpdf.CMS{PSS: true}})
			f.SignField("Timestamp", testpdf.Sig{Signer: keys.tsa, Timestamp: true})
			return f
		},
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, make := range files {
		if err := os.WriteFile(filepath.Join(dir, name+".pdf"), make().Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
