package pades

import (
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/sriharifortitude/padescheck/internal/testpdf"
)

// keys are made once: RSA key generation is slow.
var keys struct {
	once                sync.Once
	ca, signer, other   *testpdf.Signer
	rsa, tsa, untrusted *testpdf.Signer
}

func signers(t testing.TB) {
	t.Helper()
	keys.once.Do(func() {
		must := func(s *testpdf.Signer, err error) *testpdf.Signer {
			if err != nil {
				panic(err)
			}
			return s
		}
		keys.ca = must(testpdf.NewSigner("ecdsa", "Test CA", nil, true, false))
		keys.signer = must(testpdf.NewSigner("ecdsa", "Alice Signer", keys.ca, false, false))
		keys.other = must(testpdf.NewSigner("ecdsa", "Bob Other", keys.ca, false, false))
		keys.rsa = must(testpdf.NewSigner("rsa", "Carol RSA", keys.ca, false, false))
		keys.tsa = must(testpdf.NewSigner("ecdsa", "Test TSA", keys.ca, false, true))
		keys.untrusted = must(testpdf.NewSigner("ecdsa", "Mallory", nil, false, false))
	})
}

func run(t *testing.T, f *testpdf.File, opt Options) *Report {
	t.Helper()
	rep, err := Check(f.Bytes(), opt)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	return rep
}

// ids lists the finding IDs, each once, of the report and of each signature.
func ids(rep *Report) (doc []string, sigs [][]string) {
	set := func(fs []Finding) []string {
		var out []string
		seen := map[string]bool{}
		for _, f := range fs {
			if !seen[f.ID] {
				seen[f.ID] = true
				out = append(out, f.ID)
			}
		}
		return out
	}
	doc = set(rep.Findings)
	for _, s := range rep.Signatures {
		sigs = append(sigs, set(s.Findings))
	}
	return doc, sigs
}

func dump(rep *Report) string {
	var b strings.Builder
	for _, f := range rep.Findings {
		fmt.Fprintf(&b, "doc %s %s %s\n", f.ID, f.Severity, f.Message)
	}
	for _, s := range rep.Signatures {
		fmt.Fprintf(&b, "sig %d intact=%v valid=%v changes=%v\n", s.N, s.Intact, s.Valid, s.Changes)
		for _, f := range s.Findings {
			fmt.Fprintf(&b, "  %s %s %s\n", f.ID, f.Severity, f.Message)
		}
	}
	for _, p := range rep.Problems {
		fmt.Fprintf(&b, "problem %s\n", p)
	}
	return b.String()
}

// expect checks the report's findings: doc lists the document's finding IDs; each of sigs the
// IDs of one signature, in order. Each signature's validity is checked against valid.
func expect(t *testing.T, rep *Report, doc []string, valid []bool, sigs ...[]string) {
	t.Helper()
	gotDoc, gotSigs := ids(rep)
	bad := fmt.Sprint(gotDoc) != fmt.Sprint(nonNil(doc)) || len(gotSigs) != len(sigs) || len(rep.Signatures) != len(valid)
	for i := 0; !bad && i < len(sigs); i++ {
		bad = fmt.Sprint(gotSigs[i]) != fmt.Sprint(nonNil(sigs[i])) || rep.Signatures[i].Valid != valid[i]
	}
	if bad {
		t.Errorf("findings: document %v, signatures %v; want document %v, signatures %v, valid %v\n%s", gotDoc, gotSigs, doc, sigs, valid, dump(rep))
	}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func plain() testpdf.Sig {
	return testpdf.Sig{Signer: keys.signer}
}

func TestCleanSignature(t *testing.T) {
	signers(t)
	for _, xs := range []bool{false, true} {
		f := testpdf.New()
		f.XrefStream = xs
		f.Put(testpdf.Catalog, "<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R >>")
		f.Put(testpdf.Pages, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
		f.Put(testpdf.Content, testpdf.Stream("", "BT (x) Tj ET"))
		f.Put(testpdf.Font, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
		f.PutPage()
		f.PutForm()
		f.Commit(testpdf.Catalog)
		f.SignField("Signature1", testpdf.Sig{Signer: keys.signer, Extra: "/Reason (approved) /M (D:20260115100000Z)"})
		rep := run(t, f, Options{})
		expect(t, rep, nil, []bool{true}, nil)
		s := rep.Signatures[0]
		if !s.Intact || !s.WholeFile || s.Reason != "approved" || s.Hash != "SHA-256" || !strings.Contains(s.Signer, "Alice Signer") {
			t.Errorf("xref stream %v: %+v", xs, s)
		}
	}
}

func TestRSASignature(t *testing.T) {
	signers(t)
	f := testpdf.Basic()
	f.SignField("Signature1", testpdf.Sig{Signer: keys.rsa, CMS: testpdf.CMS{Hash: crypto.SHA512}})
	rep := run(t, f, Options{})
	expect(t, rep, nil, []bool{true}, nil)
	if rep.Signatures[0].Hash != "SHA-512" {
		t.Errorf("hash %s", rep.Signatures[0].Hash)
	}
}

func TestNoSignatures(t *testing.T) {
	rep := run(t, testpdf.Basic(), Options{})
	expect(t, rep, []string{"PAD032"}, nil)
}

// TestCMSDefects checks each defect a signature's CMS can have.
func TestCMSDefects(t *testing.T) {
	signers(t)
	cases := []struct {
		name  string
		sig   testpdf.Sig
		valid bool
		want  []string
	}{
		{"wrong message digest", testpdf.Sig{CMS: testpdf.CMS{WrongDigest: true}}, false, []string{"PAD004"}},
		{"no certificates", testpdf.Sig{CMS: testpdf.CMS{NoCertificates: true}}, false, []string{"PAD014"}},
		{"attributes not in DER order", testpdf.Sig{CMS: testpdf.CMS{UnsortedAttrs: true}}, true, []string{"PAD009"}},
		{"SHA-1", testpdf.Sig{CMS: testpdf.CMS{Hash: crypto.SHA1}}, true, []string{"PAD011"}},
		{"signing certificate names another", testpdf.Sig{CMS: testpdf.CMS{SigningCertOf: &testpdf.Signer{}}}, true, []string{"PAD008"}},
		{"PAdES without signing certificate", testpdf.Sig{CMS: testpdf.CMS{NoSigningCert: true}}, true, []string{"PAD008"}},
		{"PKCS#7 without signing certificate", testpdf.Sig{SubFilter: "adbe.pkcs7.detached", CMS: testpdf.CMS{NoSigningCert: true}}, true, nil},
		{"PAdES with signing time", testpdf.Sig{CMS: testpdf.CMS{SigningTime: true}}, true, []string{"PAD013"}},
		{"detached that encapsulates", testpdf.Sig{CMS: testpdf.CMS{Encapsulate: []byte("other")}}, false, []string{"PAD004"}},
		{"adbe.pkcs7.sha1", testpdf.Sig{SubFilter: "adbe.pkcs7.sha1"}, true, []string{"PAD011"}},
		{"content type not id-data", testpdf.Sig{CMS: testpdf.CMS{ContentType: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 5}}}, false, []string{"PAD005"}},
		{"unknown SubFilter", testpdf.Sig{SubFilter: "x.custom"}, false, []string{"PAD006"}},
		{"bytes after the CMS", testpdf.Sig{Contents: func(b []byte) []byte { return append(b, 1, 2, 3) }}, true, []string{"PAD012"}},
		{"not ASN.1", testpdf.Sig{Contents: func(b []byte) []byte { return []byte{0x30, 0x84, 1} }}, false, []string{"PAD005"}},
		{"signature timestamp", testpdf.Sig{CMS: testpdf.CMS{Timestamp: keys.tsa}}, true, nil},
		{"timestamp of other data", testpdf.Sig{CMS: testpdf.CMS{Timestamp: keys.tsa, TimestampOtherData: true}}, true, []string{"PAD010"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := c.sig
			s.Signer = keys.signer
			if s.CMS.SigningCertOf != nil {
				s.CMS.SigningCertOf = keys.other
			}
			f := testpdf.Basic()
			f.SignField("Signature1", s)
			rep := run(t, f, Options{})
			expect(t, rep, nil, []bool{c.valid}, c.want)
		})
	}
}

func TestSignatureTimestampProvesTime(t *testing.T) {
	signers(t)
	f := testpdf.Basic()
	f.SignField("Signature1", testpdf.Sig{Signer: keys.signer, CMS: testpdf.CMS{Timestamp: keys.tsa}})
	s := run(t, f, Options{}).Signatures[0]
	if want := testpdf.Epoch.Add(3600e9).Format("2006-01-02T15:04:05Z"); s.TimeProved != want {
		t.Errorf("proved time %q, want %q", s.TimeProved, want)
	}
}

func TestDocumentTimestamp(t *testing.T) {
	signers(t)
	f := testpdf.Basic()
	f.SignField("Signature1", plain())
	f.SignField("Timestamp1", testpdf.Sig{Signer: keys.tsa, Timestamp: true})
	rep := run(t, f, Options{})
	expect(t, rep, nil, []bool{true, true}, []string{"PAD025"}, nil)
	if !rep.Signatures[1].Timestamp || rep.Signatures[1].TimeProved == "" {
		t.Errorf("%+v", rep.Signatures[1])
	}
	if c := rep.Signatures[0].Changes; len(c) != 1 || c[0].Category != LTV {
		t.Errorf("changes after the signature: %v", c)
	}

	// A token whose imprint is not the signed bytes' digest: it was made for another file.
	f = testpdf.Basic()
	other := keys.tsa.TimestampToken([]byte("another file"), crypto.SHA256)
	f.SignField("Timestamp1", testpdf.Sig{Signer: keys.tsa, Timestamp: true, Contents: func([]byte) []byte { return other }})
	expect(t, run(t, f, Options{}), nil, []bool{false}, []string{"PAD004"})
}

func TestTamperedAfterSigning(t *testing.T) {
	signers(t)
	f := testpdf.Basic()
	f.SignField("Signature1", plain())
	f.Replace("(Pay 100 EUR)", "(Pay 900 EUR)")
	expect(t, run(t, f, Options{}), nil, []bool{false}, []string{"PAD004"})
}

func TestChain(t *testing.T) {
	signers(t)
	roots := x509.NewCertPool()
	roots.AddCert(keys.ca.Cert)
	f := testpdf.Basic()
	f.SignField("Signature1", testpdf.Sig{Signer: keys.signer, CMS: testpdf.CMS{SigningTime: true}, SubFilter: "adbe.pkcs7.detached"})
	rep := run(t, f, Options{Roots: roots})
	expect(t, rep, nil, []bool{true}, nil)
	// The signing time is only claimed: the chain is checked now.
	if c := rep.Signatures[0].Chain; !strings.HasPrefix(c, "trusted at the current time") {
		t.Errorf("chain %q", c)
	}

	f = testpdf.Basic()
	f.SignField("Signature1", testpdf.Sig{Signer: keys.untrusted})
	rep = run(t, f, Options{Roots: roots})
	expect(t, rep, nil, []bool{true}, []string{"PAD040"})
}

func TestEncrypted(t *testing.T) {
	signers(t)
	f := testpdf.Basic()
	f.Put(20, "<< /Filter /Standard /V 2 /R 3 /Length 128 /P -4 /O <00> /U <00> >>")
	f.TrailerExtra = "/Encrypt 20 0 R /ID [<01> <01>]"
	f.SignField("Signature1", plain())
	expect(t, run(t, f, Options{}), []string{"PAD033"}, []bool{true}, nil)
}

// TestTimestampAuthorityTrust: with trust anchors, a timestamp proves its time only if its
// authority chains to one with the timestamping key usage. Anyone can make a token that
// verifies, and a proved time is what the signer's chain is checked at.
func TestTimestampAuthorityTrust(t *testing.T) {
	signers(t)
	rogue, err := testpdf.NewSigner("ecdsa", "Rogue TSA", nil, false, true)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(keys.ca.Cert)
	cases := []struct {
		name   string
		tsa    *testpdf.Signer
		proved bool
		want   []string
	}{
		{"trusted timestamping authority", keys.tsa, true, nil},
		{"self-made authority", rogue, false, []string{"PAD040"}},
		{"trusted, but not for timestamping", keys.other, false, []string{"PAD040"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := testpdf.Basic()
			f.SignField("Signature1", testpdf.Sig{Signer: keys.signer, CMS: testpdf.CMS{Timestamp: c.tsa}})
			f.SignField("Timestamp1", testpdf.Sig{Signer: c.tsa, Timestamp: true})
			rep := run(t, f, Options{Roots: roots})
			expect(t, rep, nil, []bool{true, true}, append(append([]string{}, c.want...), "PAD025"), c.want)
			s := rep.Signatures[0]
			if (s.TimeProved != "") != c.proved {
				t.Errorf("proved time %q", s.TimeProved)
			}
			basis := "trusted at the current time"
			if c.proved {
				basis = "trusted at the proved time"
			}
			if !strings.HasPrefix(s.Chain, basis) {
				t.Errorf("signer's chain %q, want %q", s.Chain, basis)
			}
			// The document timestamp proves its time only if its authority is trusted.
			if ts := rep.Signatures[1]; (ts.TimeProved != "") != c.proved {
				t.Errorf("document timestamp's proved time %q", ts.TimeProved)
			}
			// Without trust anchors nothing is checked, and the time is reported as the token gives it.
			if s := run(t, f, Options{}).Signatures[0]; s.TimeProved == "" || s.Chain != "not checked" {
				t.Errorf("without --trust: %q, %q", s.TimeProved, s.Chain)
			}
		})
	}
}

func TestPageListedTwice(t *testing.T) {
	signers(t)
	f := testpdf.Basic()
	f.SignField("Signature1", plain())
	f.Put(testpdf.Pages, "<< /Type /Pages /Kids [3 0 R 3 0 R] /Count 2 >>")
	f.Commit(testpdf.Catalog)
	rep := run(t, f, Options{})
	_, got := ids(rep)
	if len(got) != 1 || !has(got[0], "PAD021") {
		t.Errorf("got %v\n%s", got, dump(rep))
	}
}
