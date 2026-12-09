package cms

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sriharifortitude/padescheck/internal/testpdf"
)

var keys struct {
	once                    sync.Once
	ec, rsa, ed, tsa, other *testpdf.Signer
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
		keys.ec = must(testpdf.NewSigner("ecdsa", "EC", nil, false, false))
		keys.rsa = must(testpdf.NewSigner("rsa", "RSA", nil, false, false))
		keys.ed = must(testpdf.NewSigner("ed25519", "Ed", nil, false, false))
		keys.tsa = must(testpdf.NewSigner("ecdsa", "TSA", nil, false, true))
		keys.other = must(testpdf.NewSigner("ecdsa", "Other", nil, false, false))
	})
}

func parse(t *testing.T, der []byte) (*SignedData, *SignerInfo) {
	t.Helper()
	sd, err := Parse(der)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(sd.Signers) != 1 {
		t.Fatalf("%d signers", len(sd.Signers))
	}
	return sd, sd.Signers[0]
}

var content = []byte("the bytes a /ByteRange covers")

func TestVerifyAlgorithms(t *testing.T) {
	signers(t)
	cases := []struct {
		name string
		s    *testpdf.Signer
		o    testpdf.CMS
	}{
		{"ECDSA SHA-256", keys.ec, testpdf.CMS{}},
		{"ECDSA SHA-384", keys.ec, testpdf.CMS{Hash: crypto.SHA384}},
		{"ECDSA SHA-1", keys.ec, testpdf.CMS{Hash: crypto.SHA1}},
		{"RSA PKCS#1 SHA-256", keys.rsa, testpdf.CMS{}},
		{"RSA PKCS#1 SHA-512", keys.rsa, testpdf.CMS{Hash: crypto.SHA512}},
		{"RSA PSS SHA-256", keys.rsa, testpdf.CMS{PSS: true}},
		{"RSA PSS SHA-384", keys.rsa, testpdf.CMS{PSS: true, Hash: crypto.SHA384}},
		{"Ed25519 SHA-512", keys.ed, testpdf.CMS{Hash: crypto.SHA512}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sd, si := parse(t, c.s.Sign(content, c.o))
			if !sd.DER || !sd.IsData() || sd.Content != nil {
				t.Errorf("DER %v, data %v, content %v", sd.DER, sd.IsData(), sd.Content)
			}
			v := sd.Verify(si, content, nil)
			if !v.OK() || v.ReEncoded || v.SigningCertRef != "v2" || !v.SigningCertMatch {
				t.Errorf("%+v", v)
			}
			want := c.o.Hash
			if want == 0 {
				want = crypto.SHA256
			}
			if v.Hash != want {
				t.Errorf("hash %v, want %v", v.Hash, want)
			}
			// The same signature over other bytes fails on the digest.
			if v := sd.Verify(si, []byte("other bytes"), nil); v.OK() || v.DigestOK || !v.SignatureOK {
				t.Errorf("other content: %+v", v)
			}
		})
	}
}

func TestVerifyFailures(t *testing.T) {
	signers(t)
	// A flipped bit in the signature value.
	der := keys.rsa.Sign(content, testpdf.CMS{})
	sd, si := parse(t, der)
	si.Signature[len(si.Signature)/2] ^= 1
	if v := sd.Verify(si, content, nil); v.OK() || v.SignatureOK || v.Err == nil {
		t.Errorf("flipped signature: %+v", v)
	}

	// No certificate, then given as an extra one.
	sd, si = parse(t, keys.ec.Sign(content, testpdf.CMS{NoCertificates: true}))
	if v := sd.Verify(si, content, nil); !errors.Is(v.Err, ErrNoCertificate) {
		t.Errorf("no certificate: %+v", v)
	}
	if v := sd.Verify(si, content, []*x509.Certificate{keys.ec.Cert}); !v.OK() {
		t.Errorf("certificate given: %+v", v)
	}

	// The content-type attribute names another type than the content has.
	sd, si = parse(t, keys.ec.Sign(content, testpdf.CMS{ContentTypeAttr: oidTSTInfo}))
	if v := sd.Verify(si, content, nil); v.OK() || v.Err == nil || !strings.Contains(v.Err.Error(), "content-type") {
		t.Errorf("content-type attribute: %+v", v)
	}

	// The signing-certificate attribute names another certificate.
	sd, si = parse(t, keys.ec.Sign(content, testpdf.CMS{SigningCertOf: keys.other}))
	if v := sd.Verify(si, content, nil); !v.OK() || v.SigningCertMatch {
		t.Errorf("other signing certificate: %+v", v)
	}
	sd, si = parse(t, keys.ec.Sign(content, testpdf.CMS{NoSigningCert: true}))
	if v := sd.Verify(si, content, nil); !v.OK() || v.SigningCertRef != "" {
		t.Errorf("no signing certificate: %+v", v)
	}
}

func TestSignedAttributesOrder(t *testing.T) {
	signers(t)
	sd, si := parse(t, keys.ec.Sign(content, testpdf.CMS{UnsortedAttrs: true, SigningTime: true}))
	v := sd.Verify(si, content, nil)
	if !v.OK() || !v.ReEncoded {
		t.Errorf("%+v", v)
	}
	if !si.HasSigningTime() {
		t.Error("no signing time")
	}
	if tm, ok := si.SigningTime(); !ok || !tm.Equal(testpdf.Epoch) {
		t.Errorf("signing time %v", tm)
	}
}

// toBER rewrites the outer levels of a DER element with indefinite lengths, as some signing
// libraries write CMS.
func toBER(t *testing.T, der []byte, levels int) []byte {
	t.Helper()
	tag := der[0]
	n, hdr := 0, 2
	switch l := der[1]; {
	case l < 0x80:
		n = int(l)
	default:
		k := int(l & 0x7f)
		hdr += k
		for _, c := range der[2 : 2+k] {
			n = n<<8 | int(c)
		}
	}
	body := der[hdr : hdr+n]
	if levels == 0 || tag&0x20 == 0 {
		return der[:hdr+n]
	}
	out := []byte{tag, 0x80}
	for len(body) > 0 {
		kid := toBER(t, body, levels-1)
		_, rest := split(body)
		out = append(out, kid...)
		body = rest
	}
	return append(out, 0, 0)
}

func split(der []byte) ([]byte, []byte) {
	n, hdr := 0, 2
	if l := der[1]; l < 0x80 {
		n = int(l)
	} else {
		k := int(l & 0x7f)
		hdr += k
		for _, c := range der[2 : 2+k] {
			n = n<<8 | int(c)
		}
	}
	return der[:hdr+n], der[hdr+n:]
}

func TestBER(t *testing.T) {
	signers(t)
	der := keys.ec.Sign(content, testpdf.CMS{})
	ber := toBER(t, der, 3) // ContentInfo, [0], SignedData
	if bytes.Equal(ber, der) {
		t.Fatal("not rewritten")
	}
	sd, si := parse(t, ber)
	if sd.DER {
		t.Error("BER read as DER")
	}
	if v := sd.Verify(si, content, nil); !v.OK() || v.ReEncoded {
		t.Errorf("%+v", v)
	}
	elem, rest, err := Element(append(append([]byte{}, ber...), 0, 0, 0, 7))
	if err != nil || !bytes.Equal(elem, ber) || !bytes.Equal(rest, []byte{0, 0, 0, 7}) {
		t.Errorf("Element: %d bytes, rest %v, %v", len(elem), rest, err)
	}
}

func TestParseErrors(t *testing.T) {
	signers(t)
	der := keys.ec.Sign(content, testpdf.CMS{})
	deep := bytes.Repeat([]byte{0x30, 0x80}, 200)
	for name, in := range map[string][]byte{
		"empty":            nil,
		"truncated":        der[:len(der)-10],
		"trailing garbage": append(append([]byte{}, der...), 1),
		"not SignedData":   {0x30, 0x03, 0x06, 0x01, 0x00},
		"nested too deep":  append(deep, make([]byte, 400)...),
		"length overflow":  {0x30, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"primitive indef":  {0x04, 0x80, 0x00, 0x00},
	} {
		if _, err := Parse(in); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	// Zero padding after the signature is allowed: /Contents always has some.
	if _, err := Parse(append(append([]byte{}, der...), 0, 0, 0)); err != nil {
		t.Errorf("zero padding: %v", err)
	}
}

func TestTimestamp(t *testing.T) {
	signers(t)
	tok := keys.tsa.TimestampToken(content, crypto.SHA256)
	ts, err := CheckTimestamp(tok, content)
	if err != nil {
		t.Fatal(err)
	}
	if !ts.OK() || !ts.ImprintOK || ts.Info.Hash != crypto.SHA256 || !ts.Info.GenTime.Equal(testpdf.Epoch.Add(time.Hour)) || ts.Info.Serial.Int64() != 7 {
		t.Errorf("%+v %+v", ts.Verification, ts.Info)
	}
	if ts, err := CheckTimestamp(tok, []byte("other")); err != nil || ts.ImprintOK {
		t.Errorf("other data: imprint ok %v, %v", ts.ImprintOK, err)
	}
	if _, err := CheckTimestamp(keys.ec.Sign(content, testpdf.CMS{}), content); err == nil || !strings.Contains(err.Error(), "TSTInfo") {
		t.Errorf("a signature is not a token: %v", err)
	}
}

func TestSignatureTimestampToken(t *testing.T) {
	signers(t)
	_, si := parse(t, keys.ec.Sign(content, testpdf.CMS{Timestamp: keys.tsa}))
	toks := si.TimestampTokens()
	if len(toks) != 1 {
		t.Fatalf("%d tokens", len(toks))
	}
	ts, err := CheckTimestamp(toks[0], si.Signature)
	if err != nil || !ts.OK() || !ts.ImprintOK {
		t.Errorf("%+v, %v", ts, err)
	}
}

func TestTimes(t *testing.T) {
	for in, want := range map[string]string{
		"\x17\x0d500101000000Z":       "1950-01-01T00:00:00Z",
		"\x17\x0d491231235959Z":       "2049-12-31T23:59:59Z",
		"\x18\x0f20260115100000Z":     "2026-01-15T10:00:00Z",
		"\x18\x1120260115100000.5Z":   "2026-01-15T10:00:00.5Z",
		"\x18\x1320260115100000+0100": "2026-01-15T09:00:00Z",
	} {
		n, err := parseOne([]byte(in))
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		got, err := n.time()
		if err != nil || got.UTC().Format(time.RFC3339Nano) != want {
			t.Errorf("%q: got %v, %v; want %s", in, got, err, want)
		}
	}
}
