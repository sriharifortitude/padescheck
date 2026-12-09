package testpdf

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha1" // registered for crypto.Hash.New
	_ "crypto/sha256"
	_ "crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"sync/atomic"
	"time"
)

var (
	oidSignedData   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidData         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidTSTInfo      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidContentType  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMsgDigest    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSigningTime  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}
	oidSigningCert2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
	oidTimestamp    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 14}
	oidTSAPolicy    = asn1.ObjectIdentifier{1, 2, 3, 4, 1}
)

var digestOIDs = map[crypto.Hash]asn1.ObjectIdentifier{
	crypto.SHA1:   {1, 3, 14, 3, 2, 26},
	crypto.SHA256: {2, 16, 840, 1, 101, 3, 4, 2, 1},
	crypto.SHA384: {2, 16, 840, 1, 101, 3, 4, 2, 2},
	crypto.SHA512: {2, 16, 840, 1, 101, 3, 4, 2, 3},
}

var ecdsaOIDs = map[crypto.Hash]asn1.ObjectIdentifier{
	crypto.SHA1:   {1, 2, 840, 10045, 4, 1},
	crypto.SHA256: {1, 2, 840, 10045, 4, 3, 2},
	crypto.SHA384: {1, 2, 840, 10045, 4, 3, 3},
	crypto.SHA512: {1, 2, 840, 10045, 4, 3, 4},
}

var rsaOIDs = map[crypto.Hash]asn1.ObjectIdentifier{
	crypto.SHA1:   {1, 2, 840, 113549, 1, 1, 5},
	crypto.SHA256: {1, 2, 840, 113549, 1, 1, 11},
	crypto.SHA384: {1, 2, 840, 113549, 1, 1, 12},
	crypto.SHA512: {1, 2, 840, 113549, 1, 1, 13},
}

// Signer is a key and its certificate.
type Signer struct {
	Key  crypto.Signer
	Cert *x509.Certificate
}

// Epoch is the fixed time test certificates and signatures use, so output is reproducible
// apart from the signatures themselves.
var Epoch = time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC)

var serial atomic.Int64

// NewSigner makes a key of the given kind ("ecdsa", "rsa" or "ed25519") and a certificate for
// it, issued by parent (self-signed if parent is nil). tsa makes it a timestamping
// certificate; ca a CA.
func NewSigner(kind, name string, parent *Signer, ca, tsa bool) (*Signer, error) {
	var key crypto.Signer
	var err error
	switch kind {
	case "rsa":
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	case "ed25519":
		_, key, err = ed25519.GenerateKey(rand.Reader)
	default:
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100 + serial.Add(1)),
		Subject:               pkix.Name{CommonName: name, Organization: []string{"padescheck tests"}},
		NotBefore:             Epoch.AddDate(-1, 0, 0),
		NotAfter:              Epoch.AddDate(80, 0, 0), // chains are checked now, not at Epoch
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
		BasicConstraintsValid: true,
	}
	if ca {
		tmpl.IsCA = true
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}
	if tsa {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}
	}
	issuer, signer := tmpl, key
	if parent != nil {
		issuer, signer = parent.Cert, parent.Key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, key.Public(), signer)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &Signer{Key: key, Cert: cert}, nil
}

// CMS says how to build a signature. The zero value is a plain PAdES baseline signature:
// SHA-256, content-type, message-digest and signing-certificate-v2 signed attributes, the
// signer's certificate included.
type CMS struct {
	Hash               crypto.Hash
	SigningTime        bool    // add a signing-time attribute
	NoSigningCert      bool    // leave out signing-certificate-v2
	SigningCertOf      *Signer // name this signer's certificate in signing-certificate-v2
	NoCertificates     bool    // leave the certificates out
	Extra              []*x509.Certificate
	UnsortedAttrs      bool   // write the signed attributes out of DER order, signing the DER
	Encapsulate        []byte // encapsulate this as the content
	WrongDigest        bool   // put a digest of other bytes in message-digest
	Timestamp          *Signer
	TimestampOtherData bool // the signature timestamp stamps other bytes
	PSS                bool // sign with RSASSA-PSS (an RSA key only)
	// ContentType replaces id-data as the encapsulated content type, in the content and in the
	// content-type attribute; ContentTypeAttr replaces it in the attribute only.
	ContentType, ContentTypeAttr asn1.ObjectIdentifier
}

func hashOf(h crypto.Hash, b []byte) []byte {
	w := h.New()
	w.Write(b)
	return w.Sum(nil)
}

func attr(t asn1.ObjectIdentifier, values ...[]byte) []byte { return seq(oid(t), set(values...)) }

func utcTime(t time.Time) []byte { return tlv(0x17, []byte(t.UTC().Format("060102150405Z"))) }

// Sign makes a CMS SignedData over content.
func (s *Signer) Sign(content []byte, o CMS) []byte {
	if o.ContentType != nil {
		return s.signAs(o.ContentType, content, o)
	}
	return s.signAs(oidData, content, o)
}

func (s *Signer) signAs(ct asn1.ObjectIdentifier, content []byte, o CMS) []byte {
	h := o.Hash
	if h == 0 {
		h = crypto.SHA256
	}
	digest := hashOf(h, content)
	ctAttr := ct
	if o.ContentTypeAttr != nil {
		ctAttr = o.ContentTypeAttr
	}
	if o.WrongDigest {
		digest = hashOf(h, append([]byte("not "), content...))
	}
	attrs := [][]byte{
		attr(oidContentType, oid(ctAttr)),
		attr(oidMsgDigest, octets(digest)),
	}
	if o.SigningTime {
		attrs = append(attrs, attr(oidSigningTime, utcTime(Epoch)))
	}
	if !o.NoSigningCert {
		c := s.Cert
		if o.SigningCertOf != nil {
			c = o.SigningCertOf.Cert
		}
		sum := hashOf(crypto.SHA256, c.Raw)
		attrs = append(attrs, attr(oidSigningCert2, seq(seq(seq(octets(sum))))))
	}
	signedDER := set(attrs...)
	sig, sigAlg := s.signAttrs(h, signedDER, o.PSS)
	var signedField []byte
	if o.UnsortedAttrs {
		// Reverse the DER order so the bytes in the file are not the bytes that were signed.
		var body []byte
		for i := len(attrs) - 1; i >= 0; i-- {
			body = append(body, attrs[i]...)
		}
		signedField = tlv(0xa0, body)
	} else {
		signedField = append([]byte{0xa0}, signedDER[1:]...)
	}
	si := [][]byte{
		small(1),
		seq(s.Cert.RawIssuer, integer(s.Cert.SerialNumber)),
		algID(digestOIDs[h], false),
		signedField,
		sigAlg,
		octets(sig),
	}
	if o.Timestamp != nil {
		data := sig
		if o.TimestampOtherData {
			data = []byte("something else")
		}
		tok := o.Timestamp.TimestampToken(data, crypto.SHA256)
		si = append(si, tlv(0xa1, attr(oidTimestamp, tok)))
	}
	eci := [][]byte{oid(ct)}
	if o.Encapsulate != nil {
		eci = append(eci, explicit(0, octets(o.Encapsulate)))
	}
	sd := [][]byte{
		small(1),
		set(algID(digestOIDs[h], false)),
		seq(eci...),
	}
	if !o.NoCertificates {
		var certs [][]byte
		certs = append(certs, s.Cert.Raw)
		for _, c := range o.Extra {
			certs = append(certs, c.Raw)
		}
		sd = append(sd, tlv(0xa0, certs...))
	}
	sd = append(sd, set(seq(si...)))
	return seq(oid(oidSignedData), explicit(0, seq(sd...)))
}

var (
	oidPSS     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidMGF1    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
	oidEd25519 = asn1.ObjectIdentifier{1, 3, 101, 112}
)

// signAttrs signs the DER signed attributes and returns the signature and its algorithm.
func (s *Signer) signAttrs(h crypto.Hash, tbs []byte, pss bool) ([]byte, []byte) {
	var opts crypto.SignerOpts = h
	msg := hashOf(h, tbs)
	var alg []byte
	switch s.Key.(type) {
	case ed25519.PrivateKey:
		opts, msg = crypto.Hash(0), tbs
		alg = algID(oidEd25519, false)
	case *rsa.PrivateKey:
		alg = algID(rsaOIDs[h], true)
		if pss {
			salt := h.Size()
			opts = &rsa.PSSOptions{SaltLength: salt, Hash: h}
			hashAlg := algID(digestOIDs[h], true)
			alg = seq(oid(oidPSS), seq(
				explicit(0, hashAlg),
				explicit(1, seq(oid(oidMGF1), hashAlg)),
				explicit(2, small(salt)),
			))
		}
	default:
		alg = algID(ecdsaOIDs[h], false)
	}
	sig, err := s.Key.Sign(rand.Reader, msg, opts)
	if err != nil {
		panic(err)
	}
	return sig, alg
}

// TimestampToken makes an RFC 3161 timestamp token over data, with s as the authority.
func (s *Signer) TimestampToken(data []byte, h crypto.Hash) []byte {
	info := seq(
		small(1),
		oid(oidTSAPolicy),
		seq(algID(digestOIDs[h], false), octets(hashOf(h, data))),
		small(7),
		genTime(Epoch.Add(time.Hour).Format("20060102150405Z")),
	)
	return s.signAs(oidTSTInfo, info, CMS{Encapsulate: info})
}
