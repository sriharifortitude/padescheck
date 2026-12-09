package cms

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"time"
)

// Verification is what checking one SignerInfo found. Each check is recorded separately, so a
// report can say which part failed.
type Verification struct {
	// Cert is the signer's certificate, if the SignedData carries it (or extra certificates do).
	Cert *x509.Certificate
	// Hash is the digest algorithm; zero if it is not one this package knows.
	Hash crypto.Hash
	// DigestOK: the message-digest attribute equals the digest of the signed bytes. Without
	// signed attributes it is the same as SignatureOK.
	DigestOK bool
	// SignatureOK: the signature value verifies with Cert's key.
	SignatureOK bool
	// ReEncoded: the signature verifies only over the signed attributes re-encoded as DER, not
	// over the bytes the file holds. Some signers sign one and send the other.
	ReEncoded bool
	// SigningCertRef is "v2", "v1" or "" for the ESS signing-certificate attribute, which binds
	// the signature to one certificate; SigningCertMatch says whether it names Cert.
	SigningCertRef   string
	SigningCertMatch bool
	// SigHash is the hash the signature algorithm uses; usually the same as Hash.
	SigHash crypto.Hash
	// Err is why verification stopped or failed, nil if every check passed.
	Err error
}

// OK reports whether the signer's signature over the content is valid.
func (v *Verification) OK() bool { return v.Err == nil && v.DigestOK && v.SignatureOK }

// Certificates parses the SignedData's certificates. Those that do not parse are skipped and
// their errors returned.
func (sd *SignedData) Certificates() ([]*x509.Certificate, []error) {
	var out []*x509.Certificate
	var errs []error
	for _, der := range sd.Certs {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, c)
	}
	return out, errs
}

// signerCert finds the certificate the SignerInfo names.
func (si *SignerInfo) signerCert(certs []*x509.Certificate) *x509.Certificate {
	for _, c := range certs {
		if si.SKI != nil {
			if len(c.SubjectKeyId) > 0 && bytes.Equal(c.SubjectKeyId, si.SKI) {
				return c
			}
			continue
		}
		if c.SerialNumber != nil && c.SerialNumber.Cmp(si.Serial) == 0 && bytes.Equal(c.RawIssuer, si.IssuerRaw) {
			return c
		}
	}
	return nil
}

// ErrNoCertificate is the error when neither the signature nor the extra certificates hold
// the signer's certificate.
var ErrNoCertificate = errors.New("the signer's certificate is not in the signature")

// unreadableCert looks among certificates Go cannot parse (a Brainpool key, say) for the one
// si names, by reading just its issuer and serial number. It returns why it could not be
// parsed, or nil if none of them is the signer's.
func (si *SignerInfo) unreadableCert(raw [][]byte) error {
	for _, der := range raw {
		_, err := x509.ParseCertificate(der)
		if err == nil || si.Serial == nil {
			continue
		}
		c, perr := parseOne(der)
		if perr != nil || !c.is(classUniversal, tagSequence) || len(c.kids) == 0 {
			continue
		}
		tbs := c.kids[0].kids
		if len(tbs) > 0 && tbs[0].is(classContext, 0) {
			tbs = tbs[1:]
		}
		if len(tbs) < 3 {
			continue
		}
		serial, serr := tbs[0].integer()
		if serr == nil && serial.Cmp(si.Serial) == 0 && bytes.Equal(tbs[2].full, si.IssuerRaw) {
			return err
		}
	}
	return nil
}

// Verify checks si's signature over content, the bytes the signature covers (for a PDF, the
// /ByteRange; for a timestamp token, its TSTInfo).
func (sd *SignedData) Verify(si *SignerInfo, content []byte, extra []*x509.Certificate) *Verification {
	v := &Verification{}
	certs, _ := sd.Certificates()
	certs = append(certs, extra...)
	v.Cert = si.signerCert(certs)
	var unreadable error
	if v.Cert == nil {
		unreadable = si.unreadableCert(sd.Certs)
	}
	v.Hash = digests[si.DigestAlg.OID.String()]
	if v.Hash == 0 {
		v.Err = fmt.Errorf("digest algorithm %v is not supported", si.DigestAlg.OID)
		return v
	}
	digest := hashOf(v.Hash, content)
	tbs := content
	if si.SignedAttrs != nil {
		ct := find(si.attrs, oidAttrContentType)
		if len(ct) != 1 || len(ct[0].Values) != 1 {
			v.Err = errors.New("the signed attributes have no single content-type")
			return v
		}
		if o, err := ct[0].Values[0].oid(); err != nil || !o.Equal(sd.ContentType) {
			v.Err = errors.New("the content-type attribute does not match the content")
			return v
		}
		md := find(si.attrs, oidAttrMessageDigest)
		if len(md) != 1 || len(md[0].Values) != 1 {
			v.Err = errors.New("the signed attributes have no single message-digest")
			return v
		}
		got, err := md[0].Values[0].octets()
		if err != nil {
			v.Err = fmt.Errorf("message-digest: %v", err)
			return v
		}
		v.DigestOK = subtle.ConstantTimeCompare(got, digest) == 1
		tbs = append([]byte{0x31}, si.SignedAttrs.full[1:]...)
		v.SigningCertRef, v.SigningCertMatch = si.signingCertRef(v.Cert)
	}
	if v.Cert == nil {
		if unreadable != nil {
			v.Err = fmt.Errorf("the signer's certificate cannot be read (%v): %w", unreadable, ErrUnsupported)
		} else {
			v.Err = ErrNoCertificate
		}
		return v
	}
	v.SigHash = v.Hash
	if a, ok := sigAlgs[si.SigAlg.OID.String()]; ok && a.hash != 0 {
		v.SigHash = a.hash
	}
	pub, err := publicKey(v.Cert)
	if err != nil {
		v.Err = err
		return v
	}
	err = verifySignature(pub, si.SigAlg, v.Hash, tbs, si.Signature)
	if err != nil && si.SignedAttrs != nil {
		if alt := derSet(si.SignedAttrs); alt != nil && !bytes.Equal(alt, tbs) {
			if verifySignature(pub, si.SigAlg, v.Hash, alt, si.Signature) == nil {
				err = nil
				v.ReEncoded = true
			}
		}
	}
	if err != nil && v.SigHash != v.Hash && !errors.Is(err, ErrUnsupported) {
		// OpenSSL hashes with the digest algorithm whatever the signature algorithm names; say
		// so when that is the only way the signature verifies.
		if verifyWith(pub, si.SigAlg, v.Hash, v.Hash, tbs, si.Signature) == nil {
			err = fmt.Errorf("the signature verifies with %s, the digest algorithm, but not with %s, which its signature algorithm names", HashName(v.Hash), HashName(v.SigHash))
		}
	}
	if err != nil {
		v.Err = err
		return v
	}
	v.SignatureOK = true
	if si.SignedAttrs == nil {
		v.DigestOK = true
	}
	if !v.DigestOK {
		v.Err = errors.New("the message-digest attribute does not match the signed bytes")
	}
	return v
}

// derSet re-encodes the signed attributes as a DER SET OF: definite lengths and the elements
// sorted. It returns nil if an attribute is not DER itself.
func derSet(n *node) []byte {
	var elems [][]byte
	for _, k := range n.kids {
		if !k.der {
			return nil
		}
		elems = append(elems, k.full)
	}
	sort.Slice(elems, func(i, j int) bool { return bytes.Compare(elems[i], elems[j]) < 0 })
	body := bytes.Join(elems, nil)
	return append(appendLength([]byte{0x31}, len(body)), body...)
}

func hashOf(h crypto.Hash, b []byte) []byte {
	w := h.New()
	w.Write(b)
	return w.Sum(nil)
}

// signingCertRef checks the ESS signing-certificate(-v2) attribute against cert.
func (si *SignerInfo) signingCertRef(cert *x509.Certificate) (string, bool) {
	ver, h := "v2", crypto.SHA256
	a := find(si.attrs, oidAttrSigningCertV2)
	if len(a) == 0 {
		ver, h = "v1", crypto.SHA1
		if a = find(si.attrs, oidAttrSigningCert); len(a) == 0 {
			return "", false
		}
	}
	if len(a) != 1 || len(a[0].Values) != 1 || cert == nil {
		return ver, false
	}
	sc := a[0].Values[0]
	if !sc.is(classUniversal, tagSequence) || len(sc.kids) == 0 || !sc.kids[0].is(classUniversal, tagSequence) || len(sc.kids[0].kids) == 0 {
		return ver, false
	}
	// The first ESSCertID is the signer's.
	id := sc.kids[0].kids[0]
	if !id.is(classUniversal, tagSequence) || len(id.kids) == 0 {
		return ver, false
	}
	k := id.kids
	if ver == "v2" && k[0].is(classUniversal, tagSequence) {
		alg, err := k[0].algorithm()
		if err != nil {
			return ver, false
		}
		if h = digests[alg.OID.String()]; h == 0 {
			return ver, false
		}
		k = k[1:]
	}
	if len(k) == 0 {
		return ver, false
	}
	want, err := k[0].octets()
	if err != nil {
		return ver, false
	}
	return ver, bytes.Equal(want, hashOf(h, cert.Raw))
}

var oidRSASSAPSS = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}

// publicKey returns cert's key. Go does not read RSASSA-PSS subject keys, so those are read
// here: the key itself is an ordinary RSA public key.
func publicKey(cert *x509.Certificate) (crypto.PublicKey, error) {
	if cert.PublicKey != nil {
		return cert.PublicKey, nil
	}
	spki, err := parseOne(cert.RawSubjectPublicKeyInfo)
	if err != nil || len(spki.kids) != 2 {
		return nil, errors.New("cannot read the signer's public key")
	}
	alg, err := spki.kids[0].algorithm()
	if err != nil || !alg.OID.Equal(oidRSASSAPSS) {
		return nil, errors.New("the signer's public key algorithm is not supported")
	}
	bits := spki.kids[1]
	if !bits.is(classUniversal, tagBitString) || len(bits.content) < 1 || bits.content[0] != 0 {
		return nil, errors.New("cannot read the signer's public key")
	}
	return x509.ParsePKCS1PublicKey(bits.content[1:])
}

var sigAlgs = map[string]struct {
	kind string // rsa, ecdsa, plain-ecdsa, ed25519, rsa-pss
	hash crypto.Hash
}{
	"1.2.840.113549.1.1.1":     {"rsa", 0}, // rsaEncryption: the digest algorithm's hash
	"1.2.840.113549.1.1.5":     {"rsa", crypto.SHA1},
	"1.2.840.113549.1.1.14":    {"rsa", crypto.SHA224},
	"1.2.840.113549.1.1.11":    {"rsa", crypto.SHA256},
	"1.2.840.113549.1.1.12":    {"rsa", crypto.SHA384},
	"1.2.840.113549.1.1.13":    {"rsa", crypto.SHA512},
	"2.16.840.1.101.3.4.3.13":  {"rsa", crypto.SHA3_224},
	"2.16.840.1.101.3.4.3.14":  {"rsa", crypto.SHA3_256},
	"2.16.840.1.101.3.4.3.15":  {"rsa", crypto.SHA3_384},
	"2.16.840.1.101.3.4.3.16":  {"rsa", crypto.SHA3_512},
	"1.2.840.113549.1.1.10":    {"rsa-pss", 0},
	"1.2.840.10045.2.1":        {"ecdsa", 0}, // id-ecPublicKey, used as a signature algorithm
	"1.2.840.10045.4.1":        {"ecdsa", crypto.SHA1},
	"1.2.840.10045.4.3.1":      {"ecdsa", crypto.SHA224},
	"1.2.840.10045.4.3.2":      {"ecdsa", crypto.SHA256},
	"1.2.840.10045.4.3.3":      {"ecdsa", crypto.SHA384},
	"1.2.840.10045.4.3.4":      {"ecdsa", crypto.SHA512},
	"2.16.840.1.101.3.4.3.10":  {"ecdsa", crypto.SHA3_256},
	"2.16.840.1.101.3.4.3.11":  {"ecdsa", crypto.SHA3_384},
	"2.16.840.1.101.3.4.3.12":  {"ecdsa", crypto.SHA3_512},
	"0.4.0.127.0.7.1.1.4.1.1":  {"plain-ecdsa", crypto.SHA1}, // BSI TR-03111: r and s concatenated
	"0.4.0.127.0.7.1.1.4.1.2":  {"plain-ecdsa", crypto.SHA224},
	"0.4.0.127.0.7.1.1.4.1.3":  {"plain-ecdsa", crypto.SHA256},
	"0.4.0.127.0.7.1.1.4.1.4":  {"plain-ecdsa", crypto.SHA384},
	"0.4.0.127.0.7.1.1.4.1.5":  {"plain-ecdsa", crypto.SHA512},
	"0.4.0.127.0.7.1.1.4.1.8":  {"plain-ecdsa", crypto.SHA3_256},
	"0.4.0.127.0.7.1.1.4.1.9":  {"plain-ecdsa", crypto.SHA3_384},
	"0.4.0.127.0.7.1.1.4.1.10": {"plain-ecdsa", crypto.SHA3_512},
	"1.3.101.112":              {"ed25519", 0},
}

// ErrUnsupported wraps a signature algorithm or key this package does not verify.
var ErrUnsupported = errors.New("not supported")

func verifySignature(pub crypto.PublicKey, alg algorithm, digestHash crypto.Hash, tbs, sig []byte) error {
	return verifyWith(pub, alg, digestHash, 0, tbs, sig)
}

// verifyWith verifies with the hash force instead of the one the algorithm names, if force
// is not zero.
func verifyWith(pub crypto.PublicKey, alg algorithm, digestHash, force crypto.Hash, tbs, sig []byte) error {
	a, ok := sigAlgs[alg.OID.String()]
	if !ok {
		return fmt.Errorf("signature algorithm %v: %w", alg.OID, ErrUnsupported)
	}
	h := a.hash
	if h == 0 {
		h = digestHash
	}
	if force != 0 {
		h = force
	}
	if a.kind != "ed25519" && !h.Available() {
		return fmt.Errorf("hash for signature algorithm %v: %w", alg.OID, ErrUnsupported)
	}
	switch a.kind {
	case "rsa", "rsa-pss":
		k, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("the signature algorithm is RSA but the key is not")
		}
		if a.kind == "rsa" {
			d := hashOf(h, tbs)
			err := rsa.VerifyPKCS1v15(k, h, d, sig)
			if goRefused(err) {
				err = verifyPKCS1v15Big(k, h, d, sig)
			}
			if err != nil {
				return errors.New("the RSA signature does not verify")
			}
			return nil
		}
		ph, salt, err := pssParams(alg.Params)
		if err != nil {
			return err
		}
		d := hashOf(ph, tbs)
		err = rsa.VerifyPSS(k, ph, d, sig, &rsa.PSSOptions{SaltLength: salt, Hash: ph})
		if goRefused(err) {
			err = verifyPSSBig(k, ph, d, sig, salt)
		}
		if err != nil {
			return errors.New("the RSASSA-PSS signature does not verify")
		}
		return nil
	case "ecdsa", "plain-ecdsa":
		k, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("the signature algorithm is ECDSA but the key is not")
		}
		d := hashOf(h, tbs)
		if a.kind == "plain-ecdsa" {
			if len(sig) == 0 || len(sig)%2 != 0 {
				return errors.New("the plain ECDSA signature has an odd length")
			}
			r := new(big.Int).SetBytes(sig[:len(sig)/2])
			s := new(big.Int).SetBytes(sig[len(sig)/2:])
			if !ecdsa.Verify(k, d, r, s) {
				return errors.New("the ECDSA signature does not verify")
			}
			return nil
		}
		if !ecdsa.VerifyASN1(k, d, sig) {
			return errors.New("the ECDSA signature does not verify")
		}
		return nil
	case "ed25519":
		k, ok := pub.(ed25519.PublicKey)
		if !ok {
			return errors.New("the signature algorithm is Ed25519 but the key is not")
		}
		if !ed25519.Verify(k, tbs, sig) {
			return errors.New("the Ed25519 signature does not verify")
		}
		return nil
	}
	return fmt.Errorf("signature algorithm %v: %w", alg.OID, ErrUnsupported)
}

// pssParams reads RSASSA-PSS-params. MGF1 must use the same hash as the message, which is all
// Go verifies and all PAdES profiles use.
func pssParams(p *node) (crypto.Hash, int, error) {
	h, mgf, salt := crypto.SHA1, crypto.SHA1, 20
	if p != nil {
		if !p.is(classUniversal, tagSequence) {
			return 0, 0, errors.New("malformed RSASSA-PSS parameters")
		}
		for _, k := range p.kids {
			if k.class != classContext || len(k.kids) != 1 {
				return 0, 0, errors.New("malformed RSASSA-PSS parameters")
			}
			switch k.tag {
			case 0:
				a, err := k.kids[0].algorithm()
				if err != nil {
					return 0, 0, err
				}
				if h = digests[a.OID.String()]; h == 0 {
					return 0, 0, fmt.Errorf("RSASSA-PSS hash %v: %w", a.OID, ErrUnsupported)
				}
			case 1:
				a, err := k.kids[0].algorithm()
				if err != nil || a.Params == nil {
					return 0, 0, errors.New("malformed RSASSA-PSS mask generation")
				}
				ma, err := a.Params.algorithm()
				if err != nil {
					return 0, 0, err
				}
				if mgf = digests[ma.OID.String()]; mgf == 0 {
					return 0, 0, fmt.Errorf("RSASSA-PSS MGF1 hash %v: %w", ma.OID, ErrUnsupported)
				}
			case 2:
				n, err := k.kids[0].integer()
				if err != nil || !n.IsInt64() || n.Int64() < 0 || n.Int64() > 1024 {
					return 0, 0, errors.New("malformed RSASSA-PSS salt length")
				}
				salt = int(n.Int64())
			}
		}
	}
	if mgf != h {
		return 0, 0, fmt.Errorf("RSASSA-PSS with MGF1 hash different from the message hash: %w", ErrUnsupported)
	}
	return h, salt, nil
}

// Timestamp is a checked RFC 3161 timestamp token.
type Timestamp struct {
	Info *TSTInfo
	// Verification is the token's own signature check.
	*Verification
	// ImprintOK: the token's message imprint is the digest of the data it should stamp.
	ImprintOK bool
}

// CheckTimestamp parses token and checks its signature and that its message imprint is the
// digest of data.
func CheckTimestamp(token, data []byte) (*Timestamp, error) {
	sd, err := Parse(token)
	if err != nil {
		return nil, err
	}
	if !sd.ContentType.Equal(oidTSTInfo) {
		return nil, errors.New("the token does not hold a TSTInfo")
	}
	if len(sd.Signers) != 1 {
		return nil, fmt.Errorf("the token has %d signers, not one", len(sd.Signers))
	}
	info, err := ParseTSTInfo(sd.Content)
	if err != nil {
		return nil, err
	}
	ts := &Timestamp{Info: info, Verification: sd.Verify(sd.Signers[0], sd.Content, nil)}
	if info.Hash != 0 {
		ts.ImprintOK = bytes.Equal(info.Imprint, hashOf(info.Hash, data))
	}
	return ts, nil
}

// Validity is when cert may be used, for messages.
func Validity(cert *x509.Certificate) string {
	return cert.NotBefore.UTC().Format(time.RFC3339) + " to " + cert.NotAfter.UTC().Format(time.RFC3339)
}
