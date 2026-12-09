package cms

import (
	"crypto"
	_ "crypto/sha1" // the hashes signatures use, registered for crypto.Hash.New
	_ "crypto/sha256"
	_ "crypto/sha3"
	_ "crypto/sha512"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"time"
)

var (
	oidSignedData        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidData              = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidTSTInfo           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidAttrContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidAttrMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidAttrSigningTime   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}
	oidAttrSigningCert   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 12}
	oidAttrSigningCertV2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
	oidAttrTimestamp     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 14}
)

// digests maps digest algorithm OIDs to hashes.
var digests = map[string]crypto.Hash{
	"1.3.14.3.2.26":           crypto.SHA1,
	"2.16.840.1.101.3.4.2.4":  crypto.SHA224,
	"2.16.840.1.101.3.4.2.1":  crypto.SHA256,
	"2.16.840.1.101.3.4.2.2":  crypto.SHA384,
	"2.16.840.1.101.3.4.2.3":  crypto.SHA512,
	"2.16.840.1.101.3.4.2.8":  crypto.SHA3_256,
	"2.16.840.1.101.3.4.2.9":  crypto.SHA3_384,
	"2.16.840.1.101.3.4.2.10": crypto.SHA3_512,
}

// HashName names a hash the way the report does.
func HashName(h crypto.Hash) string {
	switch h {
	case crypto.SHA1:
		return "SHA-1"
	case crypto.SHA224:
		return "SHA-224"
	case crypto.SHA256:
		return "SHA-256"
	case crypto.SHA384:
		return "SHA-384"
	case crypto.SHA512:
		return "SHA-512"
	case crypto.SHA3_224:
		return "SHA3-224"
	case crypto.SHA3_256:
		return "SHA3-256"
	case crypto.SHA3_384:
		return "SHA3-384"
	case crypto.SHA3_512:
		return "SHA3-512"
	}
	return "unknown"
}

// SignedData is a parsed CMS SignedData.
type SignedData struct {
	// ContentType is the encapsulated content's type: id-data for a PDF signature, id-ct-TSTInfo
	// for a timestamp token.
	ContentType asn1.ObjectIdentifier
	// Content is the encapsulated content, nil for a detached signature.
	Content []byte
	// Certs are the certificates it carries, DER, in order.
	Certs   [][]byte
	Signers []*SignerInfo
	// DER is false if any part of it was not DER.
	DER bool
}

// IsData reports whether the encapsulated content type is id-data, as a PDF signature's is.
func (sd *SignedData) IsData() bool { return sd.ContentType.Equal(oidData) }

// SignerInfo is one signer of a SignedData.
type SignerInfo struct {
	// IssuerRaw and Serial identify the signer's certificate, or SKI does.
	IssuerRaw []byte
	Serial    *big.Int
	SKI       []byte

	DigestAlg algorithm
	// SignedAttrs is the [0] element as received, nil if there are no signed attributes.
	SignedAttrs *node
	attrs       []attribute
	SigAlg      algorithm
	Signature   []byte
	unsigned    []attribute
}

type attribute struct {
	Type   asn1.ObjectIdentifier
	Values []*node
}

// Parse reads a CMS ContentInfo holding a SignedData. Zero bytes after it are allowed: a PDF
// reserves more room for /Contents than the signature needs and pads it with zeros.
func Parse(der []byte) (*SignedData, error) {
	ci, err := parseOne(der)
	if err != nil {
		return nil, err
	}
	if !ci.is(classUniversal, tagSequence) || len(ci.kids) != 2 {
		return nil, errors.New("not a CMS ContentInfo")
	}
	ct, err := ci.kids[0].oid()
	if err != nil {
		return nil, err
	}
	if !ct.Equal(oidSignedData) {
		return nil, fmt.Errorf("content type %v is not SignedData", ct)
	}
	ex := ci.kids[1]
	if !ex.is(classContext, 0) || len(ex.kids) != 1 {
		return nil, errors.New("SignedData is not in an explicit [0]")
	}
	sdn := ex.kids[0]
	if !sdn.is(classUniversal, tagSequence) || len(sdn.kids) < 4 {
		return nil, errors.New("malformed SignedData")
	}
	sd := &SignedData{DER: ci.der}
	k := sdn.kids
	// version, digestAlgorithms, encapContentInfo, [0] certificates, [1] crls, signerInfos
	eci := k[2]
	if !eci.is(classUniversal, tagSequence) || len(eci.kids) == 0 {
		return nil, errors.New("malformed EncapsulatedContentInfo")
	}
	if sd.ContentType, err = eci.kids[0].oid(); err != nil {
		return nil, err
	}
	if len(eci.kids) > 1 {
		e := eci.kids[1]
		if !e.is(classContext, 0) || len(e.kids) != 1 {
			return nil, errors.New("malformed eContent")
		}
		if sd.Content, err = e.kids[0].octets(); err != nil {
			return nil, err
		}
	}
	rest := k[3:]
	if len(rest) > 0 && rest[0].is(classContext, 0) && rest[0].constructed {
		for _, c := range rest[0].kids {
			if c.is(classUniversal, tagSequence) {
				sd.Certs = append(sd.Certs, c.full)
			}
		}
		rest = rest[1:]
	}
	if len(rest) > 0 && rest[0].is(classContext, 1) {
		rest = rest[1:]
	}
	if len(rest) != 1 || !rest[0].is(classUniversal, tagSet) {
		return nil, errors.New("malformed SignerInfos")
	}
	for _, sn := range rest[0].kids {
		si, err := parseSignerInfo(sn)
		if err != nil {
			return nil, err
		}
		sd.Signers = append(sd.Signers, si)
	}
	return sd, nil
}

func parseSignerInfo(n *node) (*SignerInfo, error) {
	if !n.is(classUniversal, tagSequence) || len(n.kids) < 5 {
		return nil, errors.New("malformed SignerInfo")
	}
	si := &SignerInfo{}
	k := n.kids[1:] // after version
	sid := k[0]
	switch {
	case sid.is(classUniversal, tagSequence) && len(sid.kids) == 2:
		si.IssuerRaw = sid.kids[0].full
		var err error
		if si.Serial, err = sid.kids[1].integer(); err != nil {
			return nil, err
		}
	case sid.is(classContext, 0) && !sid.constructed:
		si.SKI = sid.content
	default:
		return nil, errors.New("malformed SignerIdentifier")
	}
	var err error
	if si.DigestAlg, err = k[1].algorithm(); err != nil {
		return nil, err
	}
	k = k[2:]
	if len(k) > 0 && k[0].is(classContext, 0) {
		si.SignedAttrs = k[0]
		if si.attrs, err = parseAttributes(k[0]); err != nil {
			return nil, fmt.Errorf("signed attributes: %w", err)
		}
		k = k[1:]
	}
	if len(k) < 2 {
		return nil, errors.New("malformed SignerInfo")
	}
	if si.SigAlg, err = k[0].algorithm(); err != nil {
		return nil, err
	}
	if si.Signature, err = k[1].octets(); err != nil {
		return nil, err
	}
	if len(k) > 2 && k[2].is(classContext, 1) {
		if si.unsigned, err = parseAttributes(k[2]); err != nil {
			return nil, fmt.Errorf("unsigned attributes: %w", err)
		}
	}
	return si, nil
}

func parseAttributes(n *node) ([]attribute, error) {
	var out []attribute
	for _, a := range n.kids {
		if !a.is(classUniversal, tagSequence) || len(a.kids) != 2 || !a.kids[1].is(classUniversal, tagSet) {
			return nil, errors.New("malformed Attribute")
		}
		t, err := a.kids[0].oid()
		if err != nil {
			return nil, err
		}
		out = append(out, attribute{Type: t, Values: a.kids[1].kids})
	}
	return out, nil
}

func find(attrs []attribute, t asn1.ObjectIdentifier) []attribute {
	var out []attribute
	for _, a := range attrs {
		if a.Type.Equal(t) {
			out = append(out, a)
		}
	}
	return out
}

// SigningTime returns the signing-time attribute, which the signer claims and nothing proves.
func (si *SignerInfo) SigningTime() (time.Time, bool) {
	a := find(si.attrs, oidAttrSigningTime)
	if len(a) != 1 || len(a[0].Values) != 1 {
		return time.Time{}, false
	}
	t, err := a[0].Values[0].time()
	return t, err == nil
}

// HasSigningTime reports whether the signed attributes include signing-time.
func (si *SignerInfo) HasSigningTime() bool { return len(find(si.attrs, oidAttrSigningTime)) > 0 }

// TimestampTokens returns the signature-time-stamp tokens among the unsigned attributes.
func (si *SignerInfo) TimestampTokens() [][]byte {
	var out [][]byte
	for _, a := range find(si.unsigned, oidAttrTimestamp) {
		for _, v := range a.Values {
			out = append(out, v.full)
		}
	}
	return out
}

// TSTInfo is the content of an RFC 3161 timestamp token.
type TSTInfo struct {
	Policy      asn1.ObjectIdentifier
	Hash        crypto.Hash
	HashOID     asn1.ObjectIdentifier
	Imprint     []byte
	Serial      *big.Int
	GenTime     time.Time
	HasAccuracy bool
}

// ParseTSTInfo reads the TSTInfo a timestamp token's SignedData encapsulates.
func ParseTSTInfo(b []byte) (*TSTInfo, error) {
	n, err := parseOne(b)
	if err != nil {
		return nil, err
	}
	if !n.is(classUniversal, tagSequence) || len(n.kids) < 5 {
		return nil, errors.New("malformed TSTInfo")
	}
	t := &TSTInfo{}
	if t.Policy, err = n.kids[1].oid(); err != nil {
		return nil, err
	}
	mi := n.kids[2]
	if !mi.is(classUniversal, tagSequence) || len(mi.kids) != 2 {
		return nil, errors.New("malformed MessageImprint")
	}
	alg, err := mi.kids[0].algorithm()
	if err != nil {
		return nil, err
	}
	t.HashOID = alg.OID
	t.Hash = digests[alg.OID.String()]
	if t.Imprint, err = mi.kids[1].octets(); err != nil {
		return nil, err
	}
	if t.Serial, err = n.kids[3].integer(); err != nil {
		return nil, err
	}
	if !n.kids[4].is(classUniversal, tagGenTime) {
		return nil, errors.New("TSTInfo genTime is not a GeneralizedTime")
	}
	if t.GenTime, err = n.kids[4].time(); err != nil {
		return nil, err
	}
	if len(n.kids) > 5 && n.kids[5].is(classUniversal, tagSequence) {
		t.HasAccuracy = true
	}
	return t, nil
}
