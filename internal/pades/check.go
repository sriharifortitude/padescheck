// Package pades checks the signatures of a PDF file: that each one's byte range is sound,
// that its CMS signature verifies, and what later revisions changed after it was applied.
package pades

import (
	"bytes"
	"crypto"
	"crypto/sha1"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/sriharifortitude/padescheck/internal/cms"
	"github.com/sriharifortitude/padescheck/internal/pdf"
)

// Severity orders findings.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
)

var severityNames = [...]string{"info", "low", "medium", "high"}

func (s Severity) String() string { return severityNames[s] }

// Finding is one thing the check found.
type Finding struct {
	ID       string
	Severity Severity
	Message  string
}

// Options configure a check.
type Options struct {
	// Roots are the trust anchors for signer chains; nil leaves chains unchecked.
	Roots *x509.CertPool
	// Intermediates are extra certificates to build chains with.
	Intermediates []*x509.Certificate
}

// Report is the result of checking one file.
type Report struct {
	Size       int64
	Revisions  int
	Signatures []*Signature
	// Findings are about the document as a whole.
	Findings []Finding
	// Problems are the repairs reading the file needed.
	Problems []string
}

// Signature is one signature or document timestamp and what checking it found.
type Signature struct {
	N         int
	Fields    []string
	Ref       pdf.Ref
	Timestamp bool // a document timestamp (ETSI.RFC3161) rather than a signature
	SubFilter string
	ByteRange []int64
	// Covers is how many bytes from the start of the file the signature covers; WholeFile is
	// true if that is all of it.
	Covers    int64
	WholeFile bool
	Name      string
	Reason    string
	Location  string
	// ClaimedTime is /M or the signing-time attribute: what the signer says, which nothing proves.
	ClaimedTime string
	Signer      string
	Issuer      string
	Cert        *x509.Certificate
	Hash        string
	// Intact: the byte range is sound and leaves out exactly this signature's /Contents.
	Intact bool
	// Valid: the CMS signature verifies over the bytes the range covers.
	Valid bool
	// TimeProved is the time a verified timestamp gives, if there is one.
	TimeProved    string
	Chain         string
	Certification int // the DocMDP permission level, 0 if not a certification signature
	// CMS is the signature's CMS element, without the padding /Contents adds.
	CMS      []byte
	Changes  []Change
	Findings []Finding
}

func (s *Signature) add(id string, sev Severity, f string, a ...any) {
	s.Findings = append(s.Findings, Finding{id, sev, fmt.Sprintf(f, a...)})
}

func (r *Report) add(id string, sev Severity, f string, a ...any) {
	r.Findings = append(r.Findings, Finding{id, sev, fmt.Sprintf(f, a...)})
}

// found is a signature dictionary and the fields that refer to it.
type found struct {
	ref    pdf.Ref
	dict   pdf.Dict
	fields []string
}

func discover(d *pdf.Doc) []*found {
	var out []*found
	byRef := map[int]*found{}
	for _, f := range fields(d) {
		if !f.isSig() {
			continue
		}
		v := f.value()
		dict, _ := d.R(v).(pdf.Dict)
		if dict == nil {
			continue
		}
		ref, _ := v.(pdf.Ref)
		if ref.Num != 0 {
			if x, ok := byRef[ref.Num]; ok {
				x.fields = append(x.fields, f.Name)
				continue
			}
		}
		x := &found{ref: ref, dict: dict, fields: []string{f.Name}}
		if ref.Num != 0 {
			byRef[ref.Num] = x
		}
		out = append(out, x)
	}
	return out
}

func byteRange(d *pdf.Doc, dict pdf.Dict) []int64 {
	arr, _ := d.R(dict["ByteRange"]).(pdf.Array)
	var out []int64
	for _, o := range arr {
		i, ok := d.R(o).(pdf.Int)
		if !ok {
			return nil
		}
		out = append(out, int64(i))
	}
	return out
}

func text(d *pdf.Doc, dict pdf.Dict, k pdf.Name) string {
	s, _ := d.R(dict[k]).(pdf.String)
	return textString(s)
}

// Check checks every signature in data.
func Check(data []byte, opt Options) (*Report, error) {
	final, err := pdf.Open(data)
	if err != nil {
		return nil, err
	}
	if _, err := final.Catalog(); err != nil {
		return nil, err
	}
	rep := &Report{Size: int64(len(data)), Revisions: len(final.Sections)}
	signed := map[int64]*pdf.Doc{} // signed revisions by length
	open := func(end int64) *pdf.Doc {
		if d, ok := signed[end]; ok {
			return d
		}
		d, err := pdf.Open(data[:end])
		if err == nil {
			if _, err = d.Catalog(); err != nil {
				d = nil
			}
		}
		signed[end] = d
		return d
	}
	signed[int64(len(data))] = final
	dss := dssCerts(final)
	for _, fd := range discover(final) {
		s := &Signature{Ref: fd.ref, Fields: fd.fields}
		check(s, fd, data, final, open, opt, dss)
		rep.Signatures = append(rep.Signatures, s)
	}
	sort.SliceStable(rep.Signatures, func(i, j int) bool { return rep.Signatures[i].Covers < rep.Signatures[j].Covers })
	for i, s := range rep.Signatures {
		s.N = i + 1
	}
	certification(rep)
	lost(rep, data, final, open)
	if len(rep.Signatures) == 0 {
		rep.add("PAD032", Info, "the document has no signatures in its form")
	}
	if _, ok := final.Trailer["Encrypt"]; ok {
		rep.add("PAD033", Medium, "the file is encrypted, and this tool does not decrypt it: field names, reasons and times are shown as stored, and revisions are compared without decrypting their strings and streams")
	}
	var problems []string
	seen := map[string]bool{}
	for _, d := range append([]*pdf.Doc{final}, docs(signed)...) {
		if d == nil {
			continue
		}
		for _, p := range d.Problems {
			if !seen[p] {
				seen[p] = true
				problems = append(problems, p)
			}
		}
	}
	rep.Problems = problems
	if len(problems) > 0 {
		rep.add("PAD031", Medium, "reading the file needed %d repair(s) (listed below); other readers may repair it differently and show something else", len(problems))
	}
	return rep, nil
}

func docs(m map[int64]*pdf.Doc) []*pdf.Doc {
	var ks []int64
	for k := range m {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool { return ks[i] < ks[j] })
	var out []*pdf.Doc
	for _, k := range ks {
		out = append(out, m[k])
	}
	return out
}

// endsAtEOF reports whether b ends with "%%EOF" and at most one end of line.
func endsAtEOF(b []byte) bool {
	switch {
	case bytes.HasSuffix(b, []byte("\r\n")):
		b = b[:len(b)-2]
	case bytes.HasSuffix(b, []byte("\n")), bytes.HasSuffix(b, []byte("\r")):
		b = b[:len(b)-1]
	}
	return bytes.HasSuffix(b, []byte("%%EOF"))
}

func check(s *Signature, fd *found, data []byte, final *pdf.Doc, open func(int64) *pdf.Doc, opt Options, dss []*x509.Certificate) {
	d := fd.dict
	s.SubFilter = string(d.Name("SubFilter"))
	s.Timestamp = d.Name("Type") == "DocTimeStamp" || s.SubFilter == "ETSI.RFC3161"
	s.Name = text(final, d, "Name")
	s.Reason = text(final, d, "Reason")
	s.Location = text(final, d, "Location")
	s.ClaimedTime = text(final, d, "M")
	s.Chain = "not checked"
	s.Certification = docMDP(final, d)

	br := byteRange(final, d)
	s.ByteRange = br
	size := int64(len(data))
	switch {
	case len(br) != 4:
		s.add("PAD001", High, "/ByteRange is not four integers (%d values): the signed bytes cannot be determined", len(br))
		return
	case br[0] != 0 || br[1] <= 0 || br[2] < br[1] || br[3] < 0:
		s.add("PAD001", High, "/ByteRange %v does not start at the beginning of the file with two ranges in order", br)
		return
	case br[2]+br[3] > size:
		s.add("PAD001", High, "/ByteRange %v reaches past the end of the file (%d bytes)", br, size)
		return
	}
	end := br[2] + br[3]
	s.Covers, s.WholeFile = end, end == size
	content := make([]byte, 0, br[1]+br[3])
	content = append(append(content, data[:br[1]]...), data[br[2]:end]...)

	intact := true
	if !endsAtEOF(data[:end]) {
		intact = false
		s.add("PAD003", High, "the signed bytes end at offset %d, which is not the end of a revision (%%%%EOF): bytes after it can be read as part of what was signed", end)
	}
	sd := open(end)
	var d0 pdf.Dict
	if sd == nil {
		intact = false
		s.add("PAD003", High, "the first %d bytes, which the signature covers, are not a PDF revision this tool can read", end)
	} else if fd.ref.Num == 0 {
		intact = false
		s.add("PAD002", High, "the signature dictionary is not an indirect object, so its position in the signed revision cannot be checked")
	} else {
		dict, spans, err := sd.DictWithSpans(fd.ref)
		switch {
		case err != nil:
			intact = false
			s.add("PAD002", High, "the signed revision does not hold this signature dictionary (object %v): %v", fd.ref, err)
		case spans["Contents"] != pdf.Span{Start: br[1], End: br[2]}:
			intact = false
			sp := spans["Contents"]
			s.add("PAD002", High, "the bytes the /ByteRange leaves out (%d to %d) are not this signature's /Contents, which is at %d to %d in the signed revision", br[1], br[2], sp.Start, sp.End)
		default:
			d0 = dict
			if got := byteRange(sd, dict); fmt.Sprint(got) != fmt.Sprint(br) {
				intact = false
				s.add("PAD002", High, "in the signed revision this signature's /ByteRange is %v, not %v", got, br)
			}
		}
	}
	if d0 != nil {
		if ks := newDiffer(sd, final).changedKeys(d0, d, nil, 0); len(ks) > 0 {
			names := make([]string, len(ks))
			for i, k := range ks {
				names[i] = "/" + string(k)
			}
			s.add("PAD007", High, "a later revision changed this signature's dictionary (%s): what a viewer shows for it is not what was signed", strings.Join(names, " "))
		}
	}
	s.Intact = intact

	cv, ok := d["Contents"].(pdf.String)
	if !ok || len(cv) == 0 {
		s.add("PAD005", High, "the signature has no /Contents")
	} else {
		verify(s, []byte(cv), content, opt, dss)
	}

	if end < size && sd != nil {
		changes(s, sd, final)
	}
}

// verify checks the CMS signature in contents over the signed bytes.
func verify(s *Signature, contents, content []byte, opt Options, dss []*x509.Certificate) {
	elem, rest, err := cms.Element(contents)
	if err != nil {
		s.add("PAD005", High, "the signature is not readable ASN.1: %v", err)
		return
	}
	s.CMS = elem
	if n := len(bytes.TrimRight(rest, "\x00")); n > 0 {
		s.add("PAD012", Info, "/Contents holds %d bytes after the CMS signature; they are not signed and are ignored", n)
	}
	contents = elem
	if s.Timestamp {
		ts, err := cms.CheckTimestamp(contents, content)
		if err != nil {
			s.add("PAD005", High, "the document timestamp cannot be read: %v", err)
			return
		}
		s.Hash = cms.HashName(ts.Info.Hash)
		describeCert(s, ts.Cert)
		switch {
		case ts.Err != nil && isUnsupported(ts.Err):
			s.add("PAD006", Medium, "the document timestamp uses something this tool does not verify: %v", why(ts.Err))
		case !ts.OK():
			s.add("PAD004", High, "the document timestamp's signature does not verify: %v", errText(ts.Verification))
		case !ts.ImprintOK:
			s.add("PAD004", High, "the document timestamp stamps other data: its message imprint is not the %s digest of the signed bytes", s.Hash)
		default:
			s.Valid = true
			// The authority is checked now: a token cannot vouch for its own authority. With
			// trust anchors, an untrusted authority proves no time.
			s.Chain = chain(ts.Cert, nil, opt, dss, time.Time{}, s, "the timestamp authority's", x509.ExtKeyUsageTimeStamping)
			if opt.Roots == nil || s.Chain != "not trusted" {
				s.TimeProved = ts.Info.GenTime.UTC().Format(time.RFC3339)
			}
		}
		return
	}
	sd, err := cms.Parse(contents)
	if err != nil {
		s.add("PAD005", High, "the signature is not a readable CMS SignedData: %v", err)
		return
	}
	if !sd.DER {
		s.add("PAD012", Info, "the CMS signature is BER, not DER; readers that require DER will reject it")
	}
	if len(sd.Signers) == 0 {
		s.add("PAD005", High, "the CMS signature has no signer")
		return
	}
	if len(sd.Signers) > 1 {
		s.add("PAD012", Low, "the CMS signature has %d signers; a PDF signature has one, and viewers show only one of them", len(sd.Signers))
	}
	signed := content
	switch s.SubFilter {
	case "adbe.pkcs7.sha1":
		// The signed content is the SHA-1 digest of the byte range, encapsulated.
		sum := sha1.Sum(content)
		if !bytes.Equal(sd.Content, sum[:]) {
			s.add("PAD004", High, "the encapsulated digest is not the SHA-1 digest of the signed bytes")
			return
		}
		signed = sd.Content
	case "adbe.pkcs7.detached", "ETSI.CAdES.detached", "PBAD.PAdES", "":
		// PBAD.PAdES is the Brazilian ICP-Brasil profile: a detached CMS like the others.
		if sd.Content != nil {
			s.add("PAD004", High, "a detached signature encapsulates content of its own (%d bytes); it does not sign the document", len(sd.Content))
			return
		}
		if !sd.IsData() {
			s.add("PAD005", High, "the signed content type is not id-data")
			return
		}
	default:
		s.add("PAD006", Medium, "/SubFilter /%s is not verified by this tool", s.SubFilter)
		return
	}
	extra := append(append([]*x509.Certificate{}, opt.Intermediates...), dss...)
	allValid := true
	for i, si := range sd.Signers {
		v := sd.Verify(si, signed, opt.Intermediates)
		if i == 0 {
			s.Hash = cms.HashName(v.Hash)
			describeCert(s, v.Cert)
		}
		switch {
		case v.Err != nil && isUnsupported(v.Err):
			s.add("PAD006", Medium, "the signature uses something this tool does not verify: %v", why(v.Err))
			allValid = false
			continue
		case v.Hash == 0:
			s.add("PAD006", Medium, "%v", v.Err)
			allValid = false
			continue
		case errors.Is(v.Err, cms.ErrNoCertificate):
			s.add("PAD014", Medium, "the signature cannot be verified: it does not include its signer's certificate (give it with --certs)")
			allValid = false
			continue
		case !v.OK():
			s.add("PAD004", High, "the signature does not verify: %v", errText(v))
			allValid = false
			continue
		}
		if v.ReEncoded {
			s.add("PAD009", Medium, "the signature verifies only over the signed attributes re-encoded as DER, not over the bytes in the file; verifiers that use the bytes as sent reject it")
		}
		if v.SigHash != v.Hash && v.SigHash != 0 {
			s.add("PAD015", Low, "the document is digested with %s but the signature algorithm hashes with %s; RFC 5652 allows it, but some validators (EU DSS among them) reject the signature", cms.HashName(v.Hash), cms.HashName(v.SigHash))
		}
		// adbe.pkcs7.sha1 digests the document with SHA-1 whatever the CMS digest is.
		if v.Hash == crypto.SHA1 || s.SubFilter == "adbe.pkcs7.sha1" {
			s.add("PAD011", Low, "the signature digests the document with SHA-1, which no longer resists collisions")
		}
		pades := s.SubFilter == "ETSI.CAdES.detached"
		switch {
		case v.SigningCertRef != "" && !v.SigningCertMatch:
			s.add("PAD008", High, "the signing-certificate attribute does not name the certificate that verifies the signature")
		case v.SigningCertRef == "" && pades:
			s.add("PAD008", Medium, "a PAdES signature without the signing-certificate attribute: nothing in what was signed says which certificate signed it")
		}
		if pades && si.HasSigningTime() {
			s.add("PAD013", Info, "a PAdES signature with a signing-time attribute, which ETSI EN 319 142-1 says it shall not have (the time belongs in /M)")
		}
		if t, ok := si.SigningTime(); ok && s.ClaimedTime == "" {
			s.ClaimedTime = t.UTC().Format(time.RFC3339)
		}
		at := time.Time{}
		for _, tok := range si.TimestampTokens() {
			ts, err := cms.CheckTimestamp(tok, si.Signature)
			switch {
			case err != nil:
				s.add("PAD010", High, "the signature timestamp cannot be read: %v", err)
			case ts.Err != nil && isUnsupported(ts.Err):
				s.add("PAD006", Medium, "the signature timestamp uses something this tool does not verify: %v", why(ts.Err))
			case !ts.OK():
				s.add("PAD010", High, "the signature timestamp does not verify: %v", errText(ts.Verification))
			case !ts.ImprintOK:
				s.add("PAD010", High, "the signature timestamp stamps something else: its imprint is not the digest of this signature value")
			default:
				// With trust anchors, a timestamp proves its time only if its authority chains to
				// one as a timestamping authority: anyone can make a token that verifies.
				if opt.Roots != nil {
					if err := verifyChain(ts.Cert, extra, opt, dss, time.Now(), x509.ExtKeyUsageTimeStamping); err != nil {
						s.add("PAD040", High, "the signature timestamp's authority is not a trusted timestamping authority (%v); its time is not used", err)
						continue
					}
				}
				if at.IsZero() || ts.Info.GenTime.Before(at) {
					at = ts.Info.GenTime
				}
			}
		}
		if i == 0 {
			if !at.IsZero() {
				s.TimeProved = at.UTC().Format(time.RFC3339)
			}
			// Without a proved time the chain is checked now: the claimed signing time is the
			// signer's word, and would let an expired certificate pass.
			certs, _ := sd.Certificates()
			s.Chain = chain(v.Cert, append(certs, extra...), opt, dss, at, s, "the signer's", x509.ExtKeyUsageAny)
		}
	}
	s.Valid = allValid
}

// why is an unsupported error's message without the wrapped "not supported".
func why(err error) string {
	return strings.TrimSuffix(err.Error(), ": "+cms.ErrUnsupported.Error())
}

func isUnsupported(err error) bool {
	return err != nil && strings.Contains(err.Error(), cms.ErrUnsupported.Error())
}

func errText(v *cms.Verification) string {
	if v.Err != nil {
		return v.Err.Error()
	}
	return "unknown reason"
}

func describeCert(s *Signature, c *x509.Certificate) {
	if c == nil {
		return
	}
	s.Cert = c
	s.Signer = c.Subject.String()
	s.Issuer = c.Issuer.String()
}

// chain checks that cert chains to opt.Roots at time at, a proved time, or now if at is zero.
// It returns how it went, for the report.
func chain(cert *x509.Certificate, inter []*x509.Certificate, opt Options, dss []*x509.Certificate, at time.Time, s *Signature, whose string, eku x509.ExtKeyUsage) string {
	if opt.Roots == nil || cert == nil {
		return "not checked"
	}
	basis := "the proved time"
	if at.IsZero() {
		at, basis = time.Now(), "the current time"
	}
	if err := verifyChain(cert, inter, opt, dss, at, eku); err != nil {
		s.add("PAD040", High, "%s certificate does not chain to a trust anchor at %s (%s): %v", whose, basis, at.UTC().Format(time.RFC3339), err)
		return "not trusted"
	}
	return "trusted at " + basis + " (revocation not checked)"
}

// verifyChain checks that cert chains to opt.Roots at time at, for the extended key usage
// eku, with inter, the document's /DSS certificates and opt.Intermediates to build it from.
func verifyChain(cert *x509.Certificate, inter []*x509.Certificate, opt Options, dss []*x509.Certificate, at time.Time, eku x509.ExtKeyUsage) error {
	if cert == nil {
		return errors.New("no certificate")
	}
	// Go lets a certificate without the extension serve any usage; RFC 3161 2.3 requires a
	// timestamping authority's to name id-kp-timeStamping.
	if eku == x509.ExtKeyUsageTimeStamping && !slices.Contains(cert.ExtKeyUsage, eku) {
		return errors.New("the certificate does not have the timestamping extended key usage")
	}
	pool := x509.NewCertPool()
	for _, list := range [][]*x509.Certificate{inter, dss, opt.Intermediates} {
		for _, c := range list {
			pool.AddCert(c)
		}
	}
	_, err := cert.Verify(x509.VerifyOptions{Roots: opt.Roots, Intermediates: pool, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{eku}})
	return err
}

// dssCerts returns the certificates in the document's /DSS, which can complete chains.
func dssCerts(d *pdf.Doc) []*x509.Certificate {
	cat, err := d.Catalog()
	if err != nil {
		return nil
	}
	dss, _ := d.R(cat["DSS"]).(pdf.Dict)
	if dss == nil {
		return nil
	}
	arr, _ := d.R(dss["Certs"]).(pdf.Array)
	var out []*x509.Certificate
	for _, o := range arr {
		st, _ := d.R(o).(*pdf.Stream)
		if st == nil {
			continue
		}
		b, err := pdf.Decode(st)
		if err != nil {
			continue
		}
		if c, err := x509.ParseCertificate(b); err == nil {
			out = append(out, c)
		}
	}
	return out
}

func changes(s *Signature, sd, final *pdf.Doc) {
	s.Changes = Diff(sd, final)
	// The final document should be the signed revision with revisions appended: its chain of
	// cross-reference sections should reach the signed revision's.
	extends := false
	for _, sec := range final.Sections {
		if sec.Off == sd.Sections[0].Off {
			extends = true
			break
		}
	}
	if !extends {
		s.Changes = append(s.Changes, Change{Other, "the final cross-reference does not lead back to the signed revision's: the file was rewritten, not appended to"})
	}
	byCat := map[Category][]string{}
	for _, c := range s.Changes {
		byCat[c.Category] = append(byCat[c.Category], c.Where)
	}
	list := func(c Category) string {
		ws := byCat[c]
		if len(ws) > 6 {
			return strings.Join(ws[:6], "; ") + fmt.Sprintf("; and %d more", len(ws)-6)
		}
		return strings.Join(ws, "; ")
	}
	if len(byCat[Content]) > 0 {
		s.add("PAD020", High, "after this signature, later revisions changed what the pages show: %s", list(Content))
	}
	if len(byCat[Other]) > 0 {
		s.add("PAD021", High, "after this signature, later revisions made changes no signing workflow makes: %s", list(Other))
	}
	if len(byCat[Annotation]) > 0 {
		s.add("PAD022", Medium, "after this signature, later revisions added or changed annotations, which can cover signed content: %s", list(Annotation))
	}
	if len(byCat[FormFill]) > 0 {
		s.add("PAD023", Low, "after this signature, form fields were filled in: %s", list(FormFill))
	}
	if len(byCat[Metadata]) > 0 {
		s.add("PAD024", Low, "after this signature, document metadata changed: %s", list(Metadata))
	}
	if n := len(byCat[Signing]) + len(byCat[LTV]); n > 0 {
		s.add("PAD025", Info, "after this signature, later revisions added signatures or validation data: %s", strings.Join(append(byCat[Signing], byCat[LTV]...), "; "))
	}
}

// allowed returns the categories DocMDP level p permits.
func allowed(p int) map[Category]bool {
	m := map[Category]bool{LTV: true}
	if p >= 2 {
		m[Signing], m[FormFill], m[Metadata] = true, true, true
	}
	if p >= 3 {
		m[Annotation] = true
	}
	return m
}

// certification finds the certification signature, if any, and checks what came after it.
func certification(rep *Report) {
	for i, s := range rep.Signatures {
		p := s.Certification
		if p == 0 {
			continue
		}
		if i != 0 {
			s.add("PAD027", Medium, "a certification signature (DocMDP) that is not the document's first signature; ISO 32000 allows one, and only as the first, so viewers may ignore its permissions")
		}
		ok := allowed(p)
		var bad []string
		for _, c := range s.Changes {
			if !ok[c.Category] {
				bad = append(bad, c.Where)
			}
		}
		if len(bad) > 0 {
			if len(bad) > 6 {
				bad = append(bad[:6], fmt.Sprintf("and %d more", len(bad)-6))
			}
			s.add("PAD026", High, "this certification signature permits level %d changes only (%s); later revisions made others: %s", p, levelText(p), strings.Join(bad, "; "))
		}
	}
}

func levelText(p int) string {
	switch p {
	case 1:
		return "no changes"
	case 2:
		return "filling in forms and signing"
	}
	return "filling in forms, signing and annotating"
}

// lost reports signatures an earlier revision had that the final form no longer has.
func lost(rep *Report, data []byte, final *pdf.Doc, open func(int64) *pdf.Doc) {
	have := map[string]bool{}
	for _, s := range rep.Signatures {
		have[fmt.Sprint(s.ByteRange)] = true
	}
	reported := map[string]bool{}
	ends := final.RevisionEnds()
	if len(ends) > 200 {
		ends = ends[len(ends)-200:]
	}
	for _, end := range ends {
		if end >= int64(len(data)) {
			continue
		}
		d := open(end)
		if d == nil {
			continue
		}
		for _, fd := range discover(d) {
			k := fmt.Sprint(byteRange(d, fd.dict))
			if have[k] || reported[k] {
				continue
			}
			reported[k] = true
			rep.add("PAD030", High, "the revision ending at offset %d has a signature (field %s, /ByteRange %s) that the final document's form no longer has: a later revision removed or replaced it", end, strings.Join(fd.fields, ", "), k)
		}
	}
}

// docMDP returns the DocMDP permission level a signature dictionary declares, 0 if none.
func docMDP(d *pdf.Doc, dict pdf.Dict) int {
	refs, _ := d.R(dict["Reference"]).(pdf.Array)
	for _, o := range refs {
		r, _ := d.R(o).(pdf.Dict)
		if r == nil || r.Name("TransformMethod") != "DocMDP" {
			continue
		}
		p := 2
		if tp, _ := d.R(r["TransformParams"]).(pdf.Dict); tp != nil {
			if v, ok := d.R(tp["P"]).(pdf.Int); ok && v >= 1 && v <= 3 {
				p = int(v)
			}
		}
		return p
	}
	return 0
}
