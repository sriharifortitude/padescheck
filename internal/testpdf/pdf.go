package testpdf

import (
	"bytes"
	"crypto"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// File is a PDF being written, one revision at a time. Objects put since the last Commit make
// up the next revision; Commit writes its cross-reference section, trailer and %%EOF, then
// fills in any signatures placed in it.
type File struct {
	b       []byte
	pending map[int]int64
	all     map[int]int64 // every object's latest offset
	next    int           // the next free object number
	prev    int64         // the last cross-reference section's offset, -1 before the first
	sigs    []*placeholder

	// XrefStream makes Commit write a cross-reference stream instead of a table.
	XrefStream bool
	// TrailerExtra is added to each trailer from the next Commit on.
	TrailerExtra string
	// NoPrev makes the next Commit write a cross-reference section for every object and no
	// /Prev, as a file that was rewritten rather than appended to has.
	NoPrev bool

	// The parts Basic and the field helpers keep up to date.
	Annots []int
	Fields []int
	// FormExtra is extra AcroForm entries; PageExtra extra page entries.
	FormExtra, PageExtra string
}

// Sig describes a signature or document timestamp to place in a revision.
type Sig struct {
	Signer    *Signer
	SubFilter string // default ETSI.CAdES.detached, or ETSI.RFC3161 for a timestamp
	Timestamp bool   // a document timestamp, with Signer as the authority
	CMS       CMS
	Extra     string // more dictionary entries, such as "/Reason (x)"
	Size      int    // bytes reserved for the CMS; default 8192
	// ByteRange, if set, changes the computed range before signing: attacks need wrong ones.
	ByteRange func(br [4]int64) [4]int64
	// Contents, if set, changes the CMS before it is written.
	Contents func(cms []byte) []byte
}

type placeholder struct {
	sig      Sig
	brStart  int // offset of the [ of /ByteRange
	brEnd    int
	cStart   int // offset of the < of /Contents
	cEnd     int // offset after the >
	finished bool
}

const brPlaceholder = "[0 0000000000 0000000000 0000000000]"

// New starts a file with a PDF header.
func New() *File {
	f := &File{pending: map[int]int64{}, all: map[int]int64{}, next: 1, prev: -1}
	f.b = append(f.b, "%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"...)
	return f
}

// Bytes returns the file as written so far.
func (f *File) Bytes() []byte { return append([]byte(nil), f.b...) }

// Raw appends bytes as they are.
func (f *File) Raw(s string) { f.b = append(f.b, s...) }

// Len is the file's length so far.
func (f *File) Len() int64 { return int64(len(f.b)) }

// Alloc returns an unused object number.
func (f *File) Alloc() int {
	n := f.next
	f.next++
	return n
}

// Put writes object num with the given body in the current revision.
func (f *File) Put(num int, body string) {
	if num >= f.next {
		f.next = num + 1
	}
	f.pending[num] = int64(len(f.b))
	f.all[num] = int64(len(f.b))
	f.b = append(f.b, fmt.Sprintf("%d 0 obj\n%s\nendobj\n", num, body)...)
}

// Add writes a new object and returns its number.
func (f *File) Add(body string) int {
	n := f.Alloc()
	f.Put(n, body)
	return n
}

// Stream is the body of a stream object holding data.
func Stream(dict, data string) string {
	return fmt.Sprintf("<< %s /Length %d >>\nstream\n%s\nendstream", dict, len(data), data)
}

// PutSig writes a signature dictionary as object num with room for the signature, which
// Commit fills in.
func (f *File) PutSig(num int, s Sig) {
	if s.Size == 0 {
		s.Size = 8192
	}
	sub, typ := s.SubFilter, "/Sig"
	if s.Timestamp {
		typ = "/DocTimeStamp"
		if sub == "" {
			sub = "ETSI.RFC3161"
		}
	} else if sub == "" {
		sub = "ETSI.CAdES.detached"
	}
	f.next = max(f.next, num+1)
	f.pending[num] = int64(len(f.b))
	f.all[num] = int64(len(f.b))
	head := fmt.Sprintf("%d 0 obj\n<< /Type %s /Filter /Adobe.PPKLite /SubFilter /%s /ByteRange ", num, typ, sub)
	p := &placeholder{sig: s}
	f.b = append(f.b, head...)
	p.brStart = len(f.b)
	f.b = append(f.b, brPlaceholder...)
	p.brEnd = len(f.b)
	f.b = append(f.b, " /Contents "...)
	p.cStart = len(f.b)
	f.b = append(f.b, '<')
	f.b = append(f.b, strings.Repeat("0", 2*s.Size)...)
	f.b = append(f.b, '>')
	p.cEnd = len(f.b)
	f.b = append(f.b, fmt.Sprintf(" %s >>\nendobj\n", s.Extra)...)
	f.sigs = append(f.sigs, p)
}

// Commit ends the current revision.
func (f *File) Commit(root int) {
	if f.NoPrev {
		for n, o := range f.all {
			f.pending[n] = o
		}
	}
	nums := make([]int, 0, len(f.pending))
	for n := range f.pending {
		nums = append(nums, n)
	}
	first := f.prev < 0 || f.NoPrev
	off := int64(len(f.b))
	trailer := fmt.Sprintf("/Root %d 0 R %s", root, f.TrailerExtra)
	if !first {
		trailer += fmt.Sprintf(" /Prev %d", f.prev)
	}
	if f.XrefStream {
		self := f.Alloc()
		nums = append(nums, self)
		f.pending[self] = off
		f.all[self] = off
		if first {
			nums = append(nums, 0)
		}
		sort.Ints(nums)
		var data []byte
		for _, n := range nums {
			if n == 0 {
				data = append(data, 0, 0, 0, 0, 0, 0xff, 0xff)
				continue
			}
			o := f.pending[n]
			data = append(data, 1, byte(o>>24), byte(o>>16), byte(o>>8), byte(o), 0, 0)
		}
		dict := fmt.Sprintf("/Type /XRef /Size %d /W [1 4 2] /Index [%s] %s", f.next, index(nums), trailer)
		f.b = append(f.b, fmt.Sprintf("%d 0 obj\n<< %s /Length %d >>\nstream\n", self, dict, len(data))...)
		f.b = append(f.b, data...)
		f.b = append(f.b, "\nendstream\nendobj\n"...)
	} else {
		if first {
			nums = append(nums, 0)
		}
		sort.Ints(nums)
		f.b = append(f.b, "xref\n"...)
		for _, run := range runs(nums) {
			f.b = append(f.b, fmt.Sprintf("%d %d\n", run[0], len(run))...)
			for _, n := range run {
				if n == 0 {
					f.b = append(f.b, "0000000000 65535 f\r\n"...)
					continue
				}
				f.b = append(f.b, fmt.Sprintf("%010d 00000 n\r\n", f.pending[n])...)
			}
		}
		f.b = append(f.b, fmt.Sprintf("trailer\n<< /Size %d %s >>\n", f.next, trailer)...)
	}
	f.b = append(f.b, fmt.Sprintf("startxref\n%d\n%%%%EOF\n", off)...)
	f.prev = off
	f.pending = map[int]int64{}
	f.NoPrev = false
	f.finish()
}

func runs(nums []int) [][]int {
	var out [][]int
	for i, n := range nums {
		if i > 0 && n == nums[i-1]+1 {
			out[len(out)-1] = append(out[len(out)-1], n)
			continue
		}
		out = append(out, []int{n})
	}
	return out
}

func index(nums []int) string {
	var parts []string
	for _, r := range runs(nums) {
		parts = append(parts, fmt.Sprintf("%d %d", r[0], len(r)))
	}
	return strings.Join(parts, " ")
}

// finish fills in the byte ranges and signatures of the revision just committed.
func (f *File) finish() {
	end := int64(len(f.b))
	for _, p := range f.sigs {
		if p.finished {
			continue
		}
		p.finished = true
		br := [4]int64{0, int64(p.cStart), int64(p.cEnd), end - int64(p.cEnd)}
		if p.sig.ByteRange != nil {
			br = p.sig.ByteRange(br)
		}
		text := fmt.Sprintf("[%d %d %d %d]", br[0], br[1], br[2], br[3])
		if len(text) > p.brEnd-p.brStart {
			panic("testpdf: byte range does not fit its placeholder")
		}
		copy(f.b[p.brStart:p.brEnd], text+strings.Repeat(" ", p.brEnd-p.brStart-len(text)))
		content := ranged(f.b, br)
		var cms []byte
		s := p.sig
		switch {
		case s.Timestamp:
			cms = s.Signer.TimestampToken(content, crypto.SHA256)
		case s.SubFilter == "adbe.pkcs7.sha1":
			sum := sha1.Sum(content)
			o := s.CMS
			o.Encapsulate = sum[:]
			cms = s.Signer.Sign(sum[:], o)
		default:
			cms = s.Signer.Sign(content, s.CMS)
		}
		if s.Contents != nil {
			cms = s.Contents(cms)
		}
		h := []byte(hex.EncodeToString(cms))
		room := p.cEnd - p.cStart - 2
		if len(h) > room {
			panic("testpdf: the signature does not fit its /Contents")
		}
		copy(f.b[p.cStart+1:], h)
	}
}

// ranged returns the bytes br covers, clipped to b.
func ranged(b []byte, br [4]int64) []byte {
	clip := func(x int64) int64 { return min(max(x, 0), int64(len(b))) }
	var out []byte
	for i := 0; i+1 < len(br); i += 2 {
		s, e := clip(br[i]), clip(br[i]+br[i+1])
		if s < e {
			out = append(out, b[s:e]...)
		}
	}
	return out
}

// Replace replaces the only occurrence of old in the file so far with new, which must be the
// same length; it is for tampering with what was signed.
func (f *File) Replace(old, new string) {
	if len(old) != len(new) {
		panic("testpdf: Replace needs strings of equal length")
	}
	if bytes.Count(f.b, []byte(old)) != 1 {
		panic(fmt.Sprintf("testpdf: %q does not occur exactly once", old))
	}
	i := bytes.Index(f.b, []byte(old))
	copy(f.b[i:], new)
}

// The objects Basic writes.
const (
	Catalog  = 1
	Pages    = 2
	Page     = 3
	Content  = 4
	Font     = 5
	AcroForm = 6
)

// Basic writes a one-page document with a form, and commits it as the first revision.
func Basic() *File {
	f := New()
	f.Put(Catalog, "<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R >>")
	f.Put(Pages, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
	f.Put(Content, Stream("", "BT /F1 24 Tf 72 700 Td (Pay 100 EUR) Tj ET"))
	f.Put(Font, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	f.PutPage()
	f.PutForm()
	f.Commit(Catalog)
	return f
}

// PutPage rewrites the page with the current annotations.
func (f *File) PutPage() {
	f.Put(Page, fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> /Annots [%s] %s >>", refs(f.Annots), f.PageExtra))
}

// PutForm rewrites the AcroForm with the current fields.
func (f *File) PutForm() {
	f.Put(AcroForm, fmt.Sprintf("<< /Fields [%s] /SigFlags 3 %s >>", refs(f.Fields), f.FormExtra))
}

func refs(nums []int) string {
	var parts []string
	for _, n := range nums {
		parts = append(parts, fmt.Sprintf("%d 0 R", n))
	}
	return strings.Join(parts, " ")
}

// TextField adds a text field with a widget on the page, in the current revision, and returns
// its object number.
func (f *File) TextField(name, value string) int {
	n := f.Add(fmt.Sprintf("<< /FT /Tx /T (%s) /V (%s) /Type /Annot /Subtype /Widget /Rect [72 600 272 620] /P 3 0 R /F 4 >>", name, value))
	f.Fields = append(f.Fields, n)
	f.Annots = append(f.Annots, n)
	f.PutPage()
	f.PutForm()
	return n
}

// SignField adds a signature field named name holding s, commits the revision and signs it.
// It returns the field's and the signature dictionary's object numbers.
func (f *File) SignField(name string, s Sig) (field, sig int) {
	sig = f.Alloc()
	f.PutSig(sig, s)
	field = f.Add(fmt.Sprintf("<< /FT /Sig /T (%s) /V %d 0 R /Type /Annot /Subtype /Widget /Rect [0 0 0 0] /P 3 0 R /F 132 >>", name, sig))
	f.Fields = append(f.Fields, field)
	f.Annots = append(f.Annots, field)
	f.PutPage()
	f.PutForm()
	f.Commit(Catalog)
	return field, sig
}
