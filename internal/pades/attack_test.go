package pades

import (
	"fmt"
	"strings"
	"testing"

	"github.com/sriharifortitude/padescheck/internal/testpdf"
)

// The attacks here follow the classes in Mladenov et al., "1 Trillion Dollar Refund" (2019),
// and Mainka et al., "Shadow Attacks" (2021): each builds a signed file and then does what the
// attack does to it.

const certify = "/Reference [<< /Type /SigRef /TransformMethod /DocMDP /TransformParams << /Type /TransformParams /P %d /V /1.2 >> >>]"

func TestIncrementalChanges(t *testing.T) {
	signers(t)
	cases := []struct {
		name string
		// before runs before signing, after in a revision after it.
		before   func(f *testpdf.File)
		after    func(f *testpdf.File, sig int)
		doc      []string
		want     []string
		category Category
	}{
		{
			name:   "shadow hide: the page shows an object the signed revision held unused",
			before: func(f *testpdf.File) { f.Put(20, testpdf.Stream("", "BT (Pay 900 EUR) Tj ET")) },
			after: func(f *testpdf.File, _ int) {
				f.Put(testpdf.Page, strings.Replace(pageBody(f), "/Contents 4 0 R", "/Contents 20 0 R", 1))
			},
			want:     []string{"PAD020"},
			category: Content,
		},
		{
			name:     "content stream rewritten",
			after:    func(f *testpdf.File, _ int) { f.Put(testpdf.Content, testpdf.Stream("", "BT (Pay 900 EUR) Tj ET")) },
			want:     []string{"PAD020"},
			category: Content,
		},
		{
			name: "page added",
			after: func(f *testpdf.File, _ int) {
				f.Put(21, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>")
				f.Put(testpdf.Pages, "<< /Type /Pages /Kids [3 0 R 21 0 R] /Count 2 >>")
			},
			want:     []string{"PAD020"},
			category: Content,
		},
		{
			name: "annotation added over the text",
			after: func(f *testpdf.File, _ int) {
				f.Annots = append(f.Annots, f.Add("<< /Type /Annot /Subtype /FreeText /Rect [72 690 300 730] /Contents (Pay 900 EUR) /DA (/Helv 24 Tf) >>"))
				f.PutPage()
			},
			want:     []string{"PAD022"},
			category: Annotation,
		},
		{
			name:     "form field filled in",
			before:   func(f *testpdf.File) { f.TextField("Amount", "") },
			after:    func(f *testpdf.File, _ int) { f.Put(7, fieldBody("Amount", "100", "")) },
			want:     []string{"PAD023"},
			category: FormFill,
		},
		{
			name:     "form field locked",
			before:   func(f *testpdf.File) { f.TextField("Amount", "100") },
			after:    func(f *testpdf.File, _ int) { f.Put(7, fieldBody("Amount", "100", "/Ff 1")) },
			want:     []string{"PAD023"},
			category: FormFill,
		},
		{
			name: "metadata changed",
			after: func(f *testpdf.File, _ int) {
				f.Put(testpdf.Catalog, "<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R /Lang (de-DE) >>")
			},
			want:     []string{"PAD024"},
			category: Metadata,
		},
		{
			name: "open action added",
			after: func(f *testpdf.File, _ int) {
				f.Put(testpdf.Catalog, "<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>")
			},
			want:     []string{"PAD021"},
			category: Other,
		},
		{
			name: "signature flags changed",
			after: func(f *testpdf.File, _ int) {
				f.Put(testpdf.AcroForm, fmt.Sprintf("<< /Fields [%s] /SigFlags 1 >>", refList(f.Fields)))
			},
			want:     []string{"PAD025"},
			category: Signing,
		},
		{
			// SignField writes the field right after the signature dictionary.
			name: "signed field locked",
			after: func(f *testpdf.File, sig int) {
				f.Put(sig+1, strings.Replace(objBody(f, sig+1), "/F 132", "/F 196", 1))
			},
			want:     []string{"PAD025"},
			category: Signing,
		},
		{
			name: "signed field moved",
			after: func(f *testpdf.File, sig int) {
				f.Put(sig+1, strings.Replace(objBody(f, sig+1), "/Rect [0 0 0 0]", "/Rect [0 0 99 99]", 1))
			},
			want:     []string{"PAD021"},
			category: Other,
		},
		{
			name: "signature dictionary spoofed: a new /Reason and /M",
			after: func(f *testpdf.File, sig int) {
				// Rewrite the signature dictionary itself, keeping its /Contents and /ByteRange.
				f.Put(sig, strings.Replace(objBody(f, sig), "/Reason (approved)", "/Reason (rejected)", 1))
			},
			doc:  nil,
			want: []string{"PAD007"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := testpdf.Basic()
			if c.before != nil {
				c.before(f)
				f.Commit(testpdf.Catalog)
			}
			_, sig := f.SignField("Signature1", testpdf.Sig{Signer: keys.signer, Extra: "/Reason (approved)"})
			c.after(f, sig)
			f.Commit(testpdf.Catalog)
			rep := run(t, f, Options{})
			expect(t, rep, c.doc, []bool{true}, c.want)
			s := rep.Signatures[0]
			if !s.Intact || s.WholeFile {
				t.Errorf("intact %v, whole file %v", s.Intact, s.WholeFile)
			}
			if c.want[0] != "PAD007" && (len(s.Changes) == 0 || s.Changes[0].Category != c.category) {
				t.Errorf("changes %v, want category %v", s.Changes, c.category)
			}
		})
	}
}

// objBody is the body of the last copy of object num in the file.
func objBody(f *testpdf.File, num int) string {
	b := string(f.Bytes())
	head := fmt.Sprintf("%d 0 obj%c", num, 10)
	i := strings.LastIndex(b, head) + len(head)
	j := strings.Index(b[i:], "endobj")
	return strings.TrimSpace(b[i : i+j])
}

// pageBody is the page as PutPage writes it.
func pageBody(f *testpdf.File) string {
	return fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> /Annots [%s] >>", refList(f.Annots))
}

func fieldBody(name, value, extra string) string {
	return fmt.Sprintf("<< /FT /Tx /T (%s) /V (%s) /Type /Annot /Subtype /Widget /Rect [72 600 272 620] /P 3 0 R /F 4 %s >>", name, value, extra)
}

func refList(nums []int) string {
	var parts []string
	for _, n := range nums {
		parts = append(parts, fmt.Sprintf("%d 0 R", n))
	}
	return strings.Join(parts, " ")
}

func TestSecondSignature(t *testing.T) {
	signers(t)
	f := testpdf.Basic()
	f.SignField("Signature1", plain())
	f.SignField("Signature2", testpdf.Sig{Signer: keys.other})
	rep := run(t, f, Options{})
	expect(t, rep, nil, []bool{true, true}, []string{"PAD025"}, nil)
	if c := rep.Signatures[0].Changes; len(c) != 1 || c[0].Category != Signing {
		t.Errorf("changes %v", c)
	}
}

// TestByteRange covers USF and SWA: the range does not cover what it should.
func TestByteRange(t *testing.T) {
	signers(t)
	cases := []struct {
		name string
		br   func(br [4]int64) [4]int64
		want []string
	}{
		{"past the end of the file", func(b [4]int64) [4]int64 { b[3] += 1000; return b }, []string{"PAD001"}},
		{"does not start at zero", func(b [4]int64) [4]int64 { b[0] = 5; b[1] -= 5; return b }, []string{"PAD001"}},
		{"stops short of the end", func(b [4]int64) [4]int64 { b[3] -= 20; return b }, []string{"PAD003"}},
		// The gap is wider than /Contents: bytes of the dictionary go unsigned.
		{"gap wider than /Contents", func(b [4]int64) [4]int64 { b[2] += 8; b[3] -= 8; return b }, []string{"PAD002"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := testpdf.Basic()
			f.SignField("Signature1", testpdf.Sig{Signer: keys.signer, ByteRange: c.br})
			rep := run(t, f, Options{})
			_, got := ids(rep)
			if len(got) != 1 || len(got[0]) == 0 || got[0][0] != c.want[0] || rep.Signatures[0].Intact {
				t.Errorf("got %v, intact %v; want %v first\n%s", got, rep.Signatures[0].Intact, c.want, dump(rep))
			}
		})
	}
}

// TestByteRangeChangedLater is signature wrapping: a later revision gives the signature a new
// /ByteRange pointing at other bytes.
func TestByteRangeChangedLater(t *testing.T) {
	signers(t)
	f := testpdf.Basic()
	_, sig := f.SignField("Signature1", plain())
	body := objBody(f, sig)
	k := strings.Index(body, "/ByteRange [")
	l := strings.Index(body[k:], "]")
	body = body[:k] + "/ByteRange [0 10 20 30]" + body[k+l+1:]
	f.Put(sig, body)
	f.Commit(testpdf.Catalog)
	rep := run(t, f, Options{})
	// The range now ends at byte 50, inside the header: the signature fails, and the signature
	// the earlier revision had is reported as replaced.
	doc, got := ids(rep)
	if !has(doc, "PAD030") || len(got) != 1 || !has(got[0], "PAD003") || rep.Signatures[0].Intact || rep.Signatures[0].Valid {
		t.Errorf("got %v %v\n%s", doc, got, dump(rep))
	}
}

func has(ids []string, id string) bool {
	for _, x := range ids {
		if x == id {
			return true
		}
	}
	return false
}

func TestLostSignature(t *testing.T) {
	signers(t)
	f := testpdf.Basic()
	f.SignField("Signature1", plain())
	f.Fields, f.Annots = nil, nil
	f.PutForm()
	f.PutPage()
	f.Commit(testpdf.Catalog)
	expect(t, run(t, f, Options{}), []string{"PAD030", "PAD032"}, nil)
}

func TestRewrittenNotAppended(t *testing.T) {
	signers(t)
	f := testpdf.Basic()
	f.SignField("Signature1", plain())
	f.Put(testpdf.Catalog, "<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R >>")
	f.NoPrev = true
	f.Commit(testpdf.Catalog)
	rep := run(t, f, Options{})
	_, got := ids(rep)
	if len(got) != 1 || !has(got[0], "PAD021") {
		t.Errorf("got %v\n%s", got, dump(rep))
	}
}

func TestRepairReported(t *testing.T) {
	signers(t)
	f := testpdf.Basic()
	f.SignField("Signature1", plain())
	b := f.Bytes()
	// Point the last startxref one byte off.
	i := strings.LastIndex(string(b), "startxref\n") + len("startxref\n")
	off := b[i : i+strings.Index(string(b[i:]), "\n")]
	var n int
	fmt.Sscan(string(off), &n)
	broken := string(b[:i]) + fmt.Sprintf("%0*d", len(off), n+1) + string(b[i+len(off):])
	rep, err := Check([]byte(broken), Options{})
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := ids(rep)
	if !has(doc, "PAD031") || len(rep.Problems) == 0 {
		t.Errorf("got %v\n%s", doc, dump(rep))
	}
}

func TestCertification(t *testing.T) {
	signers(t)
	annotate := func(f *testpdf.File) {
		f.Annots = append(f.Annots, f.Add("<< /Type /Annot /Subtype /Text /Rect [10 10 20 20] /Contents (note) >>"))
		f.PutPage()
	}
	fill := func(f *testpdf.File) { f.Put(7, fieldBody("Amount", "100", "")) }
	cases := []struct {
		name  string
		p     int
		after func(f *testpdf.File)
		want  []string
	}{
		{"P1, then a form filled in", 1, fill, []string{"PAD023", "PAD026"}},
		{"P2, then a form filled in", 2, fill, []string{"PAD023"}},
		{"P2, then an annotation", 2, annotate, []string{"PAD022", "PAD026"}},
		{"P3, then an annotation", 3, annotate, []string{"PAD022"}},
		{"P1, then a timestamp", 1, nil, []string{"PAD025"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := testpdf.Basic()
			f.TextField("Amount", "")
			f.Commit(testpdf.Catalog)
			f.SignField("Signature1", testpdf.Sig{Signer: keys.signer, Extra: fmt.Sprintf(certify, c.p)})
			valid := []bool{true}
			if c.after != nil {
				c.after(f)
				f.Commit(testpdf.Catalog)
			} else {
				f.SignField("Timestamp1", testpdf.Sig{Signer: keys.tsa, Timestamp: true})
				valid = append(valid, true)
			}
			rep := run(t, f, Options{})
			if rep.Signatures[0].Certification != c.p {
				t.Errorf("certification level %d", rep.Signatures[0].Certification)
			}
			want := [][]string{c.want}
			if len(valid) == 2 {
				want = append(want, nil)
			}
			expect(t, rep, nil, valid, want...)
		})
	}
}

func TestCertificationNotFirst(t *testing.T) {
	signers(t)
	f := testpdf.Basic()
	f.SignField("Signature1", plain())
	f.SignField("Signature2", testpdf.Sig{Signer: keys.other, Extra: fmt.Sprintf(certify, 2)})
	expect(t, run(t, f, Options{}), nil, []bool{true, true}, []string{"PAD025"}, []string{"PAD027"})
}

// TestCoversBytesAfterEOF: the range reaches past the revision's %%EOF into bytes added after
// it, which a reader may take as part of what was signed.
func TestCoversBytesAfterEOF(t *testing.T) {
	signers(t)
	junk := "% added later\n"
	f := testpdf.Basic()
	f.SignField("Signature1", testpdf.Sig{Signer: keys.signer, ByteRange: func(b [4]int64) [4]int64 { b[3] += int64(len(junk)); return b }})
	f.Raw(junk)
	rep := run(t, f, Options{})
	_, got := ids(rep)
	if len(got) != 1 || !has(got[0], "PAD003") || rep.Signatures[0].Intact {
		t.Errorf("got %v\n%s", got, dump(rep))
	}
}

// TestSignedByteRangeDiffers: the /ByteRange the signed revision holds is not the one the
// final revision gives, though both leave out the same /Contents.
func TestSignedByteRangeDiffers(t *testing.T) {
	signers(t)
	f := testpdf.Basic()
	_, sig := f.SignField("Signature1", plain())
	body := objBody(f, sig)
	i := strings.Index(body, "/ByteRange [")
	j := i + strings.Index(body[i:], "]")
	written := body[i:j]
	// Change the last digit of the written range in the signed revision...
	last := written[len(written)-1]
	f.Replace(written+"]", written[:len(written)-1]+string("0123456789"[(last-'0'+1)%10])+"]")
	// ...and append a revision whose copy of the dictionary has the true one.
	f.Put(sig, body)
	f.Commit(testpdf.Catalog)
	rep := run(t, f, Options{})
	_, got := ids(rep)
	if len(got) != 1 || !has(got[0], "PAD002") || rep.Signatures[0].Intact {
		t.Errorf("got %v\n%s", got, dump(rep))
	}
}
