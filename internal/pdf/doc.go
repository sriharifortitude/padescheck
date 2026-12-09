package pdf

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
)

type entryKind byte

const (
	free entryKind = iota
	inFile
	inStream
)

type xrefEntry struct {
	kind   entryKind
	off    int64 // inFile: offset of "n g obj"
	gen    int
	stream int // inStream: the object stream's number
	index  int // inStream: the object's index in it
}

// Section is one cross-reference section: a table and its trailer, or an xref stream.
type Section struct {
	// Off is the offset startxref or a /Prev gave for it.
	Off int64
	// Stream is true for a cross-reference stream.
	Stream  bool
	Trailer Dict
	entries map[int]xrefEntry
}

// Doc is a PDF file as its last cross-reference section describes it.
type Doc struct {
	data []byte
	// Sections are the cross-reference sections, newest first, as /Prev links them.
	Sections []*Section
	// Trailer is the newest trailer.
	Trailer Dict
	// Problems are things the reader tolerated: a wrong stream /Length, an xref offset that
	// missed its object. Each is a place where readers may differ.
	Problems []string

	xref      map[int]xrefEntry
	cache     map[int]Object
	busy      map[int]bool
	stms      map[int]*objStream
	recovered map[Ref]int64
	budget    int64
}

// decodeBudget is the most bytes all the streams of one document may decode to together.
const decodeBudget = 512 << 20

// ErrNoStartxref is returned for data that does not end with a startxref pointer.
var ErrNoStartxref = errors.New("no startxref at the end of the file")

// Open reads the cross-reference sections of data, from the last startxref back through
// /Prev, and returns a Doc that resolves objects as that last section says.
func Open(data []byte) (*Doc, error) {
	d := &Doc{
		data:   data,
		xref:   map[int]xrefEntry{},
		cache:  map[int]Object{},
		busy:   map[int]bool{},
		stms:   map[int]*objStream{},
		budget: decodeBudget,
	}
	kw, off, err := lastStartxref(data)
	if err != nil {
		return nil, err
	}
	seen := map[int64]bool{}
	first := true
	for {
		if len(d.Sections) >= 4096 {
			return nil, errors.New("more than 4096 cross-reference sections")
		}
		s, err := d.readSection(off)
		if err != nil || seen[off] {
			if err == nil {
				err = errors.New("the /Prev chain loops")
			}
			// Repair as viewers do, and say so: this is where two readers can disagree.
			alt, ok := d.findSection(first, kw, off, seen)
			if !ok {
				return nil, fmt.Errorf("cross-reference section at offset %d: %w", off, err)
			}
			if first {
				d.problemf("startxref gives offset %d, which holds no cross-reference section (%v); used the one at %d", off, err, alt)
			} else {
				d.problemf("/Prev gives offset %d, which holds no cross-reference section (%v); used the one at %d", off, err, alt)
			}
			off = alt
			if s, err = d.readSection(off); err != nil {
				return nil, fmt.Errorf("cross-reference section at offset %d: %w", off, err)
			}
		}
		seen[off] = true
		first = false
		d.Sections = append(d.Sections, s)
		if !s.Stream {
			if xs, ok := s.Trailer["XRefStm"].(Int); ok {
				// A hybrid file: the table's entries come first, then the stream's.
				hs, err := d.readSection(int64(xs))
				if err != nil {
					return nil, fmt.Errorf("/XRefStm at offset %d: %w", xs, err)
				}
				for n, e := range hs.entries {
					if _, ok := s.entries[n]; !ok {
						s.entries[n] = e
					}
				}
			}
		}
		prev, ok := s.Trailer["Prev"].(Int)
		if !ok {
			break
		}
		kw = off
		off = int64(prev)
	}
	for i := len(d.Sections) - 1; i >= 0; i-- {
		for n, e := range d.Sections[i].entries {
			d.xref[n] = e
		}
	}
	d.Trailer = d.Sections[0].Trailer
	return d, nil
}

// Data returns the bytes the document was opened from.
func (d *Doc) Data() []byte { return d.data }

func (d *Doc) dupKey(k Name, off int64) {
	d.problemf("offset %d: key /%s appears twice in a dictionary; the last is used", off, k)
}

func (d *Doc) problemf(f string, a ...any) {
	if len(d.Problems) < 100 {
		d.Problems = append(d.Problems, fmt.Sprintf(f, a...))
	}
}

// lastStartxref returns where the last "startxref" keyword is and the offset after it, or -1
// for an offset that is not in the file.
func lastStartxref(data []byte) (int64, int64, error) {
	from := 0
	if len(data) > 4096 {
		from = len(data) - 4096
	}
	i := bytes.LastIndex(data[from:], []byte("startxref"))
	if i < 0 {
		return 0, 0, ErrNoStartxref
	}
	kw := from + i
	return int64(kw), offsetAfter(data, kw), nil
}

func offsetAfter(data []byte, kw int) int64 {
	p := &parser{b: data, pos: kw + len("startxref")}
	p.skip()
	o, err := p.number()
	n, ok := o.(Int)
	if err != nil || !ok || n < 0 || int64(n) >= int64(len(data)) {
		return -1
	}
	return int64(n)
}

// findSection looks for the cross-reference section a broken pointer meant. For the last
// startxref, that is the last "xref" table before the keyword; for a /Prev, the section the
// startxref before the current section names, or else the last "xref" before it.
func (d *Doc) findSection(first bool, before, bad int64, seen map[int64]bool) (int64, bool) {
	ok := func(off int64) bool {
		if off < 0 || off == bad || seen[off] {
			return false
		}
		_, err := d.readSection(off)
		return err == nil
	}
	if !first {
		if i := bytes.LastIndex(d.data[:before], []byte("startxref")); i >= 0 {
			if off := offsetAfter(d.data, i); ok(off) {
				return off, true
			}
		}
	}
	end := int(before)
	for end > 0 {
		i := bytes.LastIndex(d.data[:end], []byte("xref"))
		if i < 0 {
			break
		}
		end = i
		if i >= 5 && string(d.data[i-5:i]) == "start" {
			continue
		}
		if i > 0 && isRegular(d.data[i-1]) {
			continue
		}
		if ok(int64(i)) {
			return int64(i), true
		}
	}
	return 0, false
}

func (d *Doc) readSection(off int64) (*Section, error) {
	if off < 0 || off >= int64(len(d.data)) {
		return nil, errors.New("offset outside the file")
	}
	p := &parser{b: d.data, pos: int(off)}
	p.skip()
	if p.hasKeyword("xref") {
		p.pos += 4
		return d.readTable(p, off)
	}
	return d.readXrefStream(off)
}

func (d *Doc) readTable(p *parser, off int64) (*Section, error) {
	s := &Section{Off: off, entries: map[int]xrefEntry{}}
	for {
		p.skip()
		if p.hasKeyword("trailer") {
			p.pos += len("trailer")
			o, err := p.object()
			if err != nil {
				return nil, fmt.Errorf("trailer: %w", err)
			}
			t, ok := o.(Dict)
			if !ok {
				return nil, errors.New("trailer is not a dictionary")
			}
			s.Trailer = t
			return s, nil
		}
		start, err1 := p.number()
		p.skip()
		count, err2 := p.number()
		st, ok1 := start.(Int)
		ct, ok2 := count.(Int)
		if err1 != nil || err2 != nil || !ok1 || !ok2 || st < 0 || ct < 0 || st+ct > 1<<23 {
			return nil, p.errf("expected a subsection header or trailer")
		}
		for i := 0; i < int(ct); i++ {
			p.skip()
			o, err1 := p.number()
			p.skip()
			g, err2 := p.number()
			p.skip()
			kw := p.keyword()
			oi, ok1 := o.(Int)
			gi, ok2 := g.(Int)
			if err1 != nil || err2 != nil || !ok1 || !ok2 || (kw != "n" && kw != "f") {
				return nil, p.errf("malformed entry %d of a subsection", i)
			}
			n := int(st) + i
			if _, dup := s.entries[n]; dup {
				continue // the first entry for a number in a section wins
			}
			if kw == "n" {
				s.entries[n] = xrefEntry{kind: inFile, off: int64(oi), gen: int(gi)}
			} else {
				s.entries[n] = xrefEntry{kind: free, gen: int(gi)}
			}
		}
	}
}

func (d *Doc) readXrefStream(off int64) (*Section, error) {
	_, _, o, err := d.parseIndirect(off, false)
	if err != nil {
		return nil, err
	}
	st, ok := o.(*Stream)
	if !ok || st.Dict.Name("Type") != "XRef" {
		return nil, errors.New("neither an xref table nor an xref stream")
	}
	data, err := d.decode(st)
	if err != nil {
		return nil, err
	}
	w, ok := st.Dict["W"].(Array)
	if !ok || len(w) != 3 {
		return nil, errors.New("xref stream /W is not an array of three")
	}
	var ws [3]int
	for i := range ws {
		v, ok := w[i].(Int)
		if !ok || v < 0 || v > 8 {
			return nil, errors.New("xref stream /W has a bad width")
		}
		ws[i] = int(v)
	}
	size, _ := st.Dict["Size"].(Int)
	index := Array{Int(0), size}
	if ix, ok := st.Dict["Index"].(Array); ok {
		index = ix
	}
	if len(index)%2 != 0 {
		return nil, errors.New("xref stream /Index has an odd length")
	}
	rowLen := ws[0] + ws[1] + ws[2]
	if rowLen == 0 {
		return nil, errors.New("xref stream /W is all zero")
	}
	s := &Section{Off: off, Stream: true, Trailer: st.Dict, entries: map[int]xrefEntry{}}
	pos := 0
	field := func(width int, def int64) int64 {
		if width == 0 {
			return def
		}
		var v int64
		for i := 0; i < width; i++ {
			v = v<<8 | int64(data[pos+i])
		}
		pos += width
		return v
	}
	for i := 0; i < len(index); i += 2 {
		first, ok1 := index[i].(Int)
		count, ok2 := index[i+1].(Int)
		if !ok1 || !ok2 || first < 0 || count < 0 || first+count > 1<<23 {
			return nil, errors.New("xref stream /Index has a bad range")
		}
		for j := 0; j < int(count); j++ {
			if pos+rowLen > len(data) {
				return nil, errors.New("xref stream is shorter than its /Index says")
			}
			typ := field(ws[0], 1)
			f2 := field(ws[1], 0)
			f3 := field(ws[2], 0)
			n := int(first) + j
			if _, dup := s.entries[n]; dup {
				continue
			}
			switch typ {
			case 0:
				s.entries[n] = xrefEntry{kind: free, gen: int(f3)}
			case 1:
				s.entries[n] = xrefEntry{kind: inFile, off: f2, gen: int(f3)}
			case 2:
				s.entries[n] = xrefEntry{kind: inStream, stream: int(f2), index: int(f3)}
			default:
				// Unknown types are to be read as references to the null object.
			}
		}
	}
	return s, nil
}

func (d *Doc) decode(s *Stream) ([]byte, error) {
	out, err := Decode(s)
	if err != nil {
		return nil, err
	}
	d.budget -= int64(len(out))
	if d.budget < 0 {
		return nil, errors.New("the document's streams decode to more than 512 MiB")
	}
	return out, nil
}

// parseIndirect reads "num gen obj ... endobj" at off. With resolve, an indirect /Length is
// looked up; without (while reading cross-references) the stream ends at "endstream".
func (d *Doc) parseIndirect(off int64, resolve bool) (int, int, Object, error) {
	return d.parseIndirectSpans(off, resolve, nil)
}

func (d *Doc) parseIndirectSpans(off int64, resolve bool, spans map[Name]Span) (int, int, Object, error) {
	if off < 0 || off >= int64(len(d.data)) {
		return 0, 0, nil, errors.New("offset outside the file")
	}
	p := &parser{b: d.data, pos: int(off), spans: spans, dup: d.dupKey}
	p.skip()
	no, err1 := p.number()
	p.skip()
	go_, err2 := p.number()
	p.skip()
	n, ok1 := no.(Int)
	g, ok2 := go_.(Int)
	if err1 != nil || err2 != nil || !ok1 || !ok2 || !p.hasKeyword("obj") {
		return 0, 0, nil, &SyntaxError{Off: off, Msg: "no \"n g obj\" here"}
	}
	p.pos += 3
	o, err := p.object()
	if err != nil {
		return 0, 0, nil, err
	}
	p.skip()
	if p.hasKeyword("stream") {
		dict, ok := o.(Dict)
		if !ok {
			return 0, 0, nil, p.errf("stream keyword after a non-dictionary")
		}
		p.pos += len("stream")
		switch {
		case p.pos < len(p.b) && p.b[p.pos] == '\n':
			p.pos++
		case p.pos+1 < len(p.b) && p.b[p.pos] == '\r' && p.b[p.pos+1] == '\n':
			p.pos += 2
		case p.pos < len(p.b) && p.b[p.pos] == '\r':
			p.pos++
			d.problemf("object %d %d: stream keyword followed by a lone carriage return", n, g)
		default:
			d.problemf("object %d %d: stream keyword not followed by an end of line", n, g)
		}
		start := p.pos
		end := -1
		if l, ok := d.length(dict["Length"], resolve); ok && l >= 0 && int64(start)+l <= int64(len(p.b)) {
			q := &parser{b: p.b, pos: start + int(l)}
			q.skip()
			if q.hasKeyword("endstream") {
				end = start + int(l)
				p.pos = q.pos + len("endstream")
			}
		}
		if end < 0 {
			i := bytes.Index(p.b[start:], []byte("endstream"))
			if i < 0 {
				return 0, 0, nil, p.errf("stream without endstream")
			}
			end = start + i
			p.pos = end + len("endstream")
			if end > start && p.b[end-1] == '\n' {
				end--
			}
			if end > start && p.b[end-1] == '\r' {
				end--
			}
			if resolve {
				d.problemf("object %d %d: /Length does not end the stream; read to endstream", n, g)
			}
		}
		o = &Stream{Dict: dict, Raw: p.b[start:end:end], Off: int64(start)}
		p.skip()
	}
	if !p.hasKeyword("endobj") {
		d.problemf("object %d %d: no endobj", n, g)
	}
	return int(n), int(g), o, nil
}

func (d *Doc) length(o Object, resolve bool) (int64, bool) {
	if r, ok := o.(Ref); ok {
		if !resolve {
			return 0, false
		}
		v, err := d.Get(r)
		if err != nil {
			return 0, false
		}
		o = v
	}
	l, ok := o.(Int)
	return int64(l), ok
}

// Get returns the object r refers to, or Null if the cross-reference has no such object.
func (d *Doc) Get(r Ref) (Object, error) {
	e, ok := d.xref[r.Num]
	if !ok || e.kind == free {
		return Null{}, nil
	}
	if e.kind == inFile && e.gen != r.Gen {
		d.problemf("reference %v: the cross-reference gives generation %d", r, e.gen)
		return Null{}, nil
	}
	if e.kind == inStream && r.Gen != 0 {
		return Null{}, nil
	}
	if o, ok := d.cache[r.Num]; ok {
		return o, nil
	}
	if d.busy[r.Num] {
		return nil, fmt.Errorf("object %v refers to itself while being read", r)
	}
	d.busy[r.Num] = true
	defer delete(d.busy, r.Num)
	var o Object
	var err error
	if e.kind == inFile {
		o, err = d.readAt(r, e.off)
	} else {
		o, err = d.fromStream(r.Num, e.stream, e.index)
	}
	if err != nil {
		return nil, fmt.Errorf("object %v: %w", r, err)
	}
	d.cache[r.Num] = o
	return o, nil
}

func (d *Doc) readAt(r Ref, off int64) (Object, error) {
	n, g, o, err := d.parseIndirect(off, true)
	if err == nil && n == r.Num && g == r.Gen {
		return o, nil
	}
	// The offset missed. Look for the object's header in the file, as viewers do, and say so.
	if roff, ok := d.recover(r); ok && roff != off {
		n, g, o, err2 := d.parseIndirect(roff, true)
		if err2 == nil && n == r.Num && g == r.Gen {
			d.problemf("object %v: cross-reference offset %d is wrong; found at %d", r, off, roff)
			return o, nil
		}
	}
	if err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("offset %d holds object %d %d", off, n, g)
}

// Offset returns where object r starts in the file, if it is stored directly in it.
func (d *Doc) Offset(r Ref) (int64, bool) {
	e, ok := d.xref[r.Num]
	if !ok || e.kind != inFile || e.gen != r.Gen {
		return 0, false
	}
	return e.off, true
}

// InObjectStream reports whether r is stored in an object stream.
func (d *Doc) InObjectStream(r Ref) bool {
	e, ok := d.xref[r.Num]
	return ok && e.kind == inStream
}

// DictWithSpans returns the dictionary r refers to, read from its place in the file, with the
// byte range of each of its values.
func (d *Doc) DictWithSpans(r Ref) (Dict, map[Name]Span, error) {
	off, ok := d.Offset(r)
	if !ok {
		if e, listed := d.xref[r.Num]; !listed || e.kind == free {
			return nil, nil, fmt.Errorf("there is no object %v", r)
		} else if e.kind == inStream {
			return nil, nil, fmt.Errorf("object %v is inside an object stream", r)
		}
		return nil, nil, fmt.Errorf("object %v has another generation", r)
	}
	spans := map[Name]Span{}
	n, g, o, err := d.parseIndirectSpans(off, true, spans)
	if err != nil {
		return nil, nil, err
	}
	if n != r.Num || g != r.Gen {
		return nil, nil, fmt.Errorf("offset %d holds object %d %d", off, n, g)
	}
	dict, ok := o.(Dict)
	if !ok {
		return nil, nil, fmt.Errorf("object %v is not a dictionary", r)
	}
	return dict, spans, nil
}

func (d *Doc) recover(r Ref) (int64, bool) {
	if d.recovered == nil {
		d.recovered = map[Ref]int64{}
		b := d.data
		for i := 0; i+3 <= len(b); {
			j := bytes.Index(b[i:], []byte("obj"))
			if j < 0 {
				break
			}
			at := i + j
			i = at + 3
			if i < len(b) && isRegular(b[i]) {
				continue
			}
			// Walk back over "num gen ".
			k := at
			for k > 0 && isWhite(b[k-1]) {
				k--
			}
			ge := k
			for k > 0 && b[k-1] >= '0' && b[k-1] <= '9' {
				k--
			}
			gs := k
			for k > 0 && isWhite(b[k-1]) {
				k--
			}
			ne := k
			for k > 0 && b[k-1] >= '0' && b[k-1] <= '9' {
				k--
			}
			ns := k
			if gs == ge || ns == ne || gs == ne || ge-gs > 5 || ne-ns > 10 || (ns > 0 && isRegular(b[ns-1])) {
				continue
			}
			var num, gen int
			fmt.Sscan(string(b[ns:ne]), &num)
			fmt.Sscan(string(b[gs:ge]), &gen)
			d.recovered[Ref{num, gen}] = int64(ns) // the last one in the file wins
		}
	}
	off, ok := d.recovered[r]
	return off, ok
}

type objStream struct {
	data  []byte
	first int
	nums  []int
	offs  []int
}

func (d *Doc) fromStream(num, stm, index int) (Object, error) {
	ostm, ok := d.stms[stm]
	if !ok {
		o, err := d.Get(Ref{stm, 0})
		if err != nil {
			return nil, fmt.Errorf("object stream %d: %w", stm, err)
		}
		s, ok := o.(*Stream)
		if !ok || s.Dict.Name("Type") != "ObjStm" {
			return nil, fmt.Errorf("object %d 0 is not an object stream", stm)
		}
		data, err := d.decode(s)
		if err != nil {
			return nil, fmt.Errorf("object stream %d: %w", stm, err)
		}
		n, _ := s.Dict["N"].(Int)
		first, _ := s.Dict["First"].(Int)
		if n < 0 || n > 1<<20 || first < 0 || int(first) > len(data) {
			return nil, fmt.Errorf("object stream %d: bad /N or /First", stm)
		}
		ostm = &objStream{data: data, first: int(first)}
		p := &parser{b: data[:first]}
		for i := 0; i < int(n); i++ {
			p.skip()
			a, err1 := p.number()
			p.skip()
			b, err2 := p.number()
			ai, ok1 := a.(Int)
			bi, ok2 := b.(Int)
			if err1 != nil || err2 != nil || !ok1 || !ok2 || ai < 0 || bi < 0 {
				return nil, fmt.Errorf("object stream %d: bad header", stm)
			}
			ostm.nums = append(ostm.nums, int(ai))
			ostm.offs = append(ostm.offs, int(bi))
		}
		d.stms[stm] = ostm
	}
	if index < 0 || index >= len(ostm.nums) || ostm.nums[index] != num {
		// The index is wrong; the header still says where the object is.
		index = -1
		for i, n := range ostm.nums {
			if n == num {
				index = i
				break
			}
		}
		if index < 0 {
			return nil, fmt.Errorf("object stream %d does not hold object %d", stm, num)
		}
		d.problemf("object %d: wrong index in object stream %d", num, stm)
	}
	at := ostm.first + ostm.offs[index]
	if at > len(ostm.data) {
		return nil, fmt.Errorf("object stream %d: offset past its end", stm)
	}
	p := &parser{b: ostm.data, pos: at, dup: d.dupKey}
	return p.object()
}

// Resolve follows references until it reaches a direct object.
func (d *Doc) Resolve(o Object) (Object, error) {
	for i := 0; i < 32; i++ {
		r, ok := o.(Ref)
		if !ok {
			return o, nil
		}
		var err error
		if o, err = d.Get(r); err != nil {
			return nil, err
		}
	}
	return nil, errors.New("a chain of 32 references")
}

// R resolves o and ignores errors, returning Null for anything it cannot read. Callers that
// must tell "absent" from "unreadable" use Resolve.
func (d *Doc) R(o Object) Object {
	v, err := d.Resolve(o)
	if err != nil || v == nil {
		return Null{}
	}
	return v
}

// Catalog returns the document catalog, the trailer's /Root.
func (d *Doc) Catalog() (Dict, error) {
	root, ok := d.Trailer["Root"]
	if !ok {
		return nil, errors.New("the trailer has no /Root")
	}
	o, err := d.Resolve(root)
	if err != nil {
		return nil, err
	}
	c, ok := o.(Dict)
	if !ok {
		return nil, errors.New("/Root is not a dictionary")
	}
	return c, nil
}

// Objects returns the numbers of every object the cross-reference lists as in use, sorted.
func (d *Doc) Objects() []int {
	var ns []int
	for n, e := range d.xref {
		if e.kind != free {
			ns = append(ns, n)
		}
	}
	sort.Ints(ns)
	return ns
}

// RevisionEnds returns where each revision the cross-reference chain describes ends: for each
// section, just past the "%%EOF" (and one end of line) after the first "startxref" that
// follows the section and points at it. Scanning the file for "%%EOF" instead would also stop
// inside a PDF embedded uncompressed in a stream. Sections without such a marker are left
// out. The ends are returned in file order.
func (d *Doc) RevisionEnds() []int64 {
	var ends []int64
	for _, sec := range d.Sections {
		from := int(sec.Off)
		for from < len(d.data) {
			i := bytes.Index(d.data[from:], []byte("startxref"))
			if i < 0 {
				break
			}
			kw := from + i
			from = kw + len("startxref")
			if offsetAfter(d.data, kw) != sec.Off {
				continue
			}
			j := bytes.Index(d.data[from:], []byte("%%EOF"))
			if j < 0 || j > 64 {
				break
			}
			e := from + j + 5
			if e < len(d.data) && d.data[e] == '\r' {
				e++
			}
			if e < len(d.data) && d.data[e] == '\n' {
				e++
			}
			ends = append(ends, int64(e))
			break
		}
	}
	sort.Slice(ends, func(i, j int) bool { return ends[i] < ends[j] })
	return ends
}
