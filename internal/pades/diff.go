package pades

import (
	"fmt"
	"sort"
	"strings"

	"github.com/sriharifortitude/padescheck/internal/pdf"
)

// Category is what kind of change a later revision made. The categories follow the DocMDP
// permission levels of ISO 32000: what a certification signature may allow.
type Category int

const (
	// LTV is validation data added for long-term validation: the /DSS dictionary, document
	// timestamps, the extension that declares them. Allowed at every DocMDP level.
	LTV Category = iota
	// Signing is a new signature: its field, value and appearance. Allowed at levels 2 and 3.
	Signing
	// FormFill is a form field's value and appearance changed. Allowed at levels 2 and 3.
	FormFill
	// Metadata is document metadata, structure and version: nothing a reader sees on a page.
	Metadata
	// Annotation is an annotation added, removed or changed, including form fields created or
	// moved. Allowed at level 3. An annotation can cover signed content.
	Annotation
	// Content is what pages show: their content streams, resources, size, number.
	Content
	// Other is anything else: document actions, JavaScript, attachments, a signed field
	// changed. Not allowed at any level.
	Other
)

var categoryNames = [...]string{"ltv", "signing", "form-fill", "metadata", "annotation", "content", "other"}

func (c Category) String() string { return categoryNames[c] }

// Change is one difference between a signed revision and the final document.
type Change struct {
	Category Category
	// Where locates the change: "page 2 /Contents", "field \"Approval\" /V".
	Where string
}

// maxSteps bounds the work comparing two revisions; a hostile file can make the object
// graph enormous by sharing.
const maxSteps = 2_000_000

type differ struct {
	a, b *pdf.Doc
	// anchors are objects compared where they are, by their own walkers: pages, annotations,
	// form fields and signature dictionaries. A reference to one from anywhere else (an
	// outline entry, an open action, /Perms) is equal if it names the same object, so that a
	// signature widget added to a page does not make everything pointing at the page differ.
	anchors map[int]bool
	memo    map[[2]int]bool
	pending map[[2]int]bool
	steps   int
	out     []Change
	seen    map[Change]bool
}

// Diff compares the document as revision a showed it with the document as b shows it, and
// returns what changed, each change once, in a stable order.
func Diff(a, b *pdf.Doc) []Change {
	df := newDiffer(a, b)
	ca, errA := a.Catalog()
	cb, errB := b.Catalog()
	if errA != nil || errB != nil {
		df.add(Other, "the document catalog cannot be read")
		return df.out
	}
	df.catalog(ca, cb)
	if !df.equal(a.Trailer["Info"], b.Trailer["Info"], 0) {
		df.add(Metadata, "document information dictionary (/Info)")
	}
	if df.steps > maxSteps {
		df.add(Other, fmt.Sprintf("comparison stopped after %d steps; later changes may be missing", maxSteps))
	}
	return df.out
}

func newDiffer(a, b *pdf.Doc) *differ {
	df := &differ{a: a, b: b, anchors: map[int]bool{}, memo: map[[2]int]bool{}, pending: map[[2]int]bool{}, seen: map[Change]bool{}}
	// An object is an anchor only if it plays the same parts in both revisions. Otherwise a
	// later revision could list, say, the page's content stream in /Annots, and the stream,
	// rewritten, would then be compared by its object number alone.
	ka, kb := roles(a), roles(b)
	for n, k := range ka {
		if n != 0 && kb[n] == k {
			df.anchors[n] = true
		}
	}
	return df
}

// annotationTypes are the annotation subtypes of ISO 32000-2 Table 171. Only a dictionary of
// one of them counts as an annotation anchor: a font or an XObject listed in /Annots must
// still be compared as what it is.
var annotationTypes = map[pdf.Name]bool{
	"Text": true, "Link": true, "FreeText": true, "Line": true, "Square": true, "Circle": true,
	"Polygon": true, "PolyLine": true, "Highlight": true, "Underline": true, "Squiggly": true,
	"StrikeOut": true, "Caret": true, "Stamp": true, "Ink": true, "Popup": true,
	"FileAttachment": true, "Sound": true, "Movie": true, "Screen": true, "Widget": true,
	"PrinterMark": true, "TrapNet": true, "Watermark": true, "3D": true, "Redact": true,
	"Projection": true, "RichMedia": true,
}

func isAnnotation(d pdf.Dict) bool {
	t := d.Name("Type")
	return d != nil && (t == "" || t == "Annot") && annotationTypes[d.Name("Subtype")]
}

func isSigDict(d pdf.Dict) bool {
	t := d.Name("Type")
	_, hasContents := d["Contents"]
	return d != nil && (t == "" || t == "Sig" || t == "DocTimeStamp") && hasContents
}

// The parts an object can play, for anchors.
const (
	roleRoot = 1 << iota
	rolePage
	roleAnnot
	roleField
	roleWidget
	roleSig
)

// roles returns the parts each object plays in d: the catalog, pages, annotations (which
// must be dictionaries), form fields and widgets, and signature values (dictionaries).
func roles(d *pdf.Doc) map[int]int {
	m := map[int]int{}
	if r, ok := d.Trailer["Root"].(pdf.Ref); ok {
		m[r.Num] |= roleRoot
	}
	for _, p := range pages(d) {
		m[p.Ref.Num] |= rolePage
		arr, _ := d.R(p.Dict["Annots"]).(pdf.Array)
		for _, o := range arr {
			if r, ok := o.(pdf.Ref); ok {
				if a, _ := d.R(r).(pdf.Dict); isAnnotation(a) {
					m[r.Num] |= roleAnnot
				}
			}
		}
	}
	for _, f := range fields(d) {
		m[f.Ref.Num] |= roleField
		for _, w := range f.Widgets {
			m[w.Ref.Num] |= roleWidget
		}
		if f.isSig() {
			if r, ok := f.value().(pdf.Ref); ok {
				if v, _ := d.R(r).(pdf.Dict); isSigDict(v) {
					m[r.Num] |= roleSig
				}
			}
		}
	}
	delete(m, 0)
	return m
}

func (df *differ) add(c Category, where string) {
	ch := Change{c, where}
	if !df.seen[ch] {
		df.seen[ch] = true
		df.out = append(df.out, ch)
	}
}

// equal compares x from document a and y from document b, following references in each.
func (df *differ) equal(x, y pdf.Object, depth int) bool {
	df.steps++
	if df.steps > maxSteps || depth > 500 {
		return false
	}
	rx, xIsRef := x.(pdf.Ref)
	ry, yIsRef := y.(pdf.Ref)
	if xIsRef && yIsRef {
		if df.anchors[rx.Num] || df.anchors[ry.Num] {
			return rx == ry
		}
		key := [2]int{rx.Num, ry.Num}
		if v, ok := df.memo[key]; ok {
			return v
		}
		if df.pending[key] {
			return true // a cycle: equal so far, decided by the rest of the comparison
		}
		df.pending[key] = true
		v := df.equal(df.a.R(x), df.b.R(y), depth+1)
		delete(df.pending, key)
		df.memo[key] = v
		return v
	}
	if xIsRef {
		x = df.a.R(x)
	}
	if yIsRef {
		y = df.b.R(y)
	}
	switch xv := x.(type) {
	case nil, pdf.Null:
		switch y.(type) {
		case nil, pdf.Null:
			return true
		}
		return false
	case pdf.Bool:
		yv, ok := y.(pdf.Bool)
		return ok && xv == yv
	case pdf.Int, pdf.Real:
		xf, _ := number(x)
		yf, ok := number(y)
		return ok && xf == yf
	case pdf.Name:
		yv, ok := y.(pdf.Name)
		return ok && xv == yv
	case pdf.String:
		yv, ok := y.(pdf.String)
		return ok && string(xv) == string(yv)
	case pdf.Array:
		yv, ok := y.(pdf.Array)
		if !ok || len(xv) != len(yv) {
			return false
		}
		for i := range xv {
			if !df.equal(xv[i], yv[i], depth+1) {
				return false
			}
		}
		return true
	case pdf.Dict:
		yv, ok := y.(pdf.Dict)
		return ok && df.equalDict(xv, yv, nil, depth)
	case *pdf.Stream:
		yv, ok := y.(*pdf.Stream)
		return ok && string(xv.Raw) == string(yv.Raw) && df.equalDict(xv.Dict, yv.Dict, nil, depth)
	}
	return false
}

func number(o pdf.Object) (float64, bool) {
	switch v := o.(type) {
	case pdf.Int:
		return float64(v), true
	case pdf.Real:
		return float64(v), true
	}
	return 0, false
}

// equalDict compares two dictionaries, ignoring the keys in skip.
func (df *differ) equalDict(x, y pdf.Dict, skip map[pdf.Name]bool, depth int) bool {
	return len(df.changedKeys(x, y, skip, depth)) == 0
}

// changedKeys returns the keys whose values differ between x (in a) and y (in b), sorted.
func (df *differ) changedKeys(x, y pdf.Dict, skip map[pdf.Name]bool, depth int) []pdf.Name {
	var out []pdf.Name
	for _, k := range union(x, y) {
		if skip[k] {
			continue
		}
		if !df.equal(x[k], y[k], depth+1) {
			out = append(out, k)
		}
	}
	return out
}

func union(x, y pdf.Dict) []pdf.Name {
	ks := map[pdf.Name]bool{}
	for k := range x {
		ks[k] = true
	}
	for k := range y {
		ks[k] = true
	}
	out := make([]pdf.Name, 0, len(ks))
	for k := range ks {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// paths names what differs between x and y, descending through dictionaries: "/UR3 /Reference"
// rather than just the key above it. It gives at most five.
func (df *differ) paths(prefix string, x, y pdf.Object, depth int) []string {
	xd, okx := df.dictOf(df.a, x)
	yd, oky := df.dictOf(df.b, y)
	if x == nil && oky {
		return []string{prefix + " added, with " + keyList(yd)}
	}
	if !okx || !oky || depth >= 4 {
		return []string{prefix}
	}
	var out []string
	for _, k := range df.changedKeys(xd, yd, nil, depth) {
		sub := prefix + " /" + string(k)
		switch {
		case xd[k] == nil:
			out = append(out, sub+" added")
		case yd[k] == nil:
			out = append(out, sub+" removed")
		default:
			out = append(out, df.paths(sub, xd[k], yd[k], depth+1)...)
		}
		if len(out) >= 5 {
			return out[:5]
		}
	}
	if len(out) == 0 {
		return []string{prefix} // a stream's data, or a type change
	}
	return out
}

func keyList(d pdf.Dict) string {
	ks := d.Keys()
	if len(ks) == 0 {
		return "nothing in it"
	}
	parts := make([]string, len(ks))
	for i, k := range ks {
		parts[i] = "/" + string(k)
	}
	return strings.Join(parts, " ")
}

func (df *differ) dictOf(d *pdf.Doc, o pdf.Object) (pdf.Dict, bool) {
	if r, ok := o.(pdf.Ref); ok && df.anchors[r.Num] {
		return nil, false
	}
	switch v := d.R(o).(type) {
	case pdf.Dict:
		return v, true
	case *pdf.Stream:
		return nil, false
	}
	return nil, false
}

func (df *differ) catalog(ca, cb pdf.Dict) {
	for _, k := range df.changedKeys(ca, cb, map[pdf.Name]bool{"Pages": true, "AcroForm": true}, 0) {
		where := "catalog /" + string(k)
		switch k {
		case "DSS", "Extensions":
			df.add(LTV, where)
		case "Version", "Metadata", "StructTreeRoot", "MarkInfo", "Lang", "ViewerPreferences", "PageLabels", "OutputIntents", "PieceInfo":
			df.add(Metadata, where)
		case "Names":
			df.names(ca[k], cb[k])
		default:
			// /OpenAction, /AA, /Names, /Perms, /Outlines, /OCProperties, /Collection and the rest.
			for _, p := range df.paths(where, ca[k], cb[k], 0) {
				df.add(Other, p)
			}
		}
	}
	df.pages()
	df.form(df.a.R(ca["AcroForm"]), df.b.R(cb["AcroForm"]))
}

// names sorts changes to the catalog's name trees by what each tree holds.
func (df *differ) names(x, y pdf.Object) {
	xd, _ := df.a.R(x).(pdf.Dict)
	yd, _ := df.b.R(y).(pdf.Dict)
	if xd == nil {
		xd = pdf.Dict{}
	}
	if yd == nil {
		yd = pdf.Dict{}
	}
	for _, k := range df.changedKeys(xd, yd, nil, 0) {
		where := "catalog /Names /" + string(k)
		switch k {
		case "AP":
			df.add(Annotation, where+" (named annotation appearances)")
		case "Dests":
			df.add(Metadata, where+" (named destinations)")
		default:
			// /JavaScript, /EmbeddedFiles, /Templates, /Pages and the rest.
			df.add(Other, where)
		}
	}
}

func (df *differ) pages() {
	pa, _ := pageTree(df.a)
	pb, skipped := pageTree(df.b)
	// What was not walked was not compared: report it, even if the signed revision had the
	// same, since a change there would otherwise go unseen.
	for _, w := range skipped {
		df.add(Other, w)
	}
	byRef := map[int]int{}
	for i, p := range pa {
		if p.Ref.Num != 0 {
			byRef[p.Ref.Num] = i
		}
	}
	formA, formB := widgetSet(df.a), widgetSet(df.b)
	matched := map[int]bool{}
	for j, p := range pb {
		i, ok := byRef[p.Ref.Num]
		if !ok || p.Ref.Num == 0 {
			if j < len(pa) && p.Ref.Num == 0 && pa[j].Ref.Num == 0 {
				i, ok = j, true
			}
		}
		if !ok {
			df.add(Content, fmt.Sprintf("page %d added", j+1))
			continue
		}
		matched[i] = true
		where := fmt.Sprintf("page %d", j+1)
		if i != j {
			df.add(Content, fmt.Sprintf("page %d moved to position %d", i+1, j+1))
		}
		df.page(where, pa[i], p)
		df.annots(where, pa[i], p, formA, formB)
	}
	for i := range pa {
		if !matched[i] {
			df.add(Content, fmt.Sprintf("page %d removed", i+1))
		}
	}
}

func (df *differ) page(where string, x, y page) {
	for _, k := range df.changedKeys(x.Dict, y.Dict, map[pdf.Name]bool{"Parent": true, "Annots": true, "Resources": true, "MediaBox": true, "CropBox": true, "Rotate": true}, 0) {
		switch k {
		case "StructParents", "Metadata", "PieceInfo", "LastModified":
			df.add(Metadata, where+" /"+string(k))
		case "Tabs":
			df.add(FormFill, where+" /"+string(k))
		case "AA":
			df.add(Other, where+" /AA (page actions)")
		default:
			df.add(Content, where+" /"+string(k))
		}
	}
	for _, k := range df.changedKeys(x.Inherited, y.Inherited, nil, 0) {
		df.add(Content, where+" /"+string(k))
	}
}

// widgetSet returns the object numbers of the widgets of the document's form fields.
func widgetSet(d *pdf.Doc) map[int]*field {
	m := map[int]*field{}
	for _, f := range fields(d) {
		for _, w := range f.Widgets {
			if w.Ref.Num != 0 {
				m[w.Ref.Num] = f
			}
		}
	}
	return m
}

type annot struct {
	ref  pdf.Ref
	dict pdf.Dict
}

func (df *differ) annotList(d *pdf.Doc, p page) []annot {
	arr, _ := d.R(p.Dict["Annots"]).(pdf.Array)
	var out []annot
	for _, o := range arr {
		r, _ := o.(pdf.Ref)
		dict, _ := d.R(o).(pdf.Dict)
		if dict == nil {
			continue
		}
		out = append(out, annot{r, dict})
	}
	return out
}

func subtype(d pdf.Dict) string {
	if s := d.Name("Subtype"); s != "" {
		return string(s)
	}
	return "untyped"
}

func (df *differ) annots(where string, x, y page, formA, formB map[int]*field) {
	la, lb := df.annotList(df.a, x), df.annotList(df.b, y)
	byRef := map[int]annot{}
	var directA []annot
	for _, an := range la {
		if an.ref.Num != 0 {
			byRef[an.ref.Num] = an
		} else {
			directA = append(directA, an)
		}
	}
	matched := map[int]bool{}
	di := 0
	for _, an := range lb {
		var old annot
		found := false
		if an.ref.Num != 0 {
			old, found = byRef[an.ref.Num]
		} else if di < len(directA) {
			old, found = directA[di], true
			di++
		}
		if found && old.ref.Num != 0 {
			matched[old.ref.Num] = true
		}
		// Widgets of form fields are compared with their fields.
		_, inFormB := formB[an.ref.Num]
		_, inFormA := formA[an.ref.Num]
		if an.ref.Num != 0 && inFormB && (!found || inFormA) {
			continue
		}
		kind := subtype(an.dict) + " annotation"
		if an.dict.Name("Subtype") == "Widget" {
			kind = "widget annotation outside the form"
		}
		cat := Annotation
		if an.dict.Name("Subtype") == "Widget" {
			// No form workflow adds or changes a widget that belongs to no field; it can only
			// put something over the page.
			cat = Other
		}
		switch {
		case !found:
			df.add(cat, fmt.Sprintf("%s: %s added", where, kind))
		case !df.equal(old.dict, an.dict, 0):
			df.add(cat, fmt.Sprintf("%s: %s changed", where, kind))
		}
	}
	for _, an := range la {
		if an.ref.Num != 0 && !matched[an.ref.Num] {
			if _, inForm := formA[an.ref.Num]; inForm {
				continue
			}
			df.add(Annotation, fmt.Sprintf("%s: %s annotation removed", where, subtype(an.dict)))
		}
	}
	if len(lb)-len(la) < len(directA)-di {
		df.add(Annotation, where+": annotation removed")
	}
}

var fieldStructural = map[pdf.Name]bool{"Kids": true, "Parent": true, "P": true}

func (df *differ) form(x, y pdf.Object) {
	xd, _ := x.(pdf.Dict)
	yd, _ := y.(pdf.Dict)
	if xd == nil {
		xd = pdf.Dict{}
	}
	if yd == nil {
		yd = pdf.Dict{}
	}
	for _, k := range df.changedKeys(xd, yd, map[pdf.Name]bool{"Fields": true}, 0) {
		switch k {
		case "SigFlags":
			df.add(Signing, "form /SigFlags")
		case "DR", "DA", "NeedAppearances", "CO", "Q":
			df.add(FormFill, "form /"+string(k))
		default:
			df.add(Other, "form /"+string(k))
		}
	}
	fa, fb := fields(df.a), fields(df.b)
	byName := map[string]*field{}
	for _, f := range fa {
		byName[f.Name] = f
	}
	inB := map[string]bool{}
	for _, f := range fb {
		inB[f.Name] = true
		old, ok := byName[f.Name]
		where := fmt.Sprintf("field %q", f.Name)
		if !ok {
			switch {
			case f.isSig() && isDocTimestamp(df.b, f.value()):
				df.add(LTV, where+": document timestamp added")
			case f.isSig():
				df.add(Signing, where+": signature field added")
			default:
				df.add(Annotation, where+": form field added")
			}
			continue
		}
		df.field(where, old, f)
	}
	for _, f := range fa {
		if !inB[f.Name] {
			df.add(Other, fmt.Sprintf("field %q removed", f.Name))
		}
	}
}

func isDocTimestamp(d *pdf.Doc, v pdf.Object) bool {
	vd, _ := d.R(v).(pdf.Dict)
	return vd != nil && vd.Name("Type") == "DocTimeStamp"
}

// Flags that lock a field or its widget without hiding it: setting them is how signing
// software locks what was signed. /Ff ReadOnly (bit 1); /F Print (3), ReadOnly (7),
// Locked (8) and LockedContents (10). Hidden, Invisible and NoView are not among them.
var lockBits = map[pdf.Name]int64{"Ff": 1, "F": 4 | 64 | 128 | 512}

// onlyLocks reports whether key k (/F or /Ff) changed from x to y only by gaining lock bits.
func (df *differ) onlyLocks(x, y pdf.Dict, k pdf.Name) bool {
	mask, ok := lockBits[k]
	if !ok {
		return false
	}
	o, _ := df.a.R(x[k]).(pdf.Int)
	n, okN := df.b.R(y[k]).(pdf.Int)
	if !okN {
		return false
	}
	added := int64(n) &^ int64(o)
	return int64(n)&int64(o) == int64(o) && added&^mask == 0
}

func (df *differ) field(where string, x, y *field) {
	var keys []pdf.Name
	locks := true // every change to /F and /Ff only adds lock bits
	note := func(xd, yd pdf.Dict) {
		for _, k := range df.changedKeys(xd, yd, fieldStructural, 0) {
			keys = append(keys, k)
			if (k == "F" || k == "Ff") && !df.onlyLocks(xd, yd, k) {
				locks = false
			}
		}
	}
	note(x.Dict, y.Dict)
	// Compare widgets that are separate objects: the field itself is compared above.
	wa := map[int]widget{}
	for _, w := range x.Widgets {
		wa[w.Ref.Num] = w
	}
	widgetsChanged := len(x.Widgets) != len(y.Widgets)
	for _, w := range y.Widgets {
		if w.Ref == y.Ref && w.Ref.Num != 0 {
			continue
		}
		old, ok := wa[w.Ref.Num]
		if !ok {
			widgetsChanged = true
			continue
		}
		note(old.Dict, w.Dict)
	}
	if len(keys) == 0 && !widgetsChanged {
		return
	}
	keys = uniq(keys)
	names := make([]string, len(keys))
	for i, k := range keys {
		names[i] = "/" + string(k)
	}
	what := strings.Join(names, " ")
	if widgetsChanged {
		what = strings.TrimSpace(what + " widgets")
	}
	if x.isSig() {
		oldV := df.a.R(x.value())
		if _, unsigned := oldV.(pdf.Null); unsigned {
			if isDocTimestamp(df.b, y.value()) {
				df.add(LTV, where+": document timestamp added")
			} else {
				df.add(Signing, where+": signed")
			}
			return
		}
		// A field that was already signed: its value is that signature, and its appearance
		// is what a reader sees of it. Nothing may change but locking it.
		if !widgetsChanged && locks && onlyFlags(keys) {
			df.add(Signing, where+": signed field locked ("+what+")")
			return
		}
		df.add(Other, where+": signed field changed: "+what)
		return
	}
	if widgetsChanged {
		df.add(Annotation, where+": "+what)
		return
	}
	cat := FormFill
	for _, k := range keys {
		switch k {
		case "V", "AS", "AP", "MK", "DV", "I", "DA":
		case "F", "Ff":
			if !locks {
				cat = Annotation // a flag that hides the field or makes it editable again
			}
		default:
			cat = Annotation // /Rect and the rest move or reshape the field
		}
	}
	df.add(cat, where+": "+what)
}

func uniq(ks []pdf.Name) []pdf.Name {
	sort.Slice(ks, func(i, j int) bool { return ks[i] < ks[j] })
	out := ks[:0]
	for i, k := range ks {
		if i == 0 || k != ks[i-1] {
			out = append(out, k)
		}
	}
	return out
}

func onlyFlags(ks []pdf.Name) bool {
	for _, k := range ks {
		if k != "F" && k != "Ff" {
			return false
		}
	}
	return len(ks) > 0
}
