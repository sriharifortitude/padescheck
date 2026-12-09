package pades

import (
	"fmt"

	"github.com/sriharifortitude/padescheck/internal/pdf"
)

// field is a terminal form field: one with a value, as opposed to a node that only groups
// others.
type field struct {
	Name string
	Ref  pdf.Ref // zero if the field is a direct object
	Dict pdf.Dict
	FT   pdf.Name // inherited from ancestors if not set on the field
	// Widgets are the field's widget annotations: the field itself if it is merged with its
	// widget, or its kids.
	Widgets []widget
}

type widget struct {
	Ref  pdf.Ref
	Dict pdf.Dict
}

// isSig reports whether the field is a signature field.
func (f *field) isSig() bool { return f.FT == "Sig" }

// value returns the field's /V, inherited if needed, unresolved.
func (f *field) value() pdf.Object { return f.Dict["V"] }

const maxFields = 100000

// fields returns the terminal fields of the document's AcroForm, in tree order. Names are
// the fully qualified names, parts joined with dots.
func fields(d *pdf.Doc) []*field {
	cat, err := d.Catalog()
	if err != nil {
		return nil
	}
	af, _ := d.R(cat["AcroForm"]).(pdf.Dict)
	if af == nil {
		return nil
	}
	arr, _ := d.R(af["Fields"]).(pdf.Array)
	var out []*field
	seen := map[int]bool{}
	var walk func(o pdf.Object, parent string, ft pdf.Name, v pdf.Object, depth int)
	walk = func(o pdf.Object, parent string, ft pdf.Name, v pdf.Object, depth int) {
		if depth > 64 || len(out) >= maxFields {
			return
		}
		ref, isRef := o.(pdf.Ref)
		if isRef {
			if seen[ref.Num] {
				return
			}
			seen[ref.Num] = true
		}
		dict, _ := d.R(o).(pdf.Dict)
		if dict == nil {
			return
		}
		name := parent
		if t, ok := dict["T"].(pdf.String); ok {
			if name != "" {
				name += "."
			}
			name += textString(t)
		}
		if f, ok := dict["FT"].(pdf.Name); ok {
			ft = f
		}
		if val, ok := dict["V"]; ok {
			v = val
		}
		kids, _ := d.R(dict["Kids"]).(pdf.Array)
		var widgets []widget
		hasFieldKids := false
		for _, k := range kids {
			kd, _ := d.R(k).(pdf.Dict)
			if kd == nil {
				continue
			}
			if _, isField := kd["T"]; isField {
				hasFieldKids = true
				walk(k, name, ft, v, depth+1)
				continue
			}
			kr, _ := k.(pdf.Ref)
			widgets = append(widgets, widget{Ref: kr, Dict: kd})
		}
		if hasFieldKids && len(widgets) == 0 {
			return
		}
		if len(kids) == 0 || dict.Name("Subtype") == "Widget" {
			widgets = append([]widget{{Ref: ref, Dict: dict}}, widgets...)
		}
		f := &field{Name: name, Dict: dict, FT: ft, Widgets: widgets}
		if isRef {
			f.Ref = ref
		}
		if _, ok := dict["V"]; !ok && v != nil {
			// The value is inherited; keep it on the field for comparisons.
			nd := pdf.Dict{}
			for k, x := range dict {
				nd[k] = x
			}
			nd["V"] = v
			f.Dict = nd
		}
		out = append(out, f)
	}
	for _, o := range arr {
		walk(o, "", "", nil, 0)
	}
	return out
}

// textString decodes a PDF text string: UTF-16BE with a byte order mark, UTF-8 with one, or
// PDFDocEncoding, read here as Latin-1 for its printable range.
func textString(s pdf.String) string {
	b := []byte(s)
	if len(b) >= 2 && b[0] == 0xfe && b[1] == 0xff {
		var rs []rune
		for i := 2; i+1 < len(b); i += 2 {
			u := rune(b[i])<<8 | rune(b[i+1])
			if u >= 0xd800 && u < 0xdc00 && i+3 < len(b) {
				l := rune(b[i+2])<<8 | rune(b[i+3])
				if l >= 0xdc00 && l < 0xe000 {
					rs = append(rs, 0x10000+(u-0xd800)<<10+(l-0xdc00))
					i += 2
					continue
				}
			}
			rs = append(rs, u)
		}
		return string(rs)
	}
	if len(b) >= 3 && b[0] == 0xef && b[1] == 0xbb && b[2] == 0xbf {
		return string(b[3:])
	}
	rs := make([]rune, len(b))
	for i, c := range b {
		rs[i] = rune(c)
	}
	return string(rs)
}

// page is a page with the attributes it inherits from the page tree resolved.
type page struct {
	Ref  pdf.Ref
	Dict pdf.Dict
	// Inherited holds /Resources, /MediaBox, /CropBox and /Rotate as they apply to the page.
	Inherited pdf.Dict
}

const maxPages = 100000

var inheritable = []pdf.Name{"Resources", "MediaBox", "CropBox", "Rotate"}

// pages returns the document's pages in order.
func pages(d *pdf.Doc) []page {
	out, _ := pageTree(d)
	return out
}

// pageTree returns the document's pages in order, and what of the page tree it did not
// follow: nodes past the depth or page limit, and nodes it had already met. A viewer may show
// those, so a comparison that skips them must say so.
func pageTree(d *pdf.Doc) ([]page, []string) {
	cat, err := d.Catalog()
	if err != nil {
		return nil, nil
	}
	var out []page
	var skipped []string
	seen := map[int]bool{}
	var walk func(o pdf.Object, inh pdf.Dict, depth int)
	walk = func(o pdf.Object, inh pdf.Dict, depth int) {
		if depth > 64 || len(out) >= maxPages {
			if len(skipped) < 10 {
				skipped = append(skipped, fmt.Sprintf("the page tree goes deeper than 64 levels or past %d pages; the rest was not compared", maxPages))
			}
			return
		}
		ref, isRef := o.(pdf.Ref)
		if isRef {
			if seen[ref.Num] {
				if len(skipped) < 10 {
					skipped = append(skipped, fmt.Sprintf("object %v appears more than once in the page tree", ref))
				}
				return
			}
			seen[ref.Num] = true
		}
		dict, _ := d.R(o).(pdf.Dict)
		if dict == nil {
			return
		}
		cur := pdf.Dict{}
		for k, v := range inh {
			cur[k] = v
		}
		for _, k := range inheritable {
			if v, ok := dict[k]; ok {
				cur[k] = v
			}
		}
		if dict.Name("Type") == "Pages" || (dict["Kids"] != nil && dict.Name("Type") != "Page") {
			kids, _ := d.R(dict["Kids"]).(pdf.Array)
			for _, k := range kids {
				walk(k, cur, depth+1)
			}
			return
		}
		out = append(out, page{Ref: ref, Dict: dict, Inherited: cur})
	}
	walk(cat["Pages"], pdf.Dict{}, 0)
	return out, skipped
}
