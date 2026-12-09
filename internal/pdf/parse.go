package pdf

import (
	"bytes"
	"fmt"
	"strconv"
)

// maxDepth bounds the nesting of arrays and dictionaries, so a hostile file cannot exhaust the
// stack.
const maxDepth = 256

func isWhite(c byte) bool {
	return c == 0 || c == '\t' || c == '\n' || c == '\f' || c == '\r' || c == ' '
}

func isDelimiter(c byte) bool {
	switch c {
	case '(', ')', '<', '>', '[', ']', '{', '}', '/', '%':
		return true
	}
	return false
}

func isRegular(c byte) bool { return !isWhite(c) && !isDelimiter(c) }

// SyntaxError is a place in the file the parser could not read.
type SyntaxError struct {
	Off int64
	Msg string
}

func (e *SyntaxError) Error() string { return fmt.Sprintf("offset %d: %s", e.Off, e.Msg) }

// Span is the byte range [Start, End) a value occupies in the file.
type Span struct{ Start, End int64 }

type parser struct {
	b     []byte
	pos   int
	depth int
	// spans, when not nil, receives the position of each value of the outermost dictionary.
	spans map[Name]Span
	// dup, when not nil, is told of a key that appears twice in a dictionary.
	dup func(k Name, off int64)
}

func (p *parser) errf(f string, a ...any) error {
	return &SyntaxError{Off: int64(p.pos), Msg: fmt.Sprintf(f, a...)}
}

// skip passes over white space and comments.
func (p *parser) skip() {
	for p.pos < len(p.b) {
		c := p.b[p.pos]
		if isWhite(c) {
			p.pos++
			continue
		}
		if c == '%' {
			for p.pos < len(p.b) && p.b[p.pos] != '\r' && p.b[p.pos] != '\n' {
				p.pos++
			}
			continue
		}
		return
	}
}

// keyword reads a run of regular characters.
func (p *parser) keyword() string {
	start := p.pos
	for p.pos < len(p.b) && isRegular(p.b[p.pos]) {
		p.pos++
	}
	return string(p.b[start:p.pos])
}

// hasKeyword reports whether kw, followed by a non-regular character or the end, is next.
func (p *parser) hasKeyword(kw string) bool {
	if !bytes.HasPrefix(p.b[p.pos:], []byte(kw)) {
		return false
	}
	end := p.pos + len(kw)
	return end == len(p.b) || !isRegular(p.b[end])
}

// object reads one direct object, or a reference.
func (p *parser) object() (Object, error) {
	p.skip()
	if p.pos >= len(p.b) {
		return nil, p.errf("unexpected end of data")
	}
	switch c := p.b[p.pos]; {
	case c == '/':
		return p.name()
	case c == '(':
		return p.literal()
	case c == '<':
		if p.pos+1 < len(p.b) && p.b[p.pos+1] == '<' {
			return p.dict()
		}
		return p.hex()
	case c == '[':
		return p.array()
	case c == '+' || c == '-' || c == '.' || (c >= '0' && c <= '9'):
		return p.numberOrRef()
	case isRegular(c):
		start := p.pos
		switch kw := p.keyword(); kw {
		case "true":
			return Bool(true), nil
		case "false":
			return Bool(false), nil
		case "null":
			return Null{}, nil
		default:
			p.pos = start
			return nil, p.errf("unexpected keyword %q", kw)
		}
	default:
		return nil, p.errf("unexpected character %q", c)
	}
}

func (p *parser) number() (Object, error) {
	start := p.pos
	tok := p.keyword()
	if tok == "" {
		return nil, p.errf("expected a number")
	}
	if i, err := strconv.ParseInt(tok, 10, 64); err == nil {
		return Int(i), nil
	}
	// A real: digits with at most one point, optionally signed. No exponent in PDF.
	digits, points := 0, 0
	for i := 0; i < len(tok); i++ {
		switch c := tok[i]; {
		case c >= '0' && c <= '9':
			digits++
		case c == '.':
			points++
		case (c == '+' || c == '-') && i == 0:
		default:
			p.pos = start
			return nil, p.errf("malformed number %q", tok)
		}
	}
	if digits == 0 || points > 1 {
		p.pos = start
		return nil, p.errf("malformed number %q", tok)
	}
	f, err := strconv.ParseFloat(tok, 64)
	if err != nil {
		// Only digits too many for a float64 reach here.
		p.pos = start
		return nil, p.errf("malformed number %q", tok)
	}
	return Real(f), nil
}

func (p *parser) numberOrRef() (Object, error) {
	o, err := p.number()
	if err != nil {
		return nil, err
	}
	n, ok := o.(Int)
	if !ok || n < 0 {
		return o, nil
	}
	save := p.pos
	p.skip()
	if p.pos < len(p.b) && p.b[p.pos] >= '0' && p.b[p.pos] <= '9' {
		g, err := p.number()
		if gi, ok := g.(Int); err == nil && ok && gi >= 0 {
			p.skip()
			if p.hasKeyword("R") {
				p.pos++
				if int64(n) > 1<<31 || int64(gi) > 65535 {
					return nil, p.errf("reference %d %d R out of range", n, gi)
				}
				return Ref{Num: int(n), Gen: int(gi)}, nil
			}
		}
	}
	p.pos = save
	return o, nil
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func (p *parser) name() (Object, error) {
	p.pos++ // '/'
	var out []byte
	for p.pos < len(p.b) && isRegular(p.b[p.pos]) {
		c := p.b[p.pos]
		if c == '#' && p.pos+2 < len(p.b) {
			h, ok1 := unhex(p.b[p.pos+1])
			l, ok2 := unhex(p.b[p.pos+2])
			if ok1 && ok2 {
				out = append(out, h<<4|l)
				p.pos += 3
				continue
			}
		}
		out = append(out, c)
		p.pos++
	}
	return Name(out), nil
}

func (p *parser) literal() (Object, error) {
	start := p.pos
	p.pos++ // '('
	var out []byte
	nest := 1
	for p.pos < len(p.b) {
		c := p.b[p.pos]
		p.pos++
		switch c {
		case '(':
			nest++
			out = append(out, c)
		case ')':
			nest--
			if nest == 0 {
				return String(out), nil
			}
			out = append(out, c)
		case '\r':
			// An end of line inside a string is read as a line feed, whatever its form.
			if p.pos < len(p.b) && p.b[p.pos] == '\n' {
				p.pos++
			}
			out = append(out, '\n')
		case '\\':
			if p.pos >= len(p.b) {
				break
			}
			e := p.b[p.pos]
			p.pos++
			switch e {
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case '(', ')', '\\':
				out = append(out, e)
			case '\r':
				if p.pos < len(p.b) && p.b[p.pos] == '\n' {
					p.pos++
				}
			case '\n':
			default:
				if e >= '0' && e <= '7' {
					v := int(e - '0')
					for i := 0; i < 2 && p.pos < len(p.b) && p.b[p.pos] >= '0' && p.b[p.pos] <= '7'; i++ {
						v = v*8 + int(p.b[p.pos]-'0')
						p.pos++
					}
					out = append(out, byte(v))
				} else {
					// An unknown escape: the backslash is ignored.
					out = append(out, e)
				}
			}
		default:
			out = append(out, c)
		}
	}
	p.pos = start
	return nil, p.errf("unterminated string")
}

func (p *parser) hex() (Object, error) {
	start := p.pos
	p.pos++ // '<'
	var out []byte
	var hi byte
	half := false
	for p.pos < len(p.b) {
		c := p.b[p.pos]
		p.pos++
		if c == '>' {
			if half {
				out = append(out, hi<<4)
			}
			return String(out), nil
		}
		if isWhite(c) {
			continue
		}
		v, ok := unhex(c)
		if !ok {
			p.pos--
			return nil, p.errf("invalid character %q in a hexadecimal string", c)
		}
		if half {
			out = append(out, hi<<4|v)
		} else {
			hi = v
		}
		half = !half
	}
	p.pos = start
	return nil, p.errf("unterminated hexadecimal string")
}

func (p *parser) array() (Object, error) {
	if p.depth++; p.depth > maxDepth {
		return nil, p.errf("arrays and dictionaries nested more than %d deep", maxDepth)
	}
	defer func() { p.depth-- }()
	p.pos++ // '['
	arr := Array{}
	for {
		p.skip()
		if p.pos >= len(p.b) {
			return nil, p.errf("unterminated array")
		}
		if p.b[p.pos] == ']' {
			p.pos++
			return arr, nil
		}
		o, err := p.object()
		if err != nil {
			return nil, err
		}
		arr = append(arr, o)
	}
}

func (p *parser) dict() (Object, error) {
	if p.depth++; p.depth > maxDepth {
		return nil, p.errf("arrays and dictionaries nested more than %d deep", maxDepth)
	}
	defer func() { p.depth-- }()
	outer := p.depth == 1 && p.spans != nil
	p.pos += 2 // "<<"
	d := Dict{}
	for {
		p.skip()
		if p.pos >= len(p.b) {
			return nil, p.errf("unterminated dictionary")
		}
		if p.b[p.pos] == '>' {
			if p.pos+1 < len(p.b) && p.b[p.pos+1] == '>' {
				p.pos += 2
				return d, nil
			}
			return nil, p.errf("expected >>")
		}
		if p.b[p.pos] != '/' {
			return nil, p.errf("expected a name as dictionary key")
		}
		k, _ := p.name()
		p.skip()
		start := p.pos
		v, err := p.object()
		if err != nil {
			return nil, err
		}
		key := k.(Name)
		if _, dup := d[key]; dup && p.dup != nil {
			// Readers disagree on which of two equal keys wins, so a file that has them can show
			// one value to one reader and another to the next. Keep the last, as PDFBox does,
			// and report it.
			p.dup(key, int64(start))
		}
		// A null value is the same as an absent key.
		if _, isNull := v.(Null); !isNull {
			d[key] = v
		} else {
			delete(d, key)
		}
		if outer {
			p.spans[key] = Span{int64(start), int64(p.pos)}
		}
	}
}

// ParseObject reads one object from b, for tests and for content outside the file's objects.
func ParseObject(b []byte) (Object, error) {
	p := &parser{b: b}
	return p.object()
}
