package pdf

import (
	"bytes"
	"compress/flate"
	"errors"
	"fmt"
	"io"
)

// MaxDecoded is the most bytes one stream may decode to. Xref and object streams are small;
// the limit stops a compressed bomb.
const MaxDecoded = 64 << 20

// Decode returns the stream's data with its filters undone. It handles FlateDecode (with PNG
// and TIFF predictors) and ASCIIHexDecode, which is all xref and object streams use in practice.
func Decode(s *Stream) ([]byte, error) {
	data := s.Raw
	filters, params := filterList(s.Dict)
	for i, f := range filters {
		var parm Dict
		if i < len(params) {
			parm, _ = params[i].(Dict)
		}
		var err error
		switch f {
		case "FlateDecode", "Fl":
			if data, err = inflate(data); err != nil {
				return nil, err
			}
			if data, err = unpredict(data, parm); err != nil {
				return nil, err
			}
		case "ASCIIHexDecode", "AHx":
			if data, err = asciiHex(data); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("filter /%s is not supported", f)
		}
	}
	return data, nil
}

func filterList(d Dict) ([]Name, Array) {
	var fs []Name
	switch f := d["Filter"].(type) {
	case Name:
		fs = []Name{f}
	case Array:
		for _, e := range f {
			if n, ok := e.(Name); ok {
				fs = append(fs, n)
			}
		}
	}
	var ps Array
	switch p := d["DecodeParms"].(type) {
	case Dict:
		ps = Array{p}
	case Array:
		ps = p
	}
	return fs, ps
}

func inflate(b []byte) ([]byte, error) {
	// A zlib stream: a two-byte header, deflate data, an Adler-32 checksum. Some writers get the
	// checksum wrong, so read the deflate data directly and ignore it, as viewers do.
	if len(b) < 2 || b[0]&0x0f != 8 || (uint(b[0])<<8|uint(b[1]))%31 != 0 {
		return nil, errors.New("FlateDecode: not a zlib stream")
	}
	if b[1]&0x20 != 0 {
		return nil, errors.New("FlateDecode: a preset dictionary is not supported")
	}
	r := flate.NewReader(bytes.NewReader(b[2:]))
	defer r.Close()
	out, err := io.ReadAll(io.LimitReader(r, MaxDecoded+1))
	if len(out) > MaxDecoded {
		return nil, fmt.Errorf("FlateDecode: decodes to more than %d bytes", MaxDecoded)
	}
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, fmt.Errorf("FlateDecode: %v", err)
	}
	return out, nil
}

func intParam(d Dict, k Name, def int) int {
	if v, ok := d[k].(Int); ok {
		return int(v)
	}
	return def
}

func unpredict(b []byte, parm Dict) ([]byte, error) {
	pred := intParam(parm, "Predictor", 1)
	if pred == 1 {
		return b, nil
	}
	colors := intParam(parm, "Colors", 1)
	bpc := intParam(parm, "BitsPerComponent", 8)
	cols := intParam(parm, "Columns", 1)
	if colors < 1 || colors > 32 || cols < 1 || cols > 1<<20 || (bpc != 1 && bpc != 2 && bpc != 4 && bpc != 8 && bpc != 16) {
		return nil, errors.New("predictor: bad parameters")
	}
	bpp := (colors*bpc + 7) / 8
	row := (colors*bpc*cols + 7) / 8
	if pred == 2 {
		if bpc != 8 {
			return nil, errors.New("TIFF predictor: only 8 bits per component is supported")
		}
		out := append([]byte(nil), b...)
		for r := 0; r+row <= len(out); r += row {
			for i := bpp; i < row; i++ {
				out[r+i] += out[r+i-bpp]
			}
		}
		return out, nil
	}
	if pred < 10 || pred > 15 {
		return nil, fmt.Errorf("predictor %d is not supported", pred)
	}
	var out []byte
	prev := make([]byte, row)
	for len(b) > 0 {
		if len(b) < row+1 {
			// A short last row: decode what there is.
			if len(b) <= 1 {
				break
			}
		}
		n := row + 1
		if n > len(b) {
			n = len(b)
		}
		typ, in := b[0], b[1:n]
		b = b[n:]
		cur := make([]byte, row)
		copy(cur, in)
		for i := 0; i < len(in); i++ {
			var a, c byte
			if i >= bpp {
				a = cur[i-bpp]
				c = prev[i-bpp]
			}
			up := prev[i]
			switch typ {
			case 0:
			case 1:
				cur[i] += a
			case 2:
				cur[i] += up
			case 3:
				cur[i] += byte((int(a) + int(up)) / 2)
			case 4:
				cur[i] += paeth(a, up, c)
			default:
				return nil, fmt.Errorf("PNG predictor: unknown row filter %d", typ)
			}
		}
		out = append(out, cur[:len(in)]...)
		prev = cur
	}
	return out, nil
}

func paeth(a, b, c byte) byte {
	p := int(a) + int(b) - int(c)
	pa, pb, pc := abs(p-int(a)), abs(p-int(b)), abs(p-int(c))
	switch {
	case pa <= pb && pa <= pc:
		return a
	case pb <= pc:
		return b
	}
	return c
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func asciiHex(b []byte) ([]byte, error) {
	var out []byte
	var hi byte
	half := false
	for _, c := range b {
		if c == '>' {
			break
		}
		if isWhite(c) {
			continue
		}
		v, ok := unhex(c)
		if !ok {
			return nil, fmt.Errorf("ASCIIHexDecode: invalid character %q", c)
		}
		if half {
			out = append(out, hi<<4|v)
		} else {
			hi = v
		}
		half = !half
	}
	if half {
		out = append(out, hi<<4)
	}
	return out, nil
}
