package pdf

import (
	"bytes"
	"compress/zlib"
	"math/rand"
	"strings"
	"testing"
)

func deflate(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	w.Write(b)
	w.Close()
	return buf.Bytes()
}

func TestFlate(t *testing.T) {
	data := []byte(strings.Repeat("padescheck ", 100))
	z := deflate(t, data)
	got, err := Decode(&Stream{Dict: Dict{"Filter": Name("FlateDecode")}, Raw: z})
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("got %q, %v", got, err)
	}
	// A wrong Adler-32 checksum is ignored, as viewers ignore it.
	bad := append([]byte{}, z...)
	bad[len(bad)-1] ^= 0xff
	if got, err := Decode(&Stream{Dict: Dict{"Filter": Name("Fl")}, Raw: bad}); err != nil || !bytes.Equal(got, data) {
		t.Errorf("bad checksum: %q, %v", got, err)
	}
	// So is a missing end: a truncated stream gives what it has.
	if got, err := Decode(&Stream{Dict: Dict{"Filter": Name("FlateDecode")}, Raw: z[:len(z)-8]}); err != nil || !bytes.HasPrefix(data, got) {
		t.Errorf("truncated: %q, %v", got, err)
	}
	for _, raw := range [][]byte{nil, {0x78}, {0x00, 0x00}, {0x78, 0xbb, 1, 2}} {
		if _, err := Decode(&Stream{Dict: Dict{"Filter": Name("FlateDecode")}, Raw: raw}); err == nil {
			t.Errorf("%x: decoded", raw)
		}
	}
}

func TestFlateBomb(t *testing.T) {
	z := deflate(t, make([]byte, MaxDecoded+1))
	if _, err := Decode(&Stream{Dict: Dict{"Filter": Name("FlateDecode")}, Raw: z}); err == nil {
		t.Error("a stream decoding to more than MaxDecoded was accepted")
	}
}

// pngEncode applies PNG filter type ft to each row, the way an xref stream writer does.
func pngEncode(rows [][]byte, bpp int, ft byte) []byte {
	var out []byte
	prev := make([]byte, len(rows[0]))
	for _, row := range rows {
		out = append(out, ft)
		for i, x := range row {
			var a, c byte
			if i >= bpp {
				a, c = row[i-bpp], prev[i-bpp]
			}
			b := prev[i]
			var p byte
			switch ft {
			case 1:
				p = a
			case 2:
				p = b
			case 3:
				p = byte((int(a) + int(b)) / 2)
			case 4:
				p = paeth(a, b, c)
			}
			out = append(out, x-p)
		}
		prev = row
	}
	return out
}

func TestPNGPredictors(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	const cols, colors = 7, 1
	var rows [][]byte
	var want []byte
	for i := 0; i < 5; i++ {
		row := make([]byte, cols*colors)
		r.Read(row)
		rows = append(rows, row)
		want = append(want, row...)
	}
	for ft := byte(0); ft <= 4; ft++ {
		enc := pngEncode(rows, colors, ft)
		parms := Dict{"Predictor": Int(12), "Columns": Int(cols), "Colors": Int(colors)}
		got, err := Decode(&Stream{Dict: Dict{"Filter": Name("FlateDecode"), "DecodeParms": parms}, Raw: deflate(t, enc)})
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("filter type %d: got %x, %v; want %x", ft, got, err, want)
		}
	}
}

func TestTIFFPredictor(t *testing.T) {
	enc := []byte{10, 1, 1, 1, 20, 2, 2, 2}
	want := []byte{10, 11, 12, 13, 20, 22, 24, 26}
	parms := Dict{"Predictor": Int(2), "Columns": Int(4)}
	got, err := Decode(&Stream{Dict: Dict{"Filter": Name("FlateDecode"), "DecodeParms": parms}, Raw: deflate(t, enc)})
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("got %v, %v", got, err)
	}
}

func TestPredictorBadParameters(t *testing.T) {
	for _, parms := range []Dict{
		{"Predictor": Int(12), "Columns": Int(0)},
		{"Predictor": Int(12), "Colors": Int(99)},
		{"Predictor": Int(12), "BitsPerComponent": Int(3)},
		{"Predictor": Int(2), "BitsPerComponent": Int(16)},
		{"Predictor": Int(9)},
	} {
		_, err := Decode(&Stream{Dict: Dict{"Filter": Name("FlateDecode"), "DecodeParms": parms}, Raw: deflate(t, []byte{0, 1, 2, 3})})
		if err == nil {
			t.Errorf("%v: decoded", parms)
		}
	}
}

func TestASCIIHex(t *testing.T) {
	for in, want := range map[string]string{
		"48656C6C6F>":   "Hello",
		"48 65\n6c 6f>": "Helo",
		"414>":          "A@",
		"4142":          "AB",
	} {
		got, err := Decode(&Stream{Dict: Dict{"Filter": Name("AHx")}, Raw: []byte(in)})
		if err != nil || string(got) != want {
			t.Errorf("%q: got %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := Decode(&Stream{Dict: Dict{"Filter": Name("ASCIIHexDecode")}, Raw: []byte("4G>")}); err == nil {
		t.Error("4G decoded")
	}
}

func TestFilterChain(t *testing.T) {
	data := []byte("chained")
	hex := []byte(strings.ToUpper(string(bytesToHex(deflate(t, data)))) + ">")
	got, err := Decode(&Stream{Dict: Dict{"Filter": Array{Name("ASCIIHexDecode"), Name("FlateDecode")}}, Raw: hex})
	if err != nil || !bytes.Equal(got, data) {
		t.Errorf("got %q, %v", got, err)
	}
	if _, err := Decode(&Stream{Dict: Dict{"Filter": Name("DCTDecode")}, Raw: []byte{1}}); err == nil {
		t.Error("an unsupported filter decoded")
	}
}

func bytesToHex(b []byte) []byte {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&15])
	}
	return out
}
