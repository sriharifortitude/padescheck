package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sriharifortitude/padescheck/internal/testpdf"
)

type fixture struct {
	dir                     string
	clean, tampered, ca, ts string
}

func setup(t *testing.T) fixture {
	t.Helper()
	dir := t.TempDir()
	ca, err := testpdf.NewSigner("ecdsa", "CLI CA", nil, true, false)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := testpdf.NewSigner("ecdsa", "CLI Signer", ca, false, false)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	f := testpdf.Basic()
	f.SignField("Signature1", testpdf.Sig{Signer: signer, Extra: "/Reason (ok)"})
	clean := write("clean.pdf", f.Bytes())
	f.Annots = append(f.Annots, f.Add("<< /Type /Annot /Subtype /Text /Rect [1 1 2 2] >>"))
	f.PutPage()
	f.Commit(testpdf.Catalog)
	ts := write("annotated.pdf", f.Bytes())
	f.Replace("(Pay 100 EUR)", "(Pay 900 EUR)")
	tampered := write("tampered.pdf", f.Bytes())
	caPEM := write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw}))
	return fixture{dir, clean, tampered, caPEM, ts}
}

func runCLI(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestExitStatus(t *testing.T) {
	fx := setup(t)
	notPDF := filepath.Join(fx.dir, "x.pdf")
	os.WriteFile(notPDF, []byte("hello"), 0o644)
	cases := []struct {
		args []string
		code int
	}{
		{[]string{fx.clean}, 0},
		{[]string{"--fail-on", "info", fx.clean}, 0},
		{[]string{fx.ts}, 0},                        // an added annotation is medium
		{[]string{"--fail-on", "medium", fx.ts}, 1}, // ...which this threshold catches
		{[]string{fx.tampered}, 1},                  // the signature no longer verifies
		{[]string{"--fail-on", "none", fx.tampered}, 0},
		{[]string{fx.clean, fx.tampered}, 1},
		{[]string{notPDF}, 2},
		{[]string{filepath.Join(fx.dir, "missing.pdf")}, 2},
		{[]string{"--fail-on", "severe", fx.clean}, 2},
		{[]string{"--trust", fx.clean, fx.clean}, 2}, // not PEM
		{[]string{"--nope"}, 2},
		{nil, 2},
		{[]string{"--version"}, 0},
		{[]string{"-h"}, 0},
	}
	for _, c := range cases {
		if code, out, errs := runCLI(c.args...); code != c.code {
			t.Errorf("%v: exit %d, want %d\n%s%s", c.args, code, c.code, out, errs)
		}
	}
}

func TestText(t *testing.T) {
	fx := setup(t)
	_, out, _ := runCLI("--changes", "--trust", fx.ca, fx.ts)
	for _, want := range []string{
		"signature 1, field \"Signature1\"",
		"format     ETSI.CAdES.detached, SHA-256",
		"signer     CN=CLI Signer",
		"result     byte range intact, signature valid",
		"chain      trusted at the current time (revocation not checked)",
		"changed    later: annotation 1",
		"PAD022",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestJSONAndExtract(t *testing.T) {
	fx := setup(t)
	dir := filepath.Join(fx.dir, "out")
	code, out, errs := runCLI("--json", "--extract", dir, fx.clean)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	var files []struct {
		File       string `json:"file"`
		Signatures []struct {
			N         int     `json:"n"`
			Valid     bool    `json:"valid"`
			Intact    bool    `json:"intact"`
			ByteRange []int64 `json:"byte_range"`
			Reason    string  `json:"reason"`
			Findings  []any   `json:"findings"`
			Changes   []any   `json:"changes"`
		} `json:"signatures"`
		Findings []any    `json:"findings"`
		Repairs  []string `json:"repairs"`
	}
	if err := json.Unmarshal([]byte(out), &files); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(files) != 1 || len(files[0].Signatures) != 1 {
		t.Fatalf("%+v", files)
	}
	s := files[0].Signatures[0]
	if !s.Valid || !s.Intact || s.Reason != "ok" || s.Findings == nil || s.Changes == nil || files[0].Repairs == nil {
		t.Errorf("%+v", files[0])
	}
	data, _ := os.ReadFile(fx.clean)
	signed, err := os.ReadFile(filepath.Join(dir, "1.signed"))
	br := s.ByteRange
	if err != nil || !bytes.Equal(signed, append(append([]byte{}, data[:br[1]]...), data[br[2]:br[2]+br[3]]...)) {
		t.Errorf("1.signed: %v", err)
	}
	if p7s, err := os.ReadFile(filepath.Join(dir, "1.p7s")); err != nil || len(p7s) < 100 || p7s[0] != 0x30 {
		t.Errorf("1.p7s: %v", err)
	}
	// With nothing readable the JSON is still an array.
	_, out, _ = runCLI("--json", filepath.Join(fx.dir, "missing.pdf"))
	if strings.TrimSpace(out) != "[]" {
		t.Errorf("got %q", out)
	}
}

func TestSafe(t *testing.T) {
	rlo := string(rune(0x202e))
	for in, want := range map[string]string{
		"plain":                   "plain",
		"a" + rlo + "fdp.exe":     "a" + string(rune(0x5c)) + "u{202e}fdp.exe",
		"bell" + string(rune(7)):  "bell" + string(rune(0x5c)) + "u{7}",
		"Zo" + string(rune(0xeb)): "Zo" + string(rune(0xeb)),
	} {
		if got := safe(in); got != want {
			t.Errorf("safe(%q) = %q, want %q", in, got, want)
		}
	}
}
