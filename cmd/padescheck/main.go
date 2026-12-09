// Old signing certificates sometimes have negative serial numbers, which Go refuses unless
// told otherwise. Allowing them only lets such a certificate be read; it is still checked.

//go:debug x509negativeserial=1

// Command padescheck checks the signatures in PDF files: that each signature's byte range
// covers what it should, that the CMS signature verifies, and what revisions added after a
// signature changed, sorted by what a certification signature would permit.
package main

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"unicode"

	"github.com/sriharifortitude/padescheck/internal/pades"
)

// Version is set when linking a release; otherwise Go's build information gives it.
var Version = "dev"

const usage = `padescheck checks the signatures in PDF files.

  padescheck [flags] FILE.pdf...

For each signature and document timestamp it checks:
  - the /ByteRange starts the file, ends at the end of a revision, and leaves out exactly
    this signature's /Contents in the revision it signed;
  - the CMS signature verifies over those bytes, with its signing-certificate attribute and
    any signature timestamp;
  - what later revisions changed, compared object by object with the signed revision, and
    whether a certification signature (DocMDP) permits it.

Flags:
  --trust FILE      PEM certificates to accept as trust anchors (repeatable); without it,
                    certificate chains are not checked
  --certs FILE      PEM intermediate certificates for building chains (repeatable)
  --changes         list every change made after each signature
  --json            write the result as JSON
  --extract DIR     write each signature's CMS (N.p7s) and the bytes it covers (N.signed)
                    to DIR, to check with other tools: openssl cms -verify -binary
                    -inform DER -in N.p7s -content N.signed -noverify
  --fail-on LEVEL   exit 1 if a finding is at least this severe: info, low, medium,
                    high (default) or none
  --version         print the version

Exit status: 0 no finding at or above --fail-on, 1 at least one, 2 usage error or a file
that is not a readable PDF.
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func versionString() string {
	if Version != "dev" {
		return Version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return Version
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("padescheck", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var trust, certs multi
	fs.Var(&trust, "trust", "")
	fs.Var(&certs, "certs", "")
	asJSON := fs.Bool("json", false, "")
	showChanges := fs.Bool("changes", false, "")
	failOn := fs.String("fail-on", "high", "")
	showVersion := fs.Bool("version", false, "")
	extract := fs.String("extract", "", "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, usage)
			return 0
		}
		fmt.Fprintf(stderr, "padescheck: %v\n\n%s", err, usage)
		return 2
	}
	if *showVersion {
		fmt.Fprintf(stdout, "padescheck %s\n", versionString())
		return 0
	}
	threshold, ok := map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "none": 99}[*failOn]
	if !ok {
		fmt.Fprintf(stderr, "padescheck: --fail-on must be info, low, medium, high or none\n")
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var opt pades.Options
	if len(trust) > 0 {
		opt.Roots = x509.NewCertPool()
		for _, f := range trust {
			cs, err := readPEM(f)
			if err != nil {
				fmt.Fprintf(stderr, "padescheck: %v\n", err)
				return 2
			}
			for _, c := range cs {
				opt.Roots.AddCert(c)
			}
		}
	}
	for _, f := range certs {
		cs, err := readPEM(f)
		if err != nil {
			fmt.Fprintf(stderr, "padescheck: %v\n", err)
			return 2
		}
		opt.Intermediates = append(opt.Intermediates, cs...)
	}
	status := 0
	var results []jsonFile
	for _, name := range fs.Args() {
		data, err := os.ReadFile(name)
		if err != nil {
			fmt.Fprintf(stderr, "padescheck: %v\n", err)
			status = 2
			continue
		}
		rep, err := pades.Check(data, opt)
		if err != nil {
			fmt.Fprintf(stderr, "padescheck: %s: not a readable PDF: %v\n", safe(name), err)
			status = 2
			continue
		}
		if *extract != "" {
			if err := writeExtract(*extract, name, data, rep, len(fs.Args()) > 1); err != nil {
				fmt.Fprintf(stderr, "padescheck: %v\n", err)
				return 2
			}
		}
		if worst(rep) >= threshold && status == 0 {
			status = 1
		}
		if *asJSON {
			results = append(results, toJSON(name, rep))
		} else {
			writeText(stdout, name, rep, *showChanges)
		}
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if results == nil {
			results = []jsonFile{}
		}
		enc.Encode(results)
	}
	return status
}

// writeExtract writes each signature's CMS and signed bytes into dir. With several files, the
// names start with the file's base name.
func writeExtract(dir, name string, data []byte, r *pades.Report, prefix bool) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	base := ""
	if prefix {
		base = strings.TrimSuffix(filepath.Base(name), filepath.Ext(name)) + "-"
	}
	for _, s := range r.Signatures {
		br := s.ByteRange
		if s.CMS == nil || len(br) != 4 || br[0] != 0 || br[1] < 0 || br[2] < br[1] || br[3] < 0 || br[2]+br[3] > int64(len(data)) {
			continue
		}
		signed := append(append([]byte{}, data[:br[1]]...), data[br[2]:br[2]+br[3]]...)
		stem := filepath.Join(dir, fmt.Sprintf("%s%d", base, s.N))
		if err := os.WriteFile(stem+".p7s", s.CMS, 0o644); err != nil {
			return err
		}
		if err := os.WriteFile(stem+".signed", signed, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func readPEM(name string) ([]*x509.Certificate, error) {
	b, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	var out []*x509.Certificate
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", name, err)
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no PEM certificates", name)
	}
	return out, nil
}

func worst(r *pades.Report) int {
	w := -1
	for _, f := range r.Findings {
		w = max(w, int(f.Severity))
	}
	for _, s := range r.Signatures {
		for _, f := range s.Findings {
			w = max(w, int(f.Severity))
		}
	}
	return w
}

// safe replaces control and format characters (bidi overrides among them) with escapes, so
// text from the file cannot rewrite the terminal or reorder what is shown.
func safe(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == unicode.ReplacementChar || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			fmt.Fprintf(&b, "\\u{%x}", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func writeText(w io.Writer, name string, r *pades.Report, showChanges bool) {
	fmt.Fprintf(w, "%s: %d bytes, %d cross-reference section(s), %d signature(s)\n", safe(name), r.Size, r.Revisions, len(r.Signatures))
	for _, s := range r.Signatures {
		kind := "signature"
		if s.Timestamp {
			kind = "document timestamp"
		}
		fields := make([]string, len(s.Fields))
		for i, f := range s.Fields {
			fields[i] = fmt.Sprintf("%q", safe(f))
		}
		fmt.Fprintf(w, "\n%s %d, field %s", kind, s.N, strings.Join(fields, ", "))
		if s.Certification > 0 {
			fmt.Fprintf(w, ", certification (DocMDP level %d)", s.Certification)
		}
		fmt.Fprintln(w)
		sub := s.SubFilter
		if sub == "" {
			sub = "(no /SubFilter)"
		}
		fmt.Fprintf(w, "  format     %s", safe(sub))
		if s.Hash != "" {
			fmt.Fprintf(w, ", %s", s.Hash)
		}
		fmt.Fprintln(w)
		if s.Signer != "" {
			fmt.Fprintf(w, "  signer     %s\n", safe(s.Signer))
			fmt.Fprintf(w, "  issuer     %s\n", safe(s.Issuer))
		}
		if s.Covers > 0 {
			extent := "the whole file"
			if !s.WholeFile {
				extent = fmt.Sprintf("bytes 0 to %d of %d", s.Covers, r.Size)
			}
			fmt.Fprintf(w, "  covers     %s\n", extent)
		}
		fmt.Fprintf(w, "  result     %s\n", verdict(s))
		if s.ClaimedTime != "" {
			fmt.Fprintf(w, "  claimed    %s\n", safe(s.ClaimedTime))
		}
		if s.TimeProved != "" {
			fmt.Fprintf(w, "  timestamp  %s\n", s.TimeProved)
		}
		fmt.Fprintf(w, "  chain      %s\n", s.Chain)
		if len(s.Changes) > 0 {
			counts := map[pades.Category]int{}
			var order []pades.Category
			for _, c := range s.Changes {
				if counts[c.Category] == 0 {
					order = append(order, c.Category)
				}
				counts[c.Category]++
			}
			var parts []string
			for _, c := range order {
				parts = append(parts, fmt.Sprintf("%s %d", c, counts[c]))
			}
			fmt.Fprintf(w, "  changed    later: %s\n", strings.Join(parts, ", "))
			if showChanges {
				for _, c := range s.Changes {
					fmt.Fprintf(w, "             %-10s %s\n", c.Category, safe(c.Where))
				}
			}
		}
		for _, f := range s.Findings {
			fmt.Fprintf(w, "  %-6s %s %s\n", f.Severity, f.ID, safe(f.Message))
		}
	}
	if len(r.Findings) > 0 {
		fmt.Fprintf(w, "\ndocument\n")
		for _, f := range r.Findings {
			fmt.Fprintf(w, "  %-6s %s %s\n", f.Severity, f.ID, safe(f.Message))
		}
	}
	for _, p := range r.Problems {
		fmt.Fprintf(w, "  repair     %s\n", safe(p))
	}
	fmt.Fprintln(w)
}

func verdict(s *pades.Signature) string {
	var parts []string
	if s.Intact {
		parts = append(parts, "byte range intact")
	} else {
		parts = append(parts, "byte range NOT intact")
	}
	if s.Valid {
		parts = append(parts, "signature valid")
	} else {
		parts = append(parts, "signature NOT valid")
	}
	return strings.Join(parts, ", ")
}

type jsonFinding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
}

type jsonChange struct {
	Category string `json:"category"`
	Where    string `json:"where"`
}

type jsonSignature struct {
	N             int           `json:"n"`
	Fields        []string      `json:"fields"`
	Timestamp     bool          `json:"document_timestamp"`
	SubFilter     string        `json:"subfilter"`
	Hash          string        `json:"hash,omitempty"`
	ByteRange     []int64       `json:"byte_range"`
	Covers        int64         `json:"covers"`
	WholeFile     bool          `json:"whole_file"`
	Intact        bool          `json:"intact"`
	Valid         bool          `json:"valid"`
	Signer        string        `json:"signer,omitempty"`
	Issuer        string        `json:"issuer,omitempty"`
	Name          string        `json:"name,omitempty"`
	Reason        string        `json:"reason,omitempty"`
	Location      string        `json:"location,omitempty"`
	ClaimedTime   string        `json:"claimed_time,omitempty"`
	TimeProved    string        `json:"timestamp,omitempty"`
	Chain         string        `json:"chain"`
	Certification int           `json:"certification_level,omitempty"`
	Changes       []jsonChange  `json:"changes"`
	Findings      []jsonFinding `json:"findings"`
}

type jsonFile struct {
	File       string          `json:"file"`
	Size       int64           `json:"size"`
	Sections   int             `json:"xref_sections"`
	Signatures []jsonSignature `json:"signatures"`
	Findings   []jsonFinding   `json:"findings"`
	Repairs    []string        `json:"repairs"`
}

func findingsJSON(fs []pades.Finding) []jsonFinding {
	out := []jsonFinding{}
	for _, f := range fs {
		out = append(out, jsonFinding{f.ID, f.Severity.String(), f.Message})
	}
	return out
}

func toJSON(name string, r *pades.Report) jsonFile {
	jf := jsonFile{File: name, Size: r.Size, Sections: r.Revisions, Signatures: []jsonSignature{}, Findings: findingsJSON(r.Findings), Repairs: r.Problems}
	if jf.Repairs == nil {
		jf.Repairs = []string{}
	}
	for _, s := range r.Signatures {
		js := jsonSignature{
			N: s.N, Fields: s.Fields, Timestamp: s.Timestamp, SubFilter: s.SubFilter, Hash: s.Hash,
			ByteRange: s.ByteRange, Covers: s.Covers, WholeFile: s.WholeFile, Intact: s.Intact, Valid: s.Valid,
			Signer: s.Signer, Issuer: s.Issuer, Name: s.Name, Reason: s.Reason, Location: s.Location,
			ClaimedTime: s.ClaimedTime, TimeProved: s.TimeProved, Chain: s.Chain, Certification: s.Certification,
			Changes: []jsonChange{}, Findings: findingsJSON(s.Findings),
		}
		if js.ByteRange == nil {
			js.ByteRange = []int64{}
		}
		for _, c := range s.Changes {
			js.Changes = append(js.Changes, jsonChange{c.Category.String(), c.Where})
		}
		jf.Signatures = append(jf.Signatures, js)
	}
	return jf
}
