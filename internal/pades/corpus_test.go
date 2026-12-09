// Some corpus files carry certificates with negative serial numbers, which Go refuses unless
// told otherwise; cmd/padescheck sets the same.
//go:debug x509negativeserial=1

package pades

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite testdata/dss-corpus.json from this run, keeping the notes")

// golden is testdata/dss-corpus.json: what padescheck says about each file of the EU DSS test
// corpus. Result has one word per signature: I or i for intact or not, V or v for valid or
// not, then its finding IDs. Note, where there is one, names the DSS test that asserts the same
// outcome for the file (checked by hand), or says how and why padescheck differs.
type golden struct {
	Source string           `json:"source"`
	Files  map[string]*gold `json:"files"`
}

type gold struct {
	Result   string `json:"result"`
	Document string `json:"document,omitempty"`
	Note     string `json:"note,omitempty"`
}

func summarise(rep *Report) *gold {
	idList := func(fs []Finding) string {
		seen := map[string]bool{}
		var out []string
		for _, f := range fs {
			if !seen[f.ID] {
				seen[f.ID] = true
				out = append(out, f.ID)
			}
		}
		sort.Strings(out)
		return strings.Join(out, ",")
	}
	var words []string
	for _, s := range rep.Signatures {
		w := map[bool]string{true: "I", false: "i"}[s.Intact] + map[bool]string{true: "V", false: "v"}[s.Valid]
		if ids := idList(s.Findings); ids != "" {
			w += "[" + ids + "]"
		}
		words = append(words, w)
	}
	return &gold{Result: strings.Join(words, " "), Document: idList(rep.Findings)}
}

// TestDSSCorpus checks every PDF of the DSS corpus against testdata/dss-corpus.json. Set
// PADESCHECK_CORPUS to the directory scripts/fetch_dss.py writes.
func TestDSSCorpus(t *testing.T) {
	root := os.Getenv("PADESCHECK_CORPUS")
	if root == "" {
		t.Skip("PADESCHECK_CORPUS is not set")
	}
	path := filepath.Join("..", "..", "testdata", "dss-corpus.json")
	var want golden
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	got := map[string]*gold{}
	err = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.EqualFold(filepath.Ext(p), ".pdf") {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rep, err := Check(data, Options{})
		if err != nil {
			got[rel] = &gold{Result: "error: " + err.Error()}
			return nil
		}
		got[rel] = summarise(rep)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if *update {
		for k, g := range got {
			if w, ok := want.Files[k]; ok {
				g.Note = w.Note
			}
		}
		want.Files = got
		out, _ := json.MarshalIndent(want, "", "  ")
		if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if len(got) != len(want.Files) {
		t.Errorf("%d files in the corpus, %d in %s", len(got), len(want.Files), path)
	}
	for k, w := range want.Files {
		g, ok := got[k]
		switch {
		case !ok:
			t.Errorf("%s: not in the corpus", k)
		case g.Result != w.Result || g.Document != w.Document:
			t.Errorf("%s: got %q %q, want %q %q (%s)", k, g.Result, g.Document, w.Result, w.Document, w.Note)
		}
	}
}
