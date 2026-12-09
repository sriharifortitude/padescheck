package pdf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCorpusOpens opens every PDF under $PADESCHECK_CORPUS and reads its catalog and every
// object its cross-reference lists. Every file must open and have a catalog; objects that
// cannot be read and repairs are logged.
func TestCorpusOpens(t *testing.T) {
	dir := os.Getenv("PADESCHECK_CORPUS")
	if dir == "" {
		t.Skip("PADESCHECK_CORPUS is not set")
	}
	var files []string
	filepath.WalkDir(dir, func(p string, e os.DirEntry, err error) error {
		if err == nil && !e.IsDir() && strings.EqualFold(filepath.Ext(p), ".pdf") {
			files = append(files, p)
		}
		return nil
	})
	if len(files) == 0 {
		t.Fatal("no PDF files in the corpus")
	}
	bad := 0
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		rel, _ := filepath.Rel(dir, f)
		d, err := Open(data)
		if err != nil {
			t.Logf("%s: open: %v", rel, err)
			bad++
			continue
		}
		if _, err := d.Catalog(); err != nil {
			t.Logf("%s: catalog: %v", rel, err)
			bad++
			continue
		}
		failed := 0
		var first error
		for _, n := range d.Objects() {
			if _, err := d.Get(Ref{n, d.xref[n].gen}); err != nil {
				failed++
				if first == nil {
					first = err
				}
			}
		}
		if failed > 0 {
			t.Logf("%s: %d objects unreadable, first: %v", rel, failed, first)
		}
		for _, p := range d.Problems {
			t.Logf("%s: problem: %s", rel, p)
		}
	}
	if bad > 0 {
		t.Errorf("%d of %d files could not be opened", bad, len(files))
	}
}
