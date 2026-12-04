package rules

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestCatalogComplete(t *testing.T) {
	all := All()
	if len(all) < 15 {
		t.Fatalf("catalog unexpectedly small: %d", len(all))
	}
	if !sort.SliceIsSorted(all, func(i, j int) bool { return all[i].ID < all[j].ID }) {
		t.Fatal("All() must be sorted")
	}
	for _, r := range all {
		if r.ID == "" || r.Title == "" || r.Why == "" || len(r.Remediation) == 0 {
			t.Errorf("%s: incomplete rule %+v", r.ID, r)
		}
		if !strings.Contains("ABCT", r.Class) || len(r.Class) != 1 {
			t.Errorf("%s: invalid class %q", r.ID, r.Class)
		}
		if g, ok := Get(r.ID); !ok || g.ID != r.ID {
			t.Errorf("Get(%s) failed", r.ID)
		}
		for _, s := range r.Remediation {
			if strings.TrimSpace(s) == "" {
				t.Errorf("%s: empty remediation step", r.ID)
			}
		}
	}
	if _, ok := Get("no-such-rule"); ok {
		t.Fatal("unknown rule found")
	}
}

// Every rule ID emitted anywhere in the code must be documented, so
// `hndlscan explain` and SARIF help never come back empty.
func TestEveryEmittedRuleIsDocumented(t *testing.T) {
	re := regexp.MustCompile(`Rule:\s*"([a-z0-9-]+)"|rule\s*:?=\s*"([a-z0-9-]+)"|f\.Rule, f\.Priority = "([a-z0-9-]+)"`)
	root := filepath.Join("..", "..")
	found := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "rules") {
			return filepath.SkipDir
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			for _, id := range m[1:] {
				if id != "" {
					found[id] = p
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) < 15 {
		t.Fatalf("rule extraction looks broken, found %d: %v", len(found), found)
	}
	for id, p := range found {
		if _, ok := Get(id); !ok {
			t.Errorf("rule %q emitted in %s is not in the catalog", id, p)
		}
	}
}
