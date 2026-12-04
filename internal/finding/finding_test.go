package finding

import (
	"strings"
	"testing"

	"github.com/shivankur-code/hndlscan/internal/policy"
)

func TestParsePriority(t *testing.T) {
	for in, want := range map[string]Priority{"P0": P0, "p1": P1, " P2 ": P2, "P3": P3} {
		got, ok := ParsePriority(in)
		if !ok || got != want {
			t.Errorf("ParsePriority(%q) = %v,%v", in, got, ok)
		}
	}
	for _, bad := range []string{"", "P", "P4", "P-1", "1", "PP", "P10", "none"} {
		if _, ok := ParsePriority(bad); ok {
			t.Errorf("ParsePriority(%q) should fail", bad)
		}
	}
	for p := P0; p <= P3; p++ {
		if back, ok := ParsePriority(p.String()); !ok || back != p {
			t.Errorf("round trip %v", p)
		}
	}
}

func TestFinalizeIDs(t *testing.T) {
	base := Finding{Rule: "r", Location: Location{Repo: "o/r", Path: "a.yaml"}, Algorithm: policy.Algo{Name: "X25519"}, Priority: P1, Secrets: []string{"b", "a"}}
	a, b := base, base
	a.Finalize()
	b.Finalize()
	if a.ID == "" || a.ID != b.ID || !strings.HasPrefix(a.ID, "HN-") || len(a.ID) != 13 {
		t.Fatalf("IDs must be stable and well-formed: %q %q", a.ID, b.ID)
	}
	if a.PriorityS != "P1" || strings.Join(a.Secrets, ",") != "a,b" {
		t.Fatalf("derived fields: %+v", a)
	}
	seen := map[string]bool{a.ID: true}
	for _, mut := range []func(*Finding){
		func(f *Finding) { f.Rule = "other" },
		func(f *Finding) { f.Location.Repo = "o/x" },
		func(f *Finding) { f.Location.Path = "b.yaml" },
		func(f *Finding) { f.Location.Host = "h:443" },
		func(f *Finding) { f.Location.System = "aws" },
		func(f *Finding) { f.Algorithm.Name = "P-256" },
		func(f *Finding) { f.Fingerprint = "sha256:1" },
		func(f *Finding) { f.Evidence = map[string]string{"key": "k"} },
	} {
		c := base
		mut(&c)
		c.Finalize()
		if seen[c.ID] {
			t.Fatalf("ID collision for distinct finding: %+v", c)
		}
		seen[c.ID] = true
	}
	// Priority and title must not affect identity (stable across policy re-rating).
	c := base
	c.Priority, c.Title = P3, "changed"
	c.Finalize()
	if c.ID != a.ID {
		t.Fatal("ID must not depend on priority or title")
	}
	// An explicit ID is kept.
	d := base
	d.ID = "custom"
	d.Finalize()
	if d.ID != "custom" {
		t.Fatal("explicit ID overwritten")
	}
}

func TestFingerprint(t *testing.T) {
	if Fingerprint("") != "" {
		t.Fatal("empty secret must have empty fingerprint")
	}
	fp := Fingerprint("SUPERSECRET")
	if !strings.HasPrefix(fp, "sha256:") || len(fp) != len("sha256:")+16 || strings.Contains(fp, "SUPERSECRET") {
		t.Fatalf("fingerprint: %s", fp)
	}
	if Fingerprint("SUPERSECRET") != fp || Fingerprint("SUPERSECRET2") == fp {
		t.Fatal("fingerprint must be deterministic and distinguish values")
	}
}

func TestSort(t *testing.T) {
	fs := []Finding{
		{Rule: "z", Priority: P2, Class: ClassSigning, Location: Location{Path: "a"}},
		{Rule: "b", Priority: P0, Class: ClassStored, Location: Location{Path: "b"}},
		{Rule: "a", Priority: P0, Class: ClassStored, Location: Location{Path: "b"}},
		{Rule: "c", Priority: P0, Class: ClassCredential, Location: Location{Path: "a"}},
		{Rule: "d", Priority: P0, Class: ClassStored, Location: Location{Path: "a"}},
	}
	Sort(fs)
	var got []string
	for _, f := range fs {
		got = append(got, f.Rule)
	}
	if strings.Join(got, "") != "dabcz" {
		t.Fatalf("order: %v", got)
	}
}

func TestSummarize(t *testing.T) {
	fs := []Finding{
		{Class: ClassStored, Priority: P0, Secrets: []string{"A", "B"}, Location: Location{Path: "x"}},
		{Class: ClassStored, Priority: P0, Secrets: []string{"A"}, Location: Location{Path: "x"}}, // duplicate secret, same file
		{Class: ClassStored, Priority: P1, Secrets: []string{"A"}, Location: Location{Path: "y"}}, // same name, other file
		{Class: ClassStored, Priority: P3, Secrets: []string{"IGNORED"}, Location: Location{Path: "z"}},
		{Class: ClassCredential, Priority: P1}, // no names: counts as one
		{Class: ClassCredential, Priority: P2, Secrets: []string{"K"}},
		{Class: ClassSigning, Priority: P2, Algorithm: policy.Algo{Status: policy.Vulnerable}},
		{Class: ClassSigning, Priority: P3, Algorithm: policy.Algo{Status: policy.Interim}},
		{Class: ClassTransport, Priority: P1, Algorithm: policy.Algo{Status: policy.Vulnerable}},
		{Class: ClassTransport, Priority: P3, Algorithm: policy.Algo{Status: policy.PostQuantum}},
	}
	for i := range fs {
		fs[i].Finalize()
	}
	s := Summarize(fs)
	if s.Total != 10 || s.SecretsToRotate != 5 || s.SigningKeys != 1 || s.EndpointsNotPQ != 1 {
		t.Fatalf("summary: %+v", s)
	}
	if s.ByPriority["P0"] != 2 || s.ByPriority["P3"] != 3 || s.ByClass[string(ClassStored)] != 4 {
		t.Fatalf("counts: %+v", s)
	}
	if e := Summarize(nil); e.Total != 0 || e.ByPriority == nil {
		t.Fatalf("empty summary must have initialized maps: %+v", e)
	}
}
