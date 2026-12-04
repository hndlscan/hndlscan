package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shivankur-code/hndlscan/internal/finding"
	"github.com/shivankur-code/hndlscan/internal/policy"
)

func sample() []finding.Finding {
	t0 := time.Date(2024, 3, 11, 10, 0, 0, 0, time.UTC)
	pub := true
	fs := []finding.Finding{
		{Rule: "sops-age-x25519", Class: finding.ClassStored, Priority: finding.P0, Title: "SOPS | pipe", Algorithm: policy.Lookup("x25519"),
			Location: finding.Location{Repo: "acme/app", Path: "deploy/s.yaml", RepoPath: "svc/deploy/s.yaml", Line: 7, Commit: "0123456789abcdef", FirstCommitted: &t0, InHistory: true, Public: &pub},
			Secrets:  []string{"A", "B"}, Detail: "detail", Source: "git-history"},
		{Rule: "tls-endpoint-classical", Class: finding.ClassTransport, Priority: finding.P1, Title: "TLS", Algorithm: policy.Lookup("x25519"), Location: finding.Location{Host: "api:443"}, Source: "probe"},
		{Rule: "credential-long-lived", Class: finding.ClassCredential, Priority: finding.P2, Title: "AWS key", Algorithm: policy.Algo{Name: "t", Status: policy.Vulnerable}, Location: finding.Location{System: "aws-iam", Path: "arn:aws:iam::1:user/x"}, Secrets: []string{"k"}, Source: "import"},
		{Rule: "x509-classical", Class: finding.ClassSigning, Priority: finding.P3, Title: "cert", Algorithm: policy.Lookup("p-256"), Location: finding.Location{Path: "./tls/a.crt"}, Evidence: map[string]string{"test_path": "true"}, Source: "file"},
	}
	for i := range fs {
		fs[i].Finalize()
	}
	return fs
}

func render(t *testing.T, r Report, format string, color bool) string {
	t.Helper()
	var b bytes.Buffer
	if err := Write(&b, r, format, color); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestNewAndJSONRoundTrip(t *testing.T) {
	r := New("v1", "scan", []string{"."}, sample(), map[string]any{"files": 3}, nil)
	if r.Findings[0].Priority != finding.P0 || r.Summary.Total != 4 || len(r.Coverage) != 1 || r.PolicyVersion != policy.Version {
		t.Fatalf("report: %+v", r)
	}
	p := filepath.Join(t.TempDir(), "r.json")
	os.WriteFile(p, []byte(render(t, r, "json", false)), 0o644)
	back, err := ReadJSON(p)
	if err != nil {
		t.Fatal(err)
	}
	for i := range back.Findings {
		if back.Findings[i].Priority != r.Findings[i].Priority || back.Findings[i].ID != r.Findings[i].ID {
			t.Fatalf("priority/ID not restored at %d", i)
		}
	}
	if e := New("v", "scan", nil, nil); e.Findings == nil || !strings.Contains(render(t, e, "json", false), `"findings": []`) {
		t.Fatal("empty findings must serialize as []")
	}
}

func TestReadJSONErrors(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(s), 0o644)
		return p
	}
	for name, path := range map[string]string{
		"missing":      filepath.Join(dir, "nope.json"),
		"not json":     write("a.json", "hello"),
		"other tool":   write("b.json", `{"tool":"other","findings":[]}`),
		"bad priority": write("c.json", `{"tool":"hndlscan","findings":[{"id":"x","priority":"P9"}]}`),
	} {
		if _, err := ReadJSON(path); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestMergeDeduplicates(t *testing.T) {
	a := New("v", "scan", []string{"a"}, sample()[:2], map[string]any{"x": 1})
	b := New("v", "probe", []string{"b"}, sample()[1:], map[string]any{"y": 2})
	m := Merge("v2", []Report{a, b})
	if len(m.Findings) != 4 || strings.Join(m.Targets, ",") != "a,b" || len(m.Coverage) != 2 || m.Command != "merge" || m.Version != "v2" {
		t.Fatalf("merge: %d findings %v %d", len(m.Findings), m.Targets, len(m.Coverage))
	}
	if Merge("v", nil).Summary.Total != 0 {
		t.Fatal("merge of nothing")
	}
}

func TestTable(t *testing.T) {
	r := New("v1", "scan", []string{"."}, sample(), map[string]any{"files": 3, "warnings": []string{}})
	out := render(t, r, "table", false)
	for _, want := range []string{
		"P0  [A] SOPS | pipe",
		"acme/app:deploy/s.yaml:7 · in git history since 2024-03-11 (01234567) · no longer in current tree · PUBLIC repository",
		"Rotate (2): A, B",
		"api:443",
		"aws-iam: arn:aws:iam::1:user/x",
		"test, example, docs or vendored path",
		"→ hndlscan explain sops-age-x25519",
		"Summary: 3 secrets/credentials to rotate · 1 signing keys to migrate · 1 endpoints without PQ key exchange",
		"coverage: files=3",
		"Exposure is not compromise",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("table missing %q\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b[") {
		t.Fatal("no ANSI codes without color")
	}
	if !strings.Contains(render(t, r, "table", true), "\x1b[31;1mP0") {
		t.Fatal("P0 should be red with color")
	}
	if !strings.Contains(render(t, New("v", "scan", nil, nil), "table", false), "No findings.") {
		t.Fatal("empty table")
	}
	// The PUBLIC label is only for secrets, never for signing keys or endpoints.
	f := sample()[3]
	pub := true
	f.Location.Public = &pub
	if strings.Contains(where(f), "PUBLIC") {
		t.Fatal("PUBLIC label on a signing key")
	}
}

func TestListTruncation(t *testing.T) {
	if got := list([]string{"a", "b", "c"}, 2); got != "a, b, … (+1 more)" {
		t.Fatalf("list: %q", got)
	}
	if got := list(nil, 2); got != "" {
		t.Fatalf("empty list: %q", got)
	}
}

func TestMarkdown(t *testing.T) {
	out := render(t, New("v", "scan", []string{"."}, sample()), "md", false)
	for _, want := range []string{"# hndlscan report", "## Rotate: stored ciphertext and credentials", "## Migrate: signing and authentication keys", "## Upgrade: transport endpoints", `SOPS \| pipe`, "> Exposure is not compromise"} {
		if !strings.Contains(out, want) {
			t.Errorf("markdown missing %q", want)
		}
	}
	// Each table row must have the same number of unescaped pipes as the header.
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "| P") {
			if n := strings.Count(strings.ReplaceAll(l, `\|`, ""), "|"); n != 6 {
				t.Errorf("broken markdown row (%d pipes): %s", n, l)
			}
		}
	}
}

func TestSARIF(t *testing.T) {
	out := render(t, New("v9", "scan", nil, sample()), "sarif", false)
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["version"] != "2.1.0" || !strings.Contains(doc["$schema"].(string), "sarif-2.1.0") {
		t.Fatalf("header: %v", doc["version"])
	}
	run := doc["runs"].([]any)[0].(map[string]any)
	driver := run["tool"].(map[string]any)["driver"].(map[string]any)
	if driver["name"] != "hndlscan" || driver["version"] != "v9" {
		t.Fatalf("driver: %v", driver)
	}
	rules := driver["rules"].([]any)
	if len(rules) != 4 {
		t.Fatalf("only used rules must be listed: %d", len(rules))
	}
	for _, r := range rules {
		rm := r.(map[string]any)
		sev, _ := rm["properties"].(map[string]any)["security-severity"].(string)
		if sev == "" || rm["help"].(map[string]any)["markdown"] == "" {
			t.Errorf("rule %v lacks severity/help", rm["id"])
		}
	}
	results := run["results"].([]any)
	levels := map[string]string{}
	for _, r := range results {
		rm := r.(map[string]any)
		levels[rm["ruleId"].(string)] = rm["level"].(string)
		if rm["partialFingerprints"].(map[string]any)["hndlscan/v1"] == "" {
			t.Error("missing fingerprint")
		}
		locs := rm["locations"].([]any)
		if len(locs) != 1 {
			t.Fatalf("each result needs one location: %v", rm)
		}
		loc := locs[0].(map[string]any)
		switch rm["ruleId"] {
		case "sops-age-x25519":
			pl := loc["physicalLocation"].(map[string]any)
			if pl["artifactLocation"].(map[string]any)["uri"] != "svc/deploy/s.yaml" || pl["region"].(map[string]any)["startLine"].(float64) != 7 {
				t.Errorf("repo path/line not used: %v", pl)
			}
			if rm["properties"].(map[string]any)["history_only"] != true {
				t.Error("history_only property missing")
			}
		case "x509-classical":
			pl := loc["physicalLocation"].(map[string]any)
			if pl["artifactLocation"].(map[string]any)["uri"] != "tls/a.crt" || pl["region"] != nil {
				t.Errorf("./ prefix or zero line not handled: %v", pl)
			}
		case "tls-endpoint-classical", "credential-long-lived":
			pl, _ := loc["physicalLocation"].(map[string]any)
			uri, _ := pl["artifactLocation"].(map[string]any)["uri"].(string)
			if !strings.HasPrefix(uri, "hndlscan-virtual/") || strings.Contains(uri, "..") || loc["logicalLocations"] == nil {
				t.Errorf("%v must have a virtual artifact location plus a logical location: %v", rm["ruleId"], loc)
			}
		}
		// GitHub rejects uploads where any result lacks an artifact location.
		if pl, ok := loc["physicalLocation"].(map[string]any); !ok || pl["artifactLocation"].(map[string]any)["uri"] == "" {
			t.Errorf("result without artifact location: %v", rm)
		}
	}
	want := map[string]string{"sops-age-x25519": "error", "tls-endpoint-classical": "error", "credential-long-lived": "warning", "x509-classical": "note"}
	for k, v := range want {
		if levels[k] != v {
			t.Errorf("%s level %s, want %s", k, levels[k], v)
		}
	}
	empty := render(t, New("v", "scan", nil, nil), "sarif", false)
	if !strings.Contains(empty, `"results": []`) || !strings.Contains(empty, `"rules": []`) {
		t.Fatalf("empty SARIF must use [] not null:\n%s", empty)
	}
}

func TestVirtualURI(t *testing.T) {
	for in, want := range map[string]string{
		"api:443":                    "hndlscan-virtual/endpoint/api:443",
		"aws-iam:arn:aws:iam::1:u/x": "hndlscan-virtual/endpoint/aws-iam:arn:aws:iam::1:u/x",
		"../../etc/passwd":           "hndlscan-virtual/endpoint/_/_/etc/passwd",
		"a b?#":                      "hndlscan-virtual/endpoint/a%20b%3F%23",
		"":                           "hndlscan-virtual/endpoint/unknown",
	} {
		if got := virtualURI("endpoint", in); got != want {
			t.Errorf("virtualURI(%q) = %q want %q", in, got, want)
		}
	}
}

func TestWriteUnknownFormat(t *testing.T) {
	if err := Write(&bytes.Buffer{}, New("v", "s", nil, nil), "xml", false); err == nil {
		t.Fatal("expected error")
	}
	if render(t, New("v", "s", nil, nil), "", false) == "" || render(t, New("v", "s", nil, nil), "markdown", false) == "" {
		t.Fatal("default/alias formats")
	}
}
