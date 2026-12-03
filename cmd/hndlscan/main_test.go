package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const classic = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"

func TestMain(m *testing.M) {
	os.Setenv("GIT_CEILING_DIRECTORIES", os.TempDir())
	os.Exit(m.Run())
}

func fixtureDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	content := "STRIPE_SECRET_KEY: ENC[AES256_GCM,data:abc=,iv:x=,tag:y=,type:str]\nsops:\n    age:\n        - recipient: " + classic + "\n          enc: x\n    mac: m\n"
	if err := os.WriteFile(filepath.Join(dir, "secrets.enc.yaml"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func runCLI(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestScanExitCodesAndFormats(t *testing.T) {
	dir := fixtureDir(t)
	code, out, _ := runCLI("scan", dir, "--no-history")
	if code != exitFindings || !strings.Contains(out, "STRIPE_SECRET_KEY") || !strings.Contains(out, "P1") {
		t.Fatalf("table scan: code=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("scan", "--fail-on", "none", dir, "--no-history"); code != exitOK {
		t.Fatalf("--fail-on none should exit 0, got %d", code)
	}
	if code, _, _ := runCLI("scan", dir, "--no-history", "--fail-on", "P0"); code != exitOK {
		t.Fatalf("P1 finding with --fail-on P0 should exit 0, got %d", code)
	}
	report := filepath.Join(t.TempDir(), "r.json")
	if code, _, _ := runCLI("scan", dir, "--no-history", "--format", "json", "-o", report, "--fail-on", "none"); code != exitOK {
		t.Fatal("json scan failed")
	}
	b, _ := os.ReadFile(report)
	var r map[string]any
	if err := json.Unmarshal(b, &r); err != nil || r["tool"] != "hndlscan" || r["policy_version"] == "" {
		t.Fatalf("bad json report: %v %s", err, b)
	}
	code, out, _ = runCLI("merge", report, "--format", "sarif", "--fail-on", "none")
	if code != exitOK || !strings.Contains(out, `"version": "2.1.0"`) || !strings.Contains(out, "sops-age-x25519") || !strings.Contains(out, `"uri": "secrets.enc.yaml"`) {
		t.Fatalf("sarif merge: code=%d out=%s", code, out)
	}
	code, out, _ = runCLI("merge", report, report, "--format", "md")
	if code != exitFindings || strings.Count(out, "STRIPE_SECRET_KEY") != 1 {
		t.Fatalf("merge must de-duplicate: code=%d out=%s", code, out)
	}
}

func TestCLIErrors(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"bogus"},
		{"scan", "--format", "xml"},
		{"scan", "--fail-on", "P9"},
		{"scan", filepath.Join(t.TempDir(), "missing")},
		{"explain", "no-such-rule"},
		{"import"},
		{"probe"},
		{"merge", "nope.json"},
		{"github"},
	} {
		if code, _, _ := runCLI(args...); code != exitError {
			t.Errorf("%v: want exit 2, got %d", args, code)
		}
	}
	if code, out, _ := runCLI("explain", "sops-age-x25519"); code != exitOK || !strings.Contains(out, "age1pq1") {
		t.Fatalf("explain: %d %s", code, out)
	}
	if code, out, _ := runCLI("policy"); code != exitOK || !strings.Contains(out, "vulnerable") {
		t.Fatalf("policy: %d %s", code, out)
	}
	if code, _, _ := runCLI("scan", "-h"); code != exitOK {
		t.Fatalf("help should exit 0, got %d", code)
	}
}

func TestImportCLI(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "inv.csv")
	os.WriteFile(p, []byte("name,system,created_at,privilege\nroot-token,vault,2023-01-01,high\n"), 0o644)
	code, out, _ := runCLI("import", p, "--format", "md")
	if code != exitFindings || !strings.Contains(out, "root-token") {
		t.Fatalf("import: %d %s", code, out)
	}
	if code, _, _ := runCLI("import", p, "--cutoff", "2020-01-01"); code != exitOK {
		t.Fatalf("cutoff before issuance should yield no findings, got %d", code)
	}
	if code, _, _ := runCLI("import", p, "--cutoff", "yesterday"); code != exitError {
		t.Fatal("bad cutoff should be an error")
	}
}

func TestHostsFromTree(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.py"), []byte(`BASE="https://api.stripe.com/v1" X="https://example.com" Y="https://db.internal.corp:8443/x"`), 0o644)
	hs, err := hostsFromTree(dir, 10)
	if err != nil || strings.Join(hs, ",") != "api.stripe.com,db.internal.corp:8443" {
		t.Fatalf("hosts: %v %v", hs, err)
	}
}
