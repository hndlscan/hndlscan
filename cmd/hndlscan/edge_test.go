package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestFailOnMatrix(t *testing.T) {
	dir := fixtureDir(t) // one P1 finding without history
	for failOn, want := range map[string]int{"P0": exitOK, "P1": exitFindings, "P2": exitFindings, "P3": exitFindings, "none": exitOK, "p1": exitFindings} {
		if code, _, _ := runCLI("scan", dir, "--no-history", "--fail-on", failOn); code != want {
			t.Errorf("--fail-on %s: exit %d want %d", failOn, code, want)
		}
	}
}

func TestFlagForms(t *testing.T) {
	dir := fixtureDir(t)
	out := filepath.Join(t.TempDir(), "x.json")
	for _, args := range [][]string{
		{"scan", "--format=json", "--no-history", dir, "-o", out, "--fail-on=none"},
		{"scan", dir, "--format", "json", "--output=" + out, "--no-history", "--fail-on", "none"},
		{"scan", "--no-history", "--format", "json", "--output", out, "--fail-on", "none", "--", dir},
	} {
		os.Remove(out)
		code, stdout, stderr := runCLI(args...)
		if code != exitOK || stdout != "" || !strings.Contains(stderr, "wrote json report") {
			t.Fatalf("%v: code=%d stdout=%q stderr=%q", args, code, stdout, stderr)
		}
		if _, err := os.Stat(out); err != nil {
			t.Fatalf("%v: output not written", args)
		}
	}
	if code, _, _ := runCLI("scan", dir, "--no-history", "-o", t.TempDir()); code != exitError {
		t.Fatal("output path that is a directory must be exit 2")
	}
	if code, _, _ := runCLI("scan", dir, dir); code != exitError {
		t.Fatal("two paths must be rejected")
	}
	if code, _, _ := runCLI("scan", "--bogus-flag", dir); code != exitError {
		t.Fatal("unknown flag")
	}
}

func TestInfoCommands(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"version"}, "policy"}, {[]string{"--version"}, "hndlscan"}, {[]string{"help"}, "Usage:"},
		{[]string{"--help"}, "hndlscan scan"}, {[]string{"rules"}, "sops-age-x25519"}, {[]string{"policy"}, "Sources:"},
	} {
		code, out, _ := runCLI(c.args...)
		if code != exitOK || !strings.Contains(out, c.want) {
			t.Errorf("%v: code=%d out=%.80q", c.args, code, out)
		}
	}
	for _, args := range [][]string{{"explain"}, {"explain", "a", "b"}} {
		if code, _, _ := runCLI(args...); code != exitError {
			t.Errorf("%v must be exit 2", args)
		}
	}
	for _, cmd := range []string{"scan", "probe", "import", "github", "merge"} {
		if code, _, errOut := runCLI(cmd, "-h"); code != exitOK || !strings.Contains(errOut, "Usage: hndlscan "+cmd) {
			t.Errorf("%s -h: %d %q", cmd, code, errOut)
		}
	}
}

func TestProbeCLI(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "https://")
	tf := filepath.Join(t.TempDir(), "targets.txt")
	os.WriteFile(tf, []byte("# comment\n\n"+addr+"\n"), 0o644)
	code, out, _ := runCLI("probe", "--targets-file", tf, "--format", "json")
	if code != exitOK || !strings.Contains(out, "tls-endpoint-pq") {
		t.Fatalf("local PQ TLS server: %d %s", code, out)
	}
	code, _, errOut := runCLI("probe", addr, "127.0.0.1:1", "--timeout", "2s", "--fail-on", "none")
	if code != exitOK || !strings.Contains(errOut, "probe failed") {
		t.Fatalf("partial failure reports and continues: %d %s", code, errOut)
	}
	if code, _, _ := runCLI("probe", "127.0.0.1:1", "--timeout", "1s"); code != exitError {
		t.Fatal("all targets failing must be exit 2")
	}
	for _, args := range [][]string{{"probe", "ftp://x"}, {"probe", "--targets-file", "missing.txt"}, {"probe", "--from-scan", t.TempDir()}} {
		if code, _, _ := runCLI(args...); code != exitError {
			t.Errorf("%v must be exit 2", args)
		}
	}
}

func TestImportCLIEdgeCases(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.csv")
	b := filepath.Join(dir, "b.json")
	os.WriteFile(a, []byte("name,system,created_at\nx,vault,2020-01-01\n"), 0o644)
	os.WriteFile(b, []byte(`[{"name":"y","system":"okta","created_at":"2020-01-01"}]`), 0o644)
	code, out, _ := runCLI("import", a, b, "--format", "json")
	var r map[string]any
	json.Unmarshal([]byte(out), &r)
	if code != exitFindings || len(r["findings"].([]any)) != 2 || len(r["coverage"].([]any)) != 2 {
		t.Fatalf("multi-file import: %d %s", code, out)
	}
	for _, args := range [][]string{{"import", a, "--type", "aws-credential-report"}, {"import", a, "--type", "nope"}, {"import", filepath.Join(dir, "missing")}} {
		if code, _, _ := runCLI(args...); code != exitError {
			t.Errorf("%v must be exit 2", args)
		}
	}
}

func TestGitHubCLIWithMockAPI(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/orgs/acme/repos", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[{"full_name":"acme/app"}]`))
	})
	mux.HandleFunc("/repos/acme/app/actions/secrets", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"secrets":[{"name":"OLD","updated_at":"2020-01-01T00:00:00Z"}]}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("GH_TOKEN", "")
	code, out, errOut := runCLI("github", "--org", "acme", "--api-url", srv.URL, "--no-clone", "--format", "md")
	if code != exitFindings || !strings.Contains(out, "OLD") || !strings.Contains(errOut, "no GITHUB_TOKEN") {
		t.Fatalf("github --no-clone: %d\n%s\n%s", code, out, errOut)
	}
	for _, args := range [][]string{{"github", "--org", "acme", "extra"}, {"github", "--org", "acme", "--cutoff", "bad", "--api-url", srv.URL}, {"github", "--org", "nope", "--api-url", srv.URL, "--no-clone"}} {
		if code, _, _ := runCLI(args...); code != exitError {
			t.Errorf("%v must be exit 2", args)
		}
	}
}

func TestMergeCLIErrors(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte(`{"tool":"hndlscan","findings":[{"id":"x","priority":"P7"}]}`), 0o644)
	notReport := filepath.Join(dir, "n.json")
	os.WriteFile(notReport, []byte(`{"tool":"other"}`), 0o644)
	for _, p := range []string{bad, notReport} {
		if code, _, _ := runCLI("merge", p); code != exitError {
			t.Errorf("%s must be exit 2", p)
		}
	}
	if code, _, _ := runCLI("merge", "--format", "xml", bad); code != exitError {
		t.Fatal("invalid format")
	}
}

func TestRepeatableFlags(t *testing.T) {
	dir := fixtureDir(t)
	os.MkdirAll(filepath.Join(dir, "vendored"), 0o755)
	b, _ := os.ReadFile(filepath.Join(dir, "secrets.enc.yaml"))
	os.WriteFile(filepath.Join(dir, "vendored", "other.yaml"), b, 0o644)
	code, out, _ := runCLI("scan", dir, "--no-history", "--format", "json", "--fail-on", "none")
	if code != exitOK || strings.Count(out, `"rule": "sops-age-x25519"`) != 2 {
		t.Fatalf("baseline: %s", out)
	}
	code, out, _ = runCLI("scan", dir, "--no-history", "--format", "json", "--fail-on", "none", "--exclude", "vendored/", "--exclude", "secrets.enc.yaml")
	if code != exitOK || strings.Contains(out, "sops-age-x25519") {
		t.Fatalf("repeated --exclude must apply every pattern: %s", out)
	}
}

func TestCheckVisibilityWithoutGitHubRemote(t *testing.T) {
	dir := fixtureDir(t)
	if code, out, _ := runCLI("scan", dir, "--no-history", "--check-visibility", "--fail-on", "none"); code != exitOK || strings.Contains(out, "PUBLIC") {
		t.Fatalf("non-GitHub directory: %d %s", code, out)
	}
}

// TestBinaryEndToEnd builds the real binary and checks process-level
// behaviour: exit codes, stdout/stderr separation and NO_COLOR.
func TestBinaryEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
	// Not t.TempDir(): on Windows, antivirus can keep the just-executed binary
	// locked, and TempDir treats a failed cleanup as a test failure.
	binDir, err := os.MkdirTemp("", "hndlscan-e2e-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for i := 0; i < 10 && os.RemoveAll(binDir) != nil; i++ {
			time.Sleep(300 * time.Millisecond)
		}
	})
	bin := filepath.Join(binDir, "hndlscan")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	// Building inside a test can transiently fail on Windows when antivirus
	// holds a lock on a just-written file; retry only that error.
	var buildErr error
	for attempt := 0; attempt < 3; attempt++ {
		out, err := exec.Command("go", "build", "-ldflags", "-X main.version=e2e-test", "-o", bin, ".").CombinedOutput()
		if err == nil {
			buildErr = nil
			break
		}
		buildErr = fmt.Errorf("%v\n%s", err, out)
		if !strings.Contains(string(out), "Access is denied") && !strings.Contains(string(out), "being used by another process") {
			break
		}
		time.Sleep(time.Second)
	}
	if buildErr != nil {
		t.Fatalf("build: %v", buildErr)
	}
	run := func(env []string, args ...string) (int, string, string) {
		cmd := exec.Command(bin, args...)
		cmd.Env = append(os.Environ(), env...)
		var so, se strings.Builder
		cmd.Stdout, cmd.Stderr = &so, &se
		err := cmd.Run()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return code, so.String(), se.String()
	}
	if code, out, _ := run(nil, "version"); code != 0 || !strings.Contains(out, "hndlscan e2e-test") {
		t.Fatalf("version via ldflags: %d %s", code, out)
	}
	dir := fixtureDir(t)
	code, out, errOut := run([]string{"NO_COLOR=1"}, "scan", dir, "--no-history")
	if code != 1 || !strings.Contains(out, "STRIPE_SECRET_KEY") || strings.Contains(out, "\x1b[") || errOut != "" {
		t.Fatalf("scan: code=%d stderr=%q", code, errOut)
	}
	code, out, errOut = run(nil, "scan", dir, "--format", "json", "--fail-on", "none")
	var r map[string]any
	if code != 0 || json.Unmarshal([]byte(out), &r) != nil {
		t.Fatalf("stdout must be pure JSON: %d %q %q", code, out, errOut)
	}
	if code, _, errOut := run(nil); code != 2 || !strings.Contains(errOut, "Usage:") {
		t.Fatalf("no args: %d %q", code, errOut)
	}
}
