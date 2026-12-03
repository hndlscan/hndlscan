package scan

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shivankur-code/hndlscan/internal/finding"
)

const classic = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
const pq = "age1pq1qvzmh9k3wgc6dnxluq7e8qcw8nu8h5yrwy8rge6dc4m6v0glkxyswq6t7a"

func TestMain(m *testing.M) {
	// Keep temp directories from being treated as part of an enclosing
	// repository (for example a home directory under version control).
	os.Setenv("GIT_CEILING_DIRECTORIES", os.TempDir())
	os.Exit(m.Run())
}

func sopsFile(recipient string, keys ...string) string {
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + ": ENC[AES256_GCM,data:abc=,iv:x=,tag:y=,type:str]\n")
	}
	b.WriteString("sops:\n    age:\n        - recipient: " + recipient + "\n          enc: x\n    mac: m\n")
	return b.String()
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func write(t *testing.T, dir, rel, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func byRule(fs []finding.Finding, rule, path string) *finding.Finding {
	for i := range fs {
		if fs[i].Rule == rule && fs[i].Location.Path == path {
			return &fs[i]
		}
	}
	return nil
}

func TestHistoryExposureSurvivesMigration(t *testing.T) {
	if !GitAvailable() {
		t.Skip("git not available")
	}
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	// 1. Commit a SOPS file encrypted to a classical recipient.
	write(t, dir, "deploy/prod/secrets.enc.yaml", sopsFile(classic, "DATABASE_URL", "STRIPE_SECRET_KEY"))
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "add secrets")
	// 2. Migrate to a PQ recipient, remove one secret, add another.
	write(t, dir, "deploy/prod/secrets.enc.yaml", sopsFile(pq, "DATABASE_URL", "NEW_TOKEN"))
	git(t, dir, "commit", "-q", "-am", "migrate to pq")
	// 3. An uncommitted classical file and a test fixture.
	write(t, dir, "local/dev.enc.yaml", sopsFile(classic, "DEV_PASSWORD"))
	write(t, dir, "testdata/fixture.enc.yaml", sopsFile(classic, "FAKE"))

	fs, st, err := Run(context.Background(), DefaultOptions(dir))
	if err != nil {
		t.Fatal(err)
	}
	if !st.GitRepository || !st.HistoryScanned {
		t.Fatalf("history not scanned: %+v", st)
	}
	f := byRule(fs, "sops-age-x25519", "deploy/prod/secrets.enc.yaml")
	if f == nil {
		t.Fatalf("history exposure not found: %+v", fs)
	}
	if f.Priority != finding.P0 || !f.Location.InHistory || f.Location.InWorkingTree {
		t.Fatalf("want P0 history-only, got %s inHistory=%v inWT=%v", f.Priority, f.Location.InHistory, f.Location.InWorkingTree)
	}
	if strings.Join(f.Secrets, ",") != "DATABASE_URL,STRIPE_SECRET_KEY" {
		t.Fatalf("secrets from old version: %v", f.Secrets)
	}
	if f.Location.FirstCommitted == nil || f.Location.Commit == "" {
		t.Fatal("first commit not recorded")
	}
	if !strings.Contains(f.Detail, "re-encrypting does not remove it") {
		t.Fatalf("detail: %s", f.Detail)
	}
	l := byRule(fs, "sops-age-x25519", "local/dev.enc.yaml")
	if l == nil || l.Priority != finding.P1 || l.Location.InHistory {
		t.Fatalf("working-tree-only file should be P1: %+v", l)
	}
	tf := byRule(fs, "sops-age-x25519", "testdata/fixture.enc.yaml")
	if tf == nil || tf.Priority != finding.P2 || tf.Evidence["test_path"] != "true" {
		t.Fatalf("test fixture should be lowered to P2: %+v", tf)
	}

	// Working tree only.
	o := DefaultOptions(dir)
	o.History = false
	fs2, _, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if byRule(fs2, "sops-age-x25519", "deploy/prod/secrets.enc.yaml") != nil {
		t.Fatal("--no-history must not report history-only exposure")
	}
}

func TestCommittedFileIsDeduplicated(t *testing.T) {
	if !GitAvailable() {
		t.Skip("git not available")
	}
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	write(t, dir, "secrets.yaml", sopsFile(classic, "A"))
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "x")
	fs, _, err := Run(context.Background(), DefaultOptions(dir))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range fs {
		if f.Rule == "sops-age-x25519" {
			n++
			if !f.Location.InHistory || !f.Location.InWorkingTree || f.Priority != finding.P0 {
				t.Fatalf("committed+present should be P0 in both: %+v", f.Location)
			}
		}
	}
	if n != 1 {
		t.Fatalf("expected 1 merged finding, got %d", n)
	}
}

func TestSubdirectoryAndPublicHandling(t *testing.T) {
	if !GitAvailable() {
		t.Skip("git not available")
	}
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	write(t, dir, "services/api/secrets.yaml", sopsFile(classic, "A"))
	write(t, dir, "other/secrets.yaml", sopsFile(classic, "B"))
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "x")
	write(t, dir, "services/api/local.enc.yaml", sopsFile(classic, "LOCAL"))

	pub := true
	o := DefaultOptions(filepath.Join(dir, "services", "api"))
	o.Public = &pub
	fs, _, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 2 {
		t.Fatalf("subdirectory scan must only include its own files: %+v", fs)
	}
	c := byRule(fs, "sops-age-x25519", "secrets.yaml")
	if c == nil || c.Location.RepoPath != "services/api/secrets.yaml" || c.Priority != finding.P0 || c.Location.Public == nil {
		t.Fatalf("committed file: %+v", c)
	}
	l := byRule(fs, "sops-age-x25519", "local.enc.yaml")
	if l == nil || l.Priority != finding.P1 || l.Location.Public != nil {
		t.Fatalf("untracked file must not be treated as public: %+v", l)
	}
}

func TestNonGitDirectoryAndRobustness(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a/secrets.yaml", sopsFile(classic, "X"))
	write(t, dir, "big.yaml", strings.Repeat("a", 4096)+sopsFile(classic, "Y"))
	write(t, dir, "bin.dat", "\x00\x01\x02ENC[ sops "+classic)
	write(t, dir, "broken.yaml", "sops:\n  age: [\n  - recipient: "+classic)
	write(t, dir, "node_modules/pkg/secrets.yaml", sopsFile(classic, "Z"))
	write(t, dir, "skip/secrets.yaml", sopsFile(classic, "W"))
	o := DefaultOptions(dir)
	o.MaxFileSize = 4000
	o.Excludes = []string{"skip/"}
	fs, st, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if st.HistoryScanned {
		t.Fatal("non-git dir reported history scanned")
	}
	if st.SkippedLarge != 1 || st.SkippedBinary != 1 {
		t.Fatalf("skips: %+v", st)
	}
	var paths []string
	for _, f := range fs {
		paths = append(paths, f.Location.Path)
	}
	if strings.Join(paths, ",") != "a/secrets.yaml" {
		t.Fatalf("unexpected findings: %v", paths)
	}
	if _, _, err := Run(context.Background(), DefaultOptions(filepath.Join(dir, "missing"))); err == nil {
		t.Fatal("missing directory should error")
	}
}
