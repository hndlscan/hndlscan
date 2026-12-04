package scan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shivankur-code/hndlscan/internal/finding"
)

func needGit(t *testing.T) {
	t.Helper()
	if !GitAvailable() {
		t.Skip("git not available")
	}
}

func newRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	return dir
}

func commitAll(t *testing.T, dir, msg string) {
	t.Helper()
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", msg)
}

func scanOK(t *testing.T, o Options) ([]finding.Finding, Stats) {
	t.Helper()
	fs, st, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	return fs, st
}

func countRule(fs []finding.Finding, rule string) int {
	n := 0
	for _, f := range fs {
		if f.Rule == rule {
			n++
		}
	}
	return n
}

func certPEM(t *testing.T, pub, priv any, notAfter time.Time) string {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestExcludePatterns(t *testing.T) {
	needGit(t)
	dir := newRepo(t)
	write(t, dir, "keep/a.yaml", sopsFile(classic, "A"))
	write(t, dir, "skipdir/b.yaml", sopsFile(classic, "B"))
	write(t, dir, "x/c.enc.yaml", sopsFile(classic, "C"))
	write(t, dir, "y/secrets.yaml", sopsFile(classic, "D"))
	commitAll(t, dir, "x")
	o := DefaultOptions(dir)
	o.Excludes = []string{"skipdir/", "*.enc.yaml", "secrets.yaml", "", "  "}
	fs, _ := scanOK(t, o)
	if len(fs) != 1 || fs[0].Location.Path != "keep/a.yaml" {
		t.Fatalf("excludes must apply to history and working tree: %+v", fs)
	}
}

func TestDefaultExcludesToggle(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "node_modules/pkg/s.yaml", sopsFile(classic, "A"))
	write(t, dir, ".venv/s.yaml", sopsFile(classic, "B"))
	o := DefaultOptions(dir)
	if fs, _ := scanOK(t, o); len(fs) != 0 {
		t.Fatalf("default excludes: %+v", fs)
	}
	o.DefaultExcludes = false
	if fs, _ := scanOK(t, o); len(fs) != 2 {
		t.Fatalf("--no-default-excludes: %+v", fs)
	}
}

func TestSymlinksAreNotFollowed(t *testing.T) {
	outside := t.TempDir()
	write(t, outside, "s.yaml", sopsFile(classic, "OUTSIDE"))
	dir := t.TempDir()
	if err := os.Symlink(filepath.Join(outside, "s.yaml"), filepath.Join(dir, "link.yaml")); err != nil {
		t.Skip("symlinks not permitted:", err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "linkdir")); err == nil {
		if fs, _ := scanOK(t, DefaultOptions(dir)); len(fs) != 0 {
			t.Fatalf("symlinks followed: %+v", fs)
		}
	}
}

func TestCRLFCheckoutMergesWithHistory(t *testing.T) {
	needGit(t)
	dir := newRepo(t)
	write(t, dir, "s.yaml", sopsFile(classic, "A"))
	commitAll(t, dir, "x")
	os.Remove(filepath.Join(dir, "s.yaml"))
	cmd := exec.Command("git", "-C", dir, "-c", "core.autocrlf=true", "checkout", "--", "s.yaml")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "s.yaml"))
	if !strings.Contains(string(b), "\r\n") {
		t.Skip("checkout did not produce CRLF")
	}
	fs, _ := scanOK(t, DefaultOptions(dir))
	if len(fs) != 1 || !fs[0].Location.InHistory || !fs[0].Location.InWorkingTree {
		t.Fatalf("CRLF working copy must merge with its history blob: %+v", fs)
	}
}

func TestBareRepositoryWithHardenedGit(t *testing.T) {
	needGit(t)
	src := newRepo(t)
	write(t, src, "s.yaml", sopsFile(classic, "A"))
	commitAll(t, src, "x")
	bare := filepath.Join(t.TempDir(), "r.git")
	if out, err := exec.Command("git", "clone", "-q", "--bare", src, bare).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "safe.bareRepository")
	t.Setenv("GIT_CONFIG_VALUE_0", "explicit")
	fs, st := scanOK(t, DefaultOptions(bare))
	if !st.HistoryScanned || st.FilesScanned != 0 {
		t.Fatalf("bare repo stats: %+v", st)
	}
	if len(fs) != 1 || fs[0].Priority != finding.P0 || !fs[0].Location.InWorkingTree {
		t.Fatalf("bare repo finding (HEAD counts as current): %+v", fs)
	}
}

func TestSHA256ObjectFormat(t *testing.T) {
	needGit(t)
	dir := t.TempDir()
	if out, err := exec.Command("git", "-C", dir, "init", "-q", "--object-format=sha256", "-b", "main").CombinedOutput(); err != nil {
		t.Skip("sha256 repositories not supported:", string(out))
	}
	write(t, dir, "s.yaml", sopsFile(classic, "A"))
	commitAll(t, dir, "x")
	fs, _ := scanOK(t, DefaultOptions(dir))
	if len(fs) != 1 || !fs[0].Location.InHistory || fs[0].Location.FirstCommitted == nil {
		t.Fatalf("sha256 repo: %+v", fs)
	}
}

func TestShallowCloneWarning(t *testing.T) {
	needGit(t)
	src := newRepo(t)
	write(t, src, "old.yaml", sopsFile(classic, "OLD"))
	commitAll(t, src, "1")
	os.Remove(filepath.Join(src, "old.yaml"))
	write(t, src, "README", "x")
	commitAll(t, src, "2")
	dst := filepath.Join(t.TempDir(), "shallow")
	if out, err := exec.Command("git", "clone", "-q", "--depth", "1", "file://"+filepath.ToSlash(src), dst).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	fs, st := scanOK(t, DefaultOptions(dst))
	if !st.Shallow || !strings.Contains(strings.Join(st.Warnings, " "), "fetch-depth: 0") {
		t.Fatalf("shallow clone must warn: %+v", st)
	}
	if len(fs) != 0 {
		t.Fatalf("history beyond the shallow boundary cannot be seen: %+v", fs)
	}
	full := filepath.Join(t.TempDir(), "full")
	exec.Command("git", "clone", "-q", "file://"+filepath.ToSlash(src), full).Run()
	if fs, st := scanOK(t, DefaultOptions(full)); st.Shallow || len(fs) != 1 {
		t.Fatalf("full clone: %+v %+v", fs, st)
	}
}

func TestAllRefsAreScanned(t *testing.T) {
	needGit(t)
	dir := newRepo(t)
	write(t, dir, "README", "x")
	commitAll(t, dir, "base")
	git(t, dir, "checkout", "-q", "-b", "feature")
	write(t, dir, "feature.yaml", sopsFile(classic, "FEATURE_ONLY"))
	commitAll(t, dir, "f")
	git(t, dir, "checkout", "-q", "--orphan", "orphan")
	git(t, dir, "rm", "-rq", "--cached", ".")
	os.Remove(filepath.Join(dir, "feature.yaml"))
	os.Remove(filepath.Join(dir, "README"))
	write(t, dir, "tagged.yaml", sopsFile(classic, "TAG_ONLY"))
	git(t, dir, "add", "tagged.yaml")
	git(t, dir, "commit", "-q", "-m", "orphan")
	git(t, dir, "tag", "v-orphan")
	git(t, dir, "checkout", "-q", "main")
	git(t, dir, "branch", "-q", "-D", "orphan")
	os.Remove(filepath.Join(dir, "tagged.yaml"))
	fs, _ := scanOK(t, DefaultOptions(dir))
	got := map[string]finding.Finding{}
	for _, f := range fs {
		got[f.Location.Path] = f
	}
	for _, p := range []string{"feature.yaml", "tagged.yaml"} {
		f, ok := got[p]
		if !ok || f.Priority != finding.P0 || f.Location.InWorkingTree {
			t.Errorf("%s: must be found via other refs as P0 history-only: %+v", p, f)
		}
	}
}

func TestRenamesAndDuplicatePaths(t *testing.T) {
	needGit(t)
	dir := newRepo(t)
	content := sopsFile(classic, "A")
	write(t, dir, "a/s.yaml", content)
	commitAll(t, dir, "x")
	os.MkdirAll(filepath.Join(dir, "b"), 0o755)
	git(t, dir, "mv", "a/s.yaml", "b/s.yaml")
	commitAll(t, dir, "rename")
	write(t, dir, "c/copy.yaml", content)
	commitAll(t, dir, "copy")
	fs, _ := scanOK(t, DefaultOptions(dir))
	for _, f := range fs {
		if !f.Location.InHistory || f.Priority != finding.P0 {
			t.Errorf("all copies of committed content are P0: %+v", f.Location)
		}
	}
	paths := map[string]bool{}
	for _, f := range fs {
		paths[f.Location.Path] = true
	}
	if !paths["b/s.yaml"] || !paths["c/copy.yaml"] {
		t.Fatalf("current paths must be reported: %v", paths)
	}
}

func TestBinaryAndLargeBlobs(t *testing.T) {
	needGit(t)
	dir := newRepo(t)
	// v3 PKESK, ECDH Curve25519, followed by an encrypted data packet.
	body := []byte{3, 1, 2, 3, 4, 5, 6, 7, 8, 18, 0x01, 0x07, 0x40}
	body = append(body, make([]byte, 32)...)
	body = append(body, 1, 0)
	pkt := append([]byte{0xC1, byte(len(body))}, body...)
	pkt = append(pkt, 0xD2, 1, 0, 0)
	write(t, dir, "backup/db.sql.gpg", string(pkt))
	write(t, dir, "big.yaml", strings.Repeat("#", 5000)+"\n"+sopsFile(classic, "BIG"))
	commitAll(t, dir, "x")
	os.RemoveAll(filepath.Join(dir, "backup"))
	commitAll(t, dir, "rm")
	o := DefaultOptions(dir)
	o.MaxFileSize = 4096
	fs, st := scanOK(t, o)
	if countRule(fs, "pgp-message-classical") != 1 || fs[0].Priority != finding.P0 {
		t.Fatalf("binary .gpg in history: %+v", fs)
	}
	if st.SkippedLarge < 2 { // blob + working-tree file
		t.Fatalf("large blob skip count: %+v", st)
	}
	if countRule(fs, "sops-age-x25519") != 0 {
		t.Fatal("oversized content must be skipped")
	}
}

func TestEmptyRepositoryAndUnicodePaths(t *testing.T) {
	needGit(t)
	dir := newRepo(t)
	write(t, dir, "untracked.yaml", sopsFile(classic, "A"))
	fs, st := scanOK(t, DefaultOptions(dir))
	if len(fs) != 1 || fs[0].Priority != finding.P1 || len(st.Warnings) != 0 {
		t.Fatalf("empty repo: %+v %+v", fs, st)
	}
	p := "секреты dir/my secrets ü.yaml"
	write(t, dir, p, sopsFile(classic, "B"))
	commitAll(t, dir, "unicode")
	os.Remove(filepath.Join(dir, filepath.FromSlash(p)))
	fs, _ = scanOK(t, DefaultOptions(dir))
	found := false
	for _, f := range fs {
		if f.Location.Path == p && f.Priority == finding.P0 {
			found = true
		}
	}
	if !found {
		t.Fatalf("unicode path from history not reported verbatim: %+v", fs)
	}
}

func TestSigningKeysAndPrivateKeysPriorities(t *testing.T) {
	needGit(t)
	dir := newRepo(t)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	write(t, dir, "old/cosign.pub", string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})))
	p8, _ := x509.MarshalPKCS8PrivateKey(k)
	write(t, dir, "deploy/key.pem", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8})))
	write(t, dir, "deploy/enc.pem", string(pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte{1}})))
	commitAll(t, dir, "x")
	os.RemoveAll(filepath.Join(dir, "old"))
	commitAll(t, dir, "rm")
	k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p8b, _ := x509.MarshalPKCS8PrivateKey(k2)
	write(t, dir, "local/dev.pem", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8b})))
	// Same bytes as a committed key: exposed through history even though this path is untracked.
	write(t, dir, "local/copy-of-deploy.pem", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8})))
	fs, _ := scanOK(t, DefaultOptions(dir))
	want := map[string]finding.Priority{"old/cosign.pub": finding.P3, "deploy/key.pem": finding.P0, "deploy/enc.pem": finding.P1, "local/dev.pem": finding.P1, "local/copy-of-deploy.pem": finding.P0}
	for _, f := range fs {
		if w, ok := want[f.Location.Path]; ok {
			if f.Priority != w {
				t.Errorf("%s: %s, want %s", f.Location.Path, f.Priority, w)
			}
			delete(want, f.Location.Path)
			if f.Location.Path == "old/cosign.pub" && f.Evidence["history_only"] != "true" {
				t.Error("history-only signing key must be labeled")
			}
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing findings: %v", want)
	}
}

func TestInterimAndInformational(t *testing.T) {
	dir := t.TempDir()
	r, _ := rsa.GenerateKey(rand.Reader, 3072)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	write(t, dir, "rsa.crt", certPEM(t, &r.PublicKey, r, time.Now().Add(time.Hour)))
	write(t, dir, "expired.crt", certPEM(t, &k.PublicKey, k, time.Now().Add(-time.Hour)))
	fs, _ := scanOK(t, DefaultOptions(dir))
	if len(fs) != 1 || fs[0].Location.Path != "expired.crt" || fs[0].Priority != finding.P3 {
		t.Fatalf("interim hidden, expired informational: %+v", fs)
	}
	o := DefaultOptions(dir)
	o.IncludeInterim = true
	fs, _ = scanOK(t, o)
	if len(fs) != 2 {
		t.Fatalf("--include-interim: %+v", fs)
	}
	for _, f := range fs {
		if f.Priority != finding.P3 {
			t.Errorf("%s should be P3", f.Location.Path)
		}
	}
}

func TestWithoutGitBinary(t *testing.T) {
	needGit(t)
	dir := newRepo(t)
	write(t, dir, "s.yaml", sopsFile(classic, "A"))
	commitAll(t, dir, "x")
	t.Setenv("PATH", t.TempDir())
	if GitAvailable() {
		t.Skip("git still resolvable")
	}
	fs, st := scanOK(t, DefaultOptions(dir))
	if st.HistoryScanned || !strings.Contains(strings.Join(st.Warnings, " "), "git not found") {
		t.Fatalf("missing git must be reported: %+v", st)
	}
	if len(fs) != 1 || fs[0].Priority != finding.P1 {
		t.Fatalf("working tree still scanned: %+v", fs)
	}
}

func TestCancellationAndBadRoots(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 50; i++ {
		write(t, dir, filepath.Join("d", strings.Repeat("x", i%5+1), "f"+string(rune('a'+i%26))+".yaml"), "x: 1\n")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	o := DefaultOptions(dir)
	o.History = false
	if _, _, err := Run(ctx, o); err == nil {
		t.Fatal("cancelled scan must return an error")
	}
	f := filepath.Join(dir, "file.txt")
	os.WriteFile(f, []byte("x"), 0o644)
	if _, _, err := Run(context.Background(), DefaultOptions(f)); err == nil {
		t.Fatal("a file root must be rejected")
	}
}

func TestRemoteGitHub(t *testing.T) {
	needGit(t)
	dir := newRepo(t)
	if RemoteGitHub(context.Background(), dir) != "" {
		t.Fatal("no remote")
	}
	cases := map[string]string{
		"https://github.com/o/r.git":                  "o/r",
		"https://github.com/o/r":                      "o/r",
		"git@github.com:o/r.git":                      "o/r",
		"ssh://git@github.com/o/r.git":                "o/r",
		"https://x-access-token:t@github.com/o/r.git": "o/r",
		"https://gitlab.com/o/r.git":                  "",
	}
	git(t, dir, "remote", "add", "origin", "https://example.invalid/x")
	for u, want := range cases {
		git(t, dir, "remote", "set-url", "origin", u)
		if got := RemoteGitHub(context.Background(), dir); got != want {
			t.Errorf("%s: got %q want %q", u, got, want)
		}
	}
}
