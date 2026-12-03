package githubsrc

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shivankur-code/hndlscan/internal/finding"
	"github.com/shivankur-code/hndlscan/internal/scan"
)

func TestMain(m *testing.M) {
	os.Setenv("GIT_CEILING_DIRECTORIES", os.TempDir())
	os.Exit(m.Run())
}

func gitRun(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func sshKey() string {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	s := func(b []byte) []byte {
		out := make([]byte, 4+len(b))
		binary.BigEndian.PutUint32(out, uint32(len(b)))
		copy(out[4:], b)
		return out
	}
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(append(s([]byte("ssh-ed25519")), s(pub)...))
}

func TestOrgScanEndToEnd(t *testing.T) {
	if !scan.GitAvailable() {
		t.Skip("git not available")
	}
	src := t.TempDir()
	gitRun(t, src, "init", "-q", "-b", "main")
	content := "API_TOKEN: ENC[AES256_GCM,data:a=,iv:b=,tag:c=,type:str]\nsops:\n    age:\n        - recipient: age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p\n          enc: x\n    mac: m\n"
	os.WriteFile(filepath.Join(src, "secrets.yaml"), []byte(content), 0o644)
	gitRun(t, src, "add", ".")
	gitRun(t, src, "commit", "-q", "-m", "x")

	old := time.Now().AddDate(-1, 0, 0).UTC().Format(time.RFC3339)
	var sawAuth bool
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/orgs/acme/repos", func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization") == "Bearer test-token"
		if r.URL.Query().Get("page") == "" {
			w.Header().Set("Link", `<`+srv.URL+`/orgs/acme/repos?page=2>; rel="next"`)
			json.NewEncoder(w).Encode([]map[string]any{{"full_name": "acme/app", "clone_url": src, "private": false}})
			return
		}
		json.NewEncoder(w).Encode([]map[string]any{{"full_name": "acme/fork", "clone_url": src, "fork": true}})
	})
	mux.HandleFunc("/repos/acme/app/keys", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]map[string]any{{"id": 7, "key": sshKey(), "title": "deploy", "created_at": old, "read_only": false}})
	})
	mux.HandleFunc("/repos/acme/app/actions/secrets", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"secrets": []map[string]any{{"name": "AWS_SECRET_ACCESS_KEY", "created_at": old, "updated_at": old}}})
	})
	mux.HandleFunc("/orgs/acme/actions/secrets", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"message":"Must have admin rights"}`, http.StatusForbidden)
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	fs, st, err := Run(context.Background(), Options{Org: "acme", Token: "test-token", APIURL: srv.URL, Scan: scan.DefaultOptions(""), Concurrency: 2})
	if err != nil {
		t.Fatal(err)
	}
	if !sawAuth {
		t.Fatal("token not sent")
	}
	if st.Repositories != 1 || st.Scanned != 1 || st.OrgSecretsListed {
		t.Fatalf("stats: %+v (forks must be excluded, org secrets 403)", st)
	}
	rules := map[string]finding.Finding{}
	for _, f := range fs {
		rules[f.Rule] = f
	}
	s, ok := rules["sops-age-x25519"]
	if !ok || s.Priority != finding.P0 || s.Location.Repo != "acme/app" || s.Location.Public == nil || !*s.Location.Public {
		t.Fatalf("sops finding: %+v", s)
	}
	if k, ok := rules["github-deploy-key"]; !ok || k.Priority != finding.P1 {
		t.Fatalf("read-write deploy key should be P1: %+v", k)
	}
	if a, ok := rules["github-actions-secret"]; !ok || a.Priority != finding.P1 || a.Secrets[0] != "AWS_SECRET_ACCESS_KEY" {
		t.Fatalf("actions secret: %+v", a)
	}
	// The token must not end up in findings.
	b, _ := json.Marshal(fs)
	if strings.Contains(string(b), "test-token") {
		t.Fatal("token leaked into findings")
	}
}

func TestVisibility(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/o/public":
			w.Write([]byte(`{"private":false}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	if pub, err := Visibility(context.Background(), srv.URL, "o/public", ""); err != nil || !pub {
		t.Fatalf("public: %v %v", pub, err)
	}
	if pub, err := Visibility(context.Background(), srv.URL, "o/private", ""); err != nil || pub {
		t.Fatalf("private: %v %v", pub, err)
	}
}
