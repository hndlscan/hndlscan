package githubsrc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shivankur-code/hndlscan/internal/finding"
	"github.com/shivankur-code/hndlscan/internal/scan"
)

type mockGH struct {
	srv   *httptest.Server
	mux   *http.ServeMux
	calls atomic.Int32
}

func newMock(t *testing.T) *mockGH {
	m := &mockGH{mux: http.NewServeMux()}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.calls.Add(1)
		m.mux.ServeHTTP(w, r)
	}))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockGH) json(path string, v any) {
	m.mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(v) })
}

func opts(m *mockGH) Options {
	return Options{APIURL: m.srv.URL + "/", Token: "tok-secret-123", Scan: scan.DefaultOptions(""), NoClone: true}
}

func TestUserAndExplicitRepoModes(t *testing.T) {
	m := newMock(t)
	m.json("/users/alice/repos", []map[string]any{{"full_name": "alice/a", "clone_url": "x"}, {"full_name": "alice/arch", "archived": true}, {"full_name": "alice/fork", "fork": true}})
	m.json("/repos/org/one", map[string]any{"full_name": "org/one", "clone_url": "x"})
	o := opts(m)
	o.User = "alice"
	_, st, err := Run(context.Background(), o)
	if err != nil || st.Repositories != 1 || st.Scanned != 1 {
		t.Fatalf("user mode excludes forks/archived: %+v %v", st, err)
	}
	o.IncludeForks, o.IncludeArchived = true, true
	if _, st, _ = Run(context.Background(), o); st.Repositories != 3 {
		t.Fatalf("include flags: %+v", st)
	}
	o = opts(m)
	o.Repos = []string{"org/one"}
	if _, st, err = Run(context.Background(), o); err != nil || st.Repositories != 1 || st.NoAdminAccess != 1 {
		t.Fatalf("explicit repo, 404 on keys counts as no admin: %+v %v", st, err)
	}
	o.Repos = []string{"org/missing"}
	if _, _, err = Run(context.Background(), o); err == nil {
		t.Fatal("missing explicit repo must error")
	}
	if _, _, err = Run(context.Background(), opts(m)); err == nil {
		t.Fatal("no org/user/repo must error")
	}
}

func TestPaginationAndAPIErrors(t *testing.T) {
	m := newMock(t)
	m.mux.HandleFunc("/orgs/big/repos", func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		if page == "" {
			page = "1"
		}
		if page != "3" {
			next := map[string]string{"1": "2", "2": "3"}[page]
			w.Header().Set("Link", `<`+m.srv.URL+`/orgs/big/repos?page=`+next+`>; rel="next", <x>; rel="last"`)
		}
		json.NewEncoder(w).Encode([]map[string]any{{"full_name": "big/r" + page}})
	})
	m.mux.HandleFunc("/orgs/broken/repos", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"message":"boom tok-secret-123"}`, http.StatusInternalServerError)
	})
	o := opts(m)
	o.Org = "big"
	_, st, err := Run(context.Background(), o)
	if err != nil || st.Repositories != 3 {
		t.Fatalf("pagination: %+v %v", st, err)
	}
	o.Org = "broken"
	if _, _, err = Run(context.Background(), o); err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("API error must surface: %v", err)
	}
}

func TestDeployKeysAndSecretsScoring(t *testing.T) {
	m := newMock(t)
	m.json("/orgs/acme/repos", []map[string]any{{"full_name": "acme/app"}})
	recent := time.Now().AddDate(0, 0, -5).UTC().Format(time.RFC3339)
	old := time.Now().AddDate(-2, 0, 0).UTC().Format(time.RFC3339)
	m.json("/repos/acme/app/keys", []map[string]any{
		{"id": 1, "key": sshKey(), "title": "ro", "read_only": true},
		{"id": 2, "key": "ssh-rsa " + rsa4096Blob(), "title": "rsa4096"},
		{"id": 3, "key": "garbage", "title": "bad"},
		{"id": 4, "key": "ssh-ed25519 !!!", "title": "bad64"},
	})
	m.json("/repos/acme/app/actions/secrets", map[string]any{"secrets": []map[string]any{
		{"name": "RECENT", "updated_at": recent}, {"name": "OLD", "updated_at": old}, {"name": "BADDATE", "updated_at": "yesterday"},
	}})
	m.json("/orgs/acme/actions/secrets", map[string]any{"secrets": []map[string]any{{"name": "ORG_TOKEN", "updated_at": old}}})
	o := opts(m)
	o.Org = "acme"
	fs, st, err := Run(context.Background(), o)
	if err != nil || !st.OrgSecretsListed || st.NoAdminAccess != 0 {
		t.Fatalf("%+v %v", st, err)
	}
	got := map[string]finding.Priority{}
	for _, f := range fs {
		got[f.Rule+":"+f.Location.Path] = f.Priority
	}
	want := map[string]finding.Priority{
		"github-deploy-key:deploy-key/1":  finding.P2,
		"github-actions-secret:RECENT":    finding.P2,
		"github-actions-secret:OLD":       finding.P1,
		"github-actions-secret:ORG_TOKEN": finding.P1,
	}
	if len(got) != len(want) {
		t.Fatalf("unexpected findings: %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %v want %v", k, got[k], v)
		}
	}
	// A cutoff before the recent update excludes it.
	o.Cutoff = time.Now().AddDate(0, 0, -30)
	fs, _, _ = Run(context.Background(), o)
	for _, f := range fs {
		if f.Location.Path == "RECENT" {
			t.Fatal("secret updated after cutoff must be excluded")
		}
	}
}

func TestCloneFailureRedactsToken(t *testing.T) {
	if !scan.GitAvailable() {
		t.Skip("git not available")
	}
	m := newMock(t)
	m.json("/orgs/acme/repos", []map[string]any{{"full_name": "acme/app", "clone_url": "https://127.0.0.1:1/acme/app.git"}})
	o := opts(m)
	o.Org, o.NoClone = "acme", false
	fs, st, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if st.Scanned != 0 || len(st.Failed) != 1 || len(fs) != 0 {
		t.Fatalf("clone failure: %+v", st)
	}
	if strings.Contains(st.Failed[0], "tok-secret-123") {
		t.Fatalf("token leaked: %s", st.Failed[0])
	}
}

func TestCancelledContext(t *testing.T) {
	m := newMock(t)
	m.json("/orgs/acme/repos", []map[string]any{{"full_name": "acme/app"}})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	o := opts(m)
	o.Org = "acme"
	if _, _, err := Run(ctx, o); err == nil {
		t.Fatal("cancelled context must error")
	}
}

func TestVisibilityErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "x", 500) }))
	defer srv.Close()
	if _, err := Visibility(context.Background(), srv.URL, "o/r", ""); err == nil {
		t.Fatal("500 must error")
	}
}

func rsa4096Blob() string {
	n := make([]byte, 513)
	n[1] = 0x80
	s := func(b []byte) []byte {
		out := []byte{byte(len(b) >> 24), byte(len(b) >> 16), byte(len(b) >> 8), byte(len(b))}
		return append(out, b...)
	}
	b := append(append(s([]byte("ssh-rsa")), s([]byte{1, 0, 1})...), s(n)...)
	return base64.StdEncoding.EncodeToString(b)
}
