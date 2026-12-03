// Package githubsrc scans every repository of a GitHub organization or user:
// full git history, deploy keys, and Actions secret metadata.
package githubsrc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shivankur-code/hndlscan/internal/detect"
	"github.com/shivankur-code/hndlscan/internal/finding"
	"github.com/shivankur-code/hndlscan/internal/policy"
	"github.com/shivankur-code/hndlscan/internal/scan"
)

func detectAlgoSealedBox() policy.Algo {
	return policy.Algo{Name: "libsodium sealed box (X25519) inside TLS", Status: policy.Vulnerable, Note: policy.Lookup("x25519").Note}
}

// Options configure an organization scan.
type Options struct {
	Org             string
	User            string
	Repos           []string // explicit owner/name list
	Token           string
	APIURL          string
	IncludeForks    bool
	IncludeArchived bool
	NoClone         bool
	Concurrency     int
	Workdir         string
	KeepClones      bool
	Now             time.Time
	Cutoff          time.Time
	MaxAgeDays      int
	Scan            scan.Options
	Log             io.Writer
}

// Stats summarizes coverage.
type Stats struct {
	Repositories     int      `json:"repositories"`
	Scanned          int      `json:"repositories_scanned"`
	Failed           []string `json:"failed,omitempty"`
	NoAdminAccess    int      `json:"repositories_without_admin_access"`
	OrgSecretsListed bool     `json:"org_secrets_listed"`
}

type repo struct {
	FullName string `json:"full_name"`
	CloneURL string `json:"clone_url"`
	Private  bool   `json:"private"`
	Fork     bool   `json:"fork"`
	Archived bool   `json:"archived"`
	Size     int    `json:"size"`
}

type client struct {
	api   string
	token string
	http  *http.Client
}

var reNext = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)

func (c *client) get(ctx context.Context, u string, v any) (string, int, error) {
	if !strings.HasPrefix(u, "http") {
		u = c.api + u
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "hndlscan")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", resp.StatusCode, fmt.Errorf("GET %s: %s: %s", redactURL(u), resp.Status, strings.TrimSpace(string(b)))
	}
	if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
		return "", resp.StatusCode, err
	}
	next := ""
	if m := reNext.FindStringSubmatch(resp.Header.Get("Link")); m != nil {
		next = m[1]
	}
	return next, resp.StatusCode, nil
}

func redactURL(u string) string {
	if p, err := url.Parse(u); err == nil {
		p.User = nil
		return p.String()
	}
	return u
}

func (c *client) listRepos(ctx context.Context, o Options) ([]repo, error) {
	var out []repo
	if len(o.Repos) > 0 {
		for _, r := range o.Repos {
			var rp repo
			if _, _, err := c.get(ctx, "/repos/"+r, &rp); err != nil {
				return nil, err
			}
			out = append(out, rp)
		}
		return out, nil
	}
	var u string
	switch {
	case o.Org != "":
		u = "/orgs/" + url.PathEscape(o.Org) + "/repos?per_page=100&type=all"
	case o.User != "":
		u = "/users/" + url.PathEscape(o.User) + "/repos?per_page=100&type=owner"
	default:
		return nil, errors.New("one of --org, --user or --repo is required")
	}
	for u != "" {
		var page []repo
		next, _, err := c.get(ctx, u, &page)
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		u = next
	}
	return out, nil
}

// Visibility reports whether owner/name is a public repository. A 404 means
// the repository is private (or does not exist) and returns false.
func Visibility(ctx context.Context, apiURL, slug, token string) (bool, error) {
	if apiURL == "" {
		apiURL = "https://api.github.com"
	}
	c := &client{api: strings.TrimRight(apiURL, "/"), token: token, http: &http.Client{Timeout: 15 * time.Second}}
	var r struct {
		Private bool `json:"private"`
	}
	_, code, err := c.get(ctx, "/repos/"+slug, &r)
	if code == http.StatusNotFound {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return !r.Private, nil
}

// Run scans the configured repositories.
func Run(ctx context.Context, o Options) ([]finding.Finding, Stats, error) {
	if o.APIURL == "" {
		o.APIURL = "https://api.github.com"
	}
	o.APIURL = strings.TrimRight(o.APIURL, "/")
	if o.Concurrency <= 0 {
		o.Concurrency = 4
	}
	if o.Now.IsZero() {
		o.Now = time.Now().UTC()
	}
	if o.Cutoff.IsZero() {
		o.Cutoff = o.Now
	}
	if o.MaxAgeDays <= 0 {
		o.MaxAgeDays = 90
	}
	if o.Log == nil {
		o.Log = io.Discard
	}
	c := &client{api: o.APIURL, token: o.Token, http: &http.Client{Timeout: 60 * time.Second}}
	var st Stats
	repos, err := c.listRepos(ctx, o)
	if err != nil {
		return nil, st, err
	}
	var selected []repo
	for _, r := range repos {
		if r.Fork && !o.IncludeForks || r.Archived && !o.IncludeArchived {
			continue
		}
		selected = append(selected, r)
	}
	st.Repositories = len(selected)
	fmt.Fprintf(o.Log, "hndlscan: %d repositories selected\n", len(selected))

	work := o.Workdir
	if work == "" {
		work, err = os.MkdirTemp("", "hndlscan-*")
		if err != nil {
			return nil, st, err
		}
		if !o.KeepClones {
			defer os.RemoveAll(work)
		}
	}

	var mu sync.Mutex
	var all []finding.Finding
	sem := make(chan struct{}, o.Concurrency)
	var wg sync.WaitGroup
	for i, r := range selected {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, r repo) {
			defer wg.Done()
			defer func() { <-sem }()
			fs, noAdmin, err := c.scanRepo(ctx, o, r, work)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				st.Failed = append(st.Failed, r.FullName+": "+err.Error())
				fmt.Fprintf(o.Log, "hndlscan: [%d/%d] %s: FAILED: %v\n", i+1, len(selected), r.FullName, err)
				return
			}
			if noAdmin {
				st.NoAdminAccess++
			}
			st.Scanned++
			all = append(all, fs...)
			fmt.Fprintf(o.Log, "hndlscan: [%d/%d] %s: %d findings\n", i+1, len(selected), r.FullName, len(fs))
		}(i, r)
	}
	wg.Wait()

	if o.Org != "" {
		fs, err := c.actionsSecrets(ctx, o, "/orgs/"+url.PathEscape(o.Org)+"/actions/secrets", o.Org, "")
		if err == nil {
			st.OrgSecretsListed = true
			all = append(all, fs...)
		}
	}
	finding.Sort(all)
	return all, st, ctx.Err()
}

func (c *client) scanRepo(ctx context.Context, o Options, r repo, work string) ([]finding.Finding, bool, error) {
	var out []finding.Finding
	public := !r.Private
	if !o.NoClone {
		dir := filepath.Join(work, strings.ReplaceAll(r.FullName, "/", "__")+".git")
		if err := c.clone(ctx, r.CloneURL, dir); err != nil {
			return nil, false, err
		}
		so := o.Scan
		so.Root = dir
		so.History = true
		so.RepoName = r.FullName
		so.Public = &public
		fs, st, err := scan.Run(ctx, so)
		if !o.KeepClones {
			os.RemoveAll(dir)
		}
		if err != nil {
			return nil, false, err
		}
		if !st.HistoryScanned {
			return nil, false, fmt.Errorf("history not scanned: %s", strings.Join(st.Warnings, "; "))
		}
		out = append(out, fs...)
	}
	noAdmin := false
	keys, err := c.deployKeys(ctx, r)
	if err != nil {
		noAdmin = true
	}
	out = append(out, keys...)
	secs, err := c.actionsSecrets(ctx, o, "/repos/"+r.FullName+"/actions/secrets", r.FullName, r.FullName)
	if err != nil {
		noAdmin = true
	}
	out = append(out, secs...)
	return out, noAdmin, nil
}

// clone mirrors a repository. The token is passed through git's environment
// configuration, never on the command line or in the URL.
func (c *client) clone(ctx context.Context, cloneURL, dir string) error {
	cmd := exec.CommandContext(ctx, "git", "clone", "--mirror", "--quiet", cloneURL, dir)
	env := append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	if c.token != "" {
		u, err := url.Parse(cloneURL)
		if err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" {
			auth := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + c.token))
			env = append(env,
				"GIT_CONFIG_COUNT=1",
				"GIT_CONFIG_KEY_0=http."+u.Scheme+"://"+u.Host+"/.extraheader",
				"GIT_CONFIG_VALUE_0=AUTHORIZATION: basic "+auth,
			)
		}
	}
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if c.token != "" {
			msg = strings.ReplaceAll(msg, c.token, "***")
		}
		return fmt.Errorf("git clone: %v: %s", err, msg)
	}
	return nil
}

func (c *client) deployKeys(ctx context.Context, r repo) ([]finding.Finding, error) {
	var keys []struct {
		ID        int64  `json:"id"`
		Key       string `json:"key"`
		Title     string `json:"title"`
		CreatedAt string `json:"created_at"`
		ReadOnly  bool   `json:"read_only"`
	}
	if _, _, err := c.get(ctx, "/repos/"+r.FullName+"/keys?per_page=100", &keys); err != nil {
		return nil, err
	}
	var out []finding.Finding
	for _, k := range keys {
		f := strings.Fields(k.Key)
		if len(f) < 2 {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(f[1])
		if err != nil {
			continue
		}
		a, fp, ok := detect.SSHKeyBlob(blob)
		if !ok || !a.Weak() {
			continue
		}
		mode := "read-write"
		if k.ReadOnly {
			mode = "read-only"
		}
		fd := finding.Finding{
			Rule: "github-deploy-key", Class: finding.ClassSigning, Priority: finding.P2,
			Title:     fmt.Sprintf("Deploy key %q uses %s (%s)", k.Title, a.Name, mode),
			Algorithm: a, Location: finding.Location{Repo: r.FullName, System: "github", Path: "deploy-key/" + strconv.FormatInt(k.ID, 10)},
			Evidence: map[string]string{"fingerprint": fp, "created_at": k.CreatedAt, "access": mode}, Source: "github-api",
		}
		if !k.ReadOnly {
			fd.Priority = finding.P1
		}
		fd.Finalize()
		out = append(out, fd)
	}
	return out, nil
}

func (c *client) actionsSecrets(ctx context.Context, o Options, path, scope, repoName string) ([]finding.Finding, error) {
	var resp struct {
		Secrets []struct {
			Name      string `json:"name"`
			CreatedAt string `json:"created_at"`
			UpdatedAt string `json:"updated_at"`
		} `json:"secrets"`
	}
	if _, _, err := c.get(ctx, path+"?per_page=100", &resp); err != nil {
		return nil, err
	}
	var out []finding.Finding
	for _, s := range resp.Secrets {
		t, err := time.Parse(time.RFC3339, s.UpdatedAt)
		if err != nil || !t.Before(o.Cutoff) {
			continue
		}
		age := int(o.Now.Sub(t).Hours() / 24)
		p := finding.P2
		if age > o.MaxAgeDays {
			p = finding.P1
		}
		f := finding.Finding{
			Rule: "github-actions-secret", Class: finding.ClassCredential, Priority: p,
			Title:     "Actions secret " + s.Name + " last updated " + t.Format("2006-01-02"),
			Algorithm: detectAlgoSealedBox(),
			Location:  finding.Location{Repo: repoName, System: "github-actions:" + scope, Path: s.Name},
			Secrets:   []string{s.Name},
			Detail:    fmt.Sprintf("Not updated for %d days; the underlying credential predates the post-quantum cutover %s.", age, o.Cutoff.Format("2006-01-02")),
			Source:    "github-api",
		}
		f.Finalize()
		out = append(out, f)
	}
	return out, nil
}
