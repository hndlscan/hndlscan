// Package scan runs content detectors over a working tree and its full git
// history and turns detector hits into prioritized findings.
package scan

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/shivankur-code/hndlscan/internal/detect"
	"github.com/shivankur-code/hndlscan/internal/finding"
	"github.com/shivankur-code/hndlscan/internal/policy"
)

// Options configure a scan.
type Options struct {
	Root            string
	History         bool
	MaxFileSize     int64
	Excludes        []string
	DefaultExcludes bool
	IncludeInterim  bool
	RepoName        string
	Public          *bool
}

// DefaultOptions returns sensible defaults.
func DefaultOptions(root string) Options {
	return Options{Root: root, History: true, MaxFileSize: 2 << 20, DefaultExcludes: true}
}

// Stats describes what was scanned. Reports print it so a clean result says
// what was and was not covered.
type Stats struct {
	Root           string   `json:"root"`
	GitRepository  bool     `json:"git_repository"`
	HistoryScanned bool     `json:"history_scanned"`
	Shallow        bool     `json:"shallow_clone,omitempty"`
	BlobsScanned   int      `json:"blobs_scanned"`
	FilesScanned   int      `json:"files_scanned"`
	SkippedLarge   int      `json:"skipped_too_large"`
	SkippedBinary  int      `json:"skipped_binary"`
	Warnings       []string `json:"warnings,omitempty"`
	DurationMS     int64    `json:"duration_ms"`
}

var defaultExcludedDirs = map[string]bool{
	".git": true, "node_modules": true, ".terraform": true, ".venv": true, "venv": true,
	"__pycache__": true, ".tox": true, ".gradle": true, ".idea": true, "target": false,
}

type entry struct {
	hit       detect.Hit
	path      string
	firstT    time.Time
	commit    string
	inHistory bool
	inWT      bool
	secrets   map[string]bool
	source    string
}

func mergeKey(h detect.Hit, p string) string {
	return h.Rule + "|" + p + "|" + h.Algorithm.Name + "|" + h.Evidence["key"]
}

// Run scans opts.Root.
func Run(ctx context.Context, opts Options) ([]finding.Finding, Stats, error) {
	start := time.Now()
	if opts.MaxFileSize <= 0 {
		opts.MaxFileSize = 2 << 20
	}
	abs, err := filepath.Abs(opts.Root)
	if err != nil {
		return nil, Stats{}, err
	}
	st := Stats{Root: abs}
	if fi, err := os.Stat(abs); err != nil {
		return nil, st, fmt.Errorf("cannot read %s: %w", opts.Root, err)
	} else if !fi.IsDir() {
		return nil, st, fmt.Errorf("%s is not a directory", opts.Root)
	}

	entries := map[string]*entry{}
	var order []string
	add := func(h detect.Hit, p, source string, t time.Time, commit string, hist, wt bool) {
		k := mergeKey(h, p)
		e, ok := entries[k]
		if !ok {
			e = &entry{hit: h, path: p, secrets: map[string]bool{}, source: source}
			entries[k] = e
			order = append(order, k)
		}
		for _, s := range h.Secrets {
			e.secrets[s] = true
		}
		if hist {
			e.inHistory = true
			e.source = "git-history"
			if !t.IsZero() && (e.firstT.IsZero() || t.Before(e.firstT)) {
				e.firstT, e.commit = t, commit
				e.hit.Line = h.Line
			}
		}
		if wt {
			e.inWT = true
			// Prefer the current version's description (titles, counts).
			keepLine := e.hit.Line
			e.hit = h
			if e.inHistory && keepLine != 0 && source != "file" {
				e.hit.Line = keepLine
			}
		}
	}

	var ri repoInfo
	isRepo := false
	if opts.History && GitAvailable() {
		ri, isRepo = detectRepo(ctx, abs)
		if !isRepo && looksBare(abs) {
			st.Warnings = append(st.Warnings, "looks like a bare repository but git could not open it")
		}
	}
	st.GitRepository = isRepo
	historyBlobs := map[string]bool{}
	prefix := ""
	if isRepo {
		prefix = ri.prefix
		refs, large, err := listBlobs(ctx, ri.top, opts.MaxFileSize)
		if out, e := gitOut(ctx, ri.top, "rev-parse", "--is-shallow-repository"); e == nil && strings.TrimSpace(string(out)) == "true" {
			st.Warnings = append(st.Warnings, "shallow clone: git history is incomplete, so older exposures can be missed (in GitHub Actions use actions/checkout with fetch-depth: 0)")
			st.Shallow = true
		}
		if err != nil {
			st.Warnings = append(st.Warnings, "history scan failed: "+err.Error())
		} else {
			st.HistoryScanned = true
			st.SkippedLarge += large
			head := headBlobs(ctx, ri.top)
			var hitBlobs []struct {
				ref  blobRef
				hits []detect.Hit
			}
			err := readBlobs(ctx, ri.top, refs, func(r blobRef, data []byte) {
				if prefix != "" && !strings.HasPrefix(r.path, prefix) {
					return
				}
				r.path = strings.TrimPrefix(r.path, prefix)
				if excluded(r.path, opts) {
					return
				}
				historyBlobs[r.id] = true
				if detect.LooksBinary(data) && !binaryCandidate(r.path) {
					st.SkippedBinary++
					return
				}
				st.BlobsScanned++
				if hs := detect.Run(r.path, data); len(hs) > 0 {
					hitBlobs = append(hitBlobs, struct {
						ref  blobRef
						hits []detect.Hit
					}{r, hs})
				}
			})
			if err != nil {
				st.Warnings = append(st.Warnings, err.Error())
			}
			wanted := map[string]bool{}
			for _, hb := range hitBlobs {
				wanted[hb.ref.id] = true
			}
			commits := firstCommits(ctx, ri.top, wanted)
			for _, hb := range hitBlobs {
				c := commits[hb.ref.id]
				for _, h := range hb.hits {
					add(h, hb.ref.path, "git-history", c.when, c.hash, true, head[hb.ref.id])
				}
			}
		}
	} else if opts.History && !GitAvailable() {
		st.Warnings = append(st.Warnings, "git not found: scanned working tree only, history NOT scanned")
	}

	if !(isRepo && ri.bare) {
		walkRoot := abs
		relBase := abs
		err := filepath.WalkDir(walkRoot, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				st.Warnings = append(st.Warnings, err.Error())
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			rel, _ := filepath.Rel(relBase, p)
			rel = filepath.ToSlash(rel)
			if d.IsDir() {
				if p != walkRoot && (opts.DefaultExcludes && defaultExcludedDirs[d.Name()] || d.Name() == ".git" || excluded(rel+"/", opts)) {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type()&fs.ModeSymlink != 0 || !d.Type().IsRegular() || excluded(rel, opts) {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			if info.Size() > opts.MaxFileSize {
				st.SkippedLarge++
				return nil
			}
			data, err := os.ReadFile(p)
			if err != nil {
				st.Warnings = append(st.Warnings, err.Error())
				return nil
			}
			if detect.LooksBinary(data) && !binaryCandidate(rel) {
				st.SkippedBinary++
				return nil
			}
			st.FilesScanned++
			hs := detect.Run(rel, data)
			if len(hs) == 0 {
				return nil
			}
			committed := isRepo && historyBlobs[blobID(ri.objectFormat, data)]
			for _, h := range hs {
				add(h, rel, "file", time.Time{}, "", false, true)
				if committed {
					entries[mergeKey(h, rel)].inHistory = true
				}
			}
			return nil
		})
		if err != nil && ctx.Err() != nil {
			return nil, st, ctx.Err()
		}
	}

	var out []finding.Finding
	for _, k := range order {
		if f, ok := toFinding(entries[k], opts, prefix); ok {
			out = append(out, f)
		}
	}
	finding.Sort(out)
	st.DurationMS = time.Since(start).Milliseconds()
	return out, st, nil
}

func binaryCandidate(p string) bool {
	e := strings.ToLower(path.Ext(p))
	return e == ".gpg" || e == ".pgp" || e == ".age"
}

func excluded(rel string, opts Options) bool {
	for _, pat := range opts.Excludes {
		pat = strings.TrimSpace(filepath.ToSlash(pat))
		if pat == "" {
			continue
		}
		if strings.HasSuffix(pat, "/") && (strings.HasPrefix(rel, pat) || strings.Contains(rel, "/"+pat)) {
			return true
		}
		if ok, _ := path.Match(pat, rel); ok {
			return true
		}
		if ok, _ := path.Match(pat, path.Base(rel)); ok {
			return true
		}
		if strings.HasPrefix(rel, strings.TrimSuffix(pat, "/")+"/") {
			return true
		}
	}
	return false
}

// toFinding applies the prioritization rubric. ok=false drops the hit.
func toFinding(e *entry, opts Options, repoPrefix string) (finding.Finding, bool) {
	h := e.hit
	a := h.Algorithm
	var p finding.Priority
	switch a.Status {
	case policy.PostQuantum, policy.Symmetric:
		if h.Kind != detect.KindPrivateKey {
			return finding.Finding{}, false
		}
	case policy.Interim:
		if h.Kind != detect.KindPrivateKey && !opts.IncludeInterim {
			return finding.Finding{}, false
		}
	}
	// Only committed content can be public; local untracked files cannot.
	var public *bool
	if e.inHistory {
		public = opts.Public
	}
	switch h.Kind {
	case detect.KindCiphertext:
		switch {
		case a.Weak() && e.inHistory:
			p = finding.P0
		case a.Weak():
			p = finding.P1
		case a.Status == policy.Unknown:
			p = finding.P2
		default:
			p = finding.P3
		}
	case detect.KindPrivateKey:
		p = finding.P1
		if e.inHistory {
			p = finding.P0
		}
		if h.Evidence["passphrase_protected"] == "true" && p < finding.P2 {
			p++
		}
	case detect.KindConfig, detect.KindTransport:
		p = finding.P1
		if !a.Weak() {
			p = finding.P2
		}
	case detect.KindSigning:
		switch {
		case a.Weak() && (e.inWT || !e.inHistory):
			p = finding.P2
		default:
			p = finding.P3
		}
		if e.inHistory && !e.inWT {
			h.Evidence = withKey(copyMap(h.Evidence), h.Evidence["key"])
			h.Evidence["history_only"] = "true"
		}
	}
	ev := map[string]string{}
	for k, v := range h.Evidence {
		ev[k] = v
	}
	if ev["informational"] != "" {
		p = finding.P3
	}
	if detect.IsTestPath(e.path) {
		ev["test_path"] = "true"
		if p < finding.P3 {
			p++
		}
	}
	detail := h.Detail
	if h.Kind == detect.KindCiphertext && e.inHistory && a.Weak() {
		when := ""
		if !e.firstT.IsZero() {
			when = " (first committed " + e.firstT.Format("2006-01-02") + ")"
		}
		detail = strings.TrimSpace(detail + " Ciphertext is in git history" + when + "; re-encrypting does not remove it from existing clones, so rotate the secrets.")
	}
	loc := finding.Location{
		Repo: opts.RepoName, Path: e.path, Line: h.Line, Commit: e.commit,
		InHistory: e.inHistory, InWorkingTree: e.inWT, Public: public,
	}
	if repoPrefix != "" {
		loc.RepoPath = repoPrefix + e.path
	}
	if !e.firstT.IsZero() {
		t := e.firstT.UTC()
		loc.FirstCommitted = &t
	}
	var secrets []string
	for s := range e.secrets {
		secrets = append(secrets, s)
	}
	sort.Strings(secrets)
	delete(ev, "key")
	f := finding.Finding{
		Rule: h.Rule, Class: h.Class, Priority: p, Title: h.Title, Algorithm: a,
		Location: loc, Secrets: secrets, Detail: detail, Source: e.source,
	}
	if len(ev) > 0 {
		f.Evidence = ev
	}
	f.Evidence = withKey(f.Evidence, h.Evidence["key"])
	f.Finalize()
	delete(f.Evidence, "key")
	if len(f.Evidence) == 0 {
		f.Evidence = nil
	}
	return f, true
}

func copyMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m)+1)
	for k, v := range m {
		out[k] = v
	}
	return out
}

func withKey(m map[string]string, key string) map[string]string {
	if key == "" {
		return m
	}
	if m == nil {
		m = map[string]string{}
	}
	m["key"] = key
	return m
}
