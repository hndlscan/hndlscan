// Command hndlscan finds secrets and keys exposed to "harvest now, decrypt
// later" and produces a prioritized rotation list.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/shivankur-code/hndlscan/internal/finding"
	"github.com/shivankur-code/hndlscan/internal/githubsrc"
	"github.com/shivankur-code/hndlscan/internal/importer"
	"github.com/shivankur-code/hndlscan/internal/policy"
	"github.com/shivankur-code/hndlscan/internal/probe"
	"github.com/shivankur-code/hndlscan/internal/report"
	"github.com/shivankur-code/hndlscan/internal/rules"
	"github.com/shivankur-code/hndlscan/internal/scan"
)

var version = "dev"

const (
	exitOK       = 0
	exitFindings = 1
	exitError    = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func toolVersion() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return version
}

const usage = `hndlscan: find what "harvest now, decrypt later" already put at risk, and what to rotate first.

Usage:
  hndlscan scan   [flags] [path]        files + full git history (offline)
  hndlscan github [flags]               every repo in a GitHub org/user + deploy keys + Actions secrets
  hndlscan probe  [flags] target...     TLS/SSH endpoints: is key exchange post-quantum? (network)
  hndlscan import [flags] file...       credential inventories: AWS, Azure, GCP, TruffleHog, Gitleaks, any SaaS
  hndlscan merge  [flags] report.json...  combine JSON reports into one
  hndlscan explain <rule>               why a finding matters and how to fix it
  hndlscan rules | policy | version

Common flags: --format table|json|sarif|md  --output FILE  --fail-on P0|P1|P2|P3|none
Exit codes: 0 no findings at or above --fail-on, 1 findings, 2 error.
Policy ` + policy.Version + `. Run 'hndlscan <command> -h' for command flags.
`

type common struct {
	format  string
	output  string
	failOn  string
	noColor bool
}

func (c *common) register(fs *flag.FlagSet, defFail string) {
	fs.StringVar(&c.format, "format", "table", "output format: table, json, sarif, md")
	fs.StringVar(&c.output, "output", "", "write the report to this file instead of stdout")
	fs.StringVar(&c.output, "o", "", "shorthand for --output")
	fs.StringVar(&c.failOn, "fail-on", defFail, "exit 1 if any finding is at or above this priority (P0..P3, none)")
	fs.BoolVar(&c.noColor, "no-color", false, "disable colors")
}

func (c *common) validate() error {
	ok := false
	for _, f := range report.Formats {
		if c.format == f {
			ok = true
		}
	}
	if !ok {
		return fmt.Errorf("--format must be one of %s", strings.Join(report.Formats, ", "))
	}
	if c.failOn != "none" {
		if _, ok := finding.ParsePriority(c.failOn); !ok {
			return fmt.Errorf("--fail-on must be P0, P1, P2, P3 or none")
		}
	}
	return nil
}

func (c *common) emit(stdout, stderr io.Writer, r report.Report) int {
	w := stdout
	color := false
	if c.output != "" {
		f, err := os.Create(c.output)
		if err != nil {
			fmt.Fprintln(stderr, "hndlscan:", err)
			return exitError
		}
		defer f.Close()
		w = f
	} else if c.format == "table" && !c.noColor {
		color = isTerminal(os.Stdout) && os.Getenv("NO_COLOR") == ""
	}
	bw := bufio.NewWriter(w)
	if err := report.Write(bw, r, c.format, color); err != nil {
		fmt.Fprintln(stderr, "hndlscan:", err)
		return exitError
	}
	if err := bw.Flush(); err != nil {
		fmt.Fprintln(stderr, "hndlscan:", err)
		return exitError
	}
	if c.output != "" {
		fmt.Fprintf(stderr, "hndlscan: wrote %s report with %d findings to %s\n", c.format, len(r.Findings), c.output)
	}
	if c.failOn == "none" {
		return exitOK
	}
	th, _ := finding.ParsePriority(c.failOn)
	for _, f := range r.Findings {
		if f.Priority <= th {
			return exitFindings
		}
	}
	return exitOK
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	if runtime.GOOS == "windows" {
		return os.Getenv("WT_SESSION") != "" || os.Getenv("TERM") != ""
	}
	return true
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(s string) error { *m = append(*m, s); return nil }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitError
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "scan":
		return cmdScan(ctx, rest, stdout, stderr)
	case "probe":
		return cmdProbe(ctx, rest, stdout, stderr)
	case "import":
		return cmdImport(rest, stdout, stderr)
	case "github":
		return cmdGitHub(ctx, rest, stdout, stderr)
	case "merge":
		return cmdMerge(rest, stdout, stderr)
	case "explain":
		return cmdExplain(rest, stdout, stderr)
	case "rules":
		for _, r := range rules.All() {
			fmt.Fprintf(stdout, "%-24s [%s] %s\n", r.ID, r.Class, r.Title)
		}
		return exitOK
	case "policy":
		return cmdPolicy(stdout)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "hndlscan %s (policy %s, %s)\n", toolVersion(), policy.Version, runtime.Version())
		return exitOK
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return exitOK
	}
	fmt.Fprintf(stderr, "hndlscan: unknown command %q\n\n%s", cmd, usage)
	return exitError
}

func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	// Allow flags after positional arguments: scan . --format json
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if !strings.Contains(name, "=") {
				if f := fs.Lookup(name); f != nil {
					if _, isBool := f.Value.(interface{ IsBoolFlag() bool }); !isBool && i+1 < len(args) {
						flags = append(flags, args[i+1])
						i++
					}
				}
			}
			continue
		}
		pos = append(pos, a)
	}
	if err := fs.Parse(flags); err != nil {
		return nil, err
	}
	return append(pos, fs.Args()...), nil
}

func newFlagSet(name string, stderr io.Writer, help string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintf(stderr, "%s\n\nFlags:\n", help)
		fs.PrintDefaults()
	}
	return fs
}

func cmdScan(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("scan", stderr, "Usage: hndlscan scan [flags] [path]\n\nScans files and the full git history of path (default .). Offline: makes no network calls\nunless --check-visibility is set.")
	var c common
	c.register(fs, "P1")
	noHistory := fs.Bool("no-history", false, "scan the working tree only (skip git history)")
	includeInterim := fs.Bool("include-interim", false, "also report interim algorithms (RSA-3072+, P-384, P-521)")
	maxSize := fs.Int64("max-file-size", 2<<20, "skip files and blobs larger than this many bytes")
	noDefaultExcludes := fs.Bool("no-default-excludes", false, "also scan node_modules, .venv, .terraform and similar directories")
	checkVis := fs.Bool("check-visibility", false, "ask the GitHub API whether origin is public (network call)")
	repoName := fs.String("repo-name", "", "repository name to show in reports")
	var excludes multiFlag
	fs.Var(&excludes, "exclude", "glob or directory/ to exclude (repeatable)")
	pos, err := parse(fs, args)
	if err != nil {
		return flagErr(err)
	}
	if err := c.validate(); err != nil {
		fmt.Fprintln(stderr, "hndlscan:", err)
		return exitError
	}
	root := "."
	if len(pos) > 0 {
		root = pos[0]
	}
	if len(pos) > 1 {
		fmt.Fprintln(stderr, "hndlscan: scan takes one path")
		return exitError
	}
	opts := scan.DefaultOptions(root)
	opts.History = !*noHistory
	opts.IncludeInterim = *includeInterim
	opts.MaxFileSize = *maxSize
	opts.DefaultExcludes = !*noDefaultExcludes
	opts.Excludes = excludes
	opts.RepoName = *repoName
	if *checkVis {
		if slug := scan.RemoteGitHub(ctx, root); slug != "" {
			pub, err := githubPublic(ctx, slug)
			if err != nil {
				fmt.Fprintln(stderr, "hndlscan: visibility check:", err)
			} else {
				opts.Public = &pub
				if opts.RepoName == "" {
					opts.RepoName = slug
				}
			}
		}
	}
	fsds, st, err := scan.Run(ctx, opts)
	if err != nil {
		fmt.Fprintln(stderr, "hndlscan:", err)
		return exitError
	}
	for _, w := range st.Warnings {
		fmt.Fprintln(stderr, "hndlscan: warning:", w)
	}
	abs, _ := filepath.Abs(root)
	r := report.New(toolVersion(), "scan", []string{abs}, fsds, st)
	return c.emit(stdout, stderr, r)
}

var reURLHost = regexp.MustCompile(`https://([A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*\.[A-Za-z]{2,})(?::(\d{2,5}))?`)

func hostsFromTree(root string, max int) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	skip := map[string]bool{"localhost": true, "example.com": true, "example.org": true, "example.net": true}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", ".venv", ".terraform":
				return filepath.SkipDir
			}
			return nil
		}
		if len(out) >= max {
			return filepath.SkipAll
		}
		info, err := d.Info()
		if err != nil || info.Size() > 1<<20 || !d.Type().IsRegular() {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		for _, m := range reURLHost.FindAllStringSubmatch(string(b), -1) {
			h := strings.ToLower(m[1])
			if skip[h] || strings.HasSuffix(h, ".example.com") || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".test") {
				continue
			}
			t := h
			if m[2] != "" {
				t += ":" + m[2]
			}
			if !seen[t] && len(out) < max {
				seen[t] = true
				out = append(out, t)
			}
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}

func cmdProbe(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("probe", stderr, "Usage: hndlscan probe [flags] target...\n\nTargets: host, host:port, https://host, ssh://host[:port]. Performs TLS/SSH handshakes only.")
	var c common
	c.register(fs, "P1")
	targetsFile := fs.String("targets-file", "", "file with one target per line")
	fromScan := fs.String("from-scan", "", "probe https:// hosts referenced in files under this directory")
	maxHosts := fs.Int("max-hosts", 100, "maximum hosts to take from --from-scan")
	timeout := fs.Duration("timeout", 10*time.Second, "per-target timeout")
	conc := fs.Int("concurrency", 8, "parallel probes")
	pos, err := parse(fs, args)
	if err != nil {
		return flagErr(err)
	}
	if err := c.validate(); err != nil {
		fmt.Fprintln(stderr, "hndlscan:", err)
		return exitError
	}
	raw := append([]string{}, pos...)
	if *targetsFile != "" {
		b, err := os.ReadFile(*targetsFile)
		if err != nil {
			fmt.Fprintln(stderr, "hndlscan:", err)
			return exitError
		}
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				raw = append(raw, l)
			}
		}
	}
	if *fromScan != "" {
		hs, err := hostsFromTree(*fromScan, *maxHosts)
		if err != nil {
			fmt.Fprintln(stderr, "hndlscan:", err)
			return exitError
		}
		fmt.Fprintf(stderr, "hndlscan: found %d hosts referenced under %s\n", len(hs), *fromScan)
		raw = append(raw, hs...)
	}
	if len(raw) == 0 {
		fmt.Fprintln(stderr, "hndlscan: no targets (pass targets, --targets-file or --from-scan)")
		return exitError
	}
	var targets []probe.Target
	for _, s := range raw {
		t, err := probe.ParseTarget(s)
		if err != nil {
			fmt.Fprintln(stderr, "hndlscan:", err)
			return exitError
		}
		targets = append(targets, t)
	}
	var mu sync.Mutex
	var all []finding.Finding
	var failed []string
	sem := make(chan struct{}, max(1, *conc))
	var wg sync.WaitGroup
	for _, t := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(t probe.Target) {
			defer wg.Done()
			defer func() { <-sem }()
			fs, err := probe.Probe(ctx, t, *timeout)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failed = append(failed, err.Error())
				return
			}
			all = append(all, fs...)
		}(t)
	}
	wg.Wait()
	sort.Strings(failed)
	for _, f := range failed {
		fmt.Fprintln(stderr, "hndlscan: probe failed:", f)
	}
	var names []string
	for _, t := range targets {
		names = append(names, t.String())
	}
	cov := map[string]any{"targets": len(targets), "failed": failed}
	r := report.New(toolVersion(), "probe", names, all, cov)
	code := c.emit(stdout, stderr, r)
	if len(failed) == len(targets) {
		return exitError
	}
	return code
}

func parseDate(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	return time.Parse("2006-01-02", s)
}

func cmdImport(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("import", stderr, "Usage: hndlscan import [flags] file...\n\nImports credential inventories and secret-scanner output. Secret values are reduced to a\nfingerprint and discarded. Formats: "+strings.Join(importer.Types, ", ")+".")
	var c common
	c.register(fs, "P1")
	typ := fs.String("type", "auto", "input type: "+strings.Join(importer.Types, ", "))
	cutoff := fs.String("cutoff", "", "YYYY-MM-DD from which the relevant endpoints verifiably used post-quantum key exchange (default: today)")
	maxAge := fs.Int("max-age", 90, "credentials older than this many days are P1")
	pos, err := parse(fs, args)
	if err != nil {
		return flagErr(err)
	}
	if err := c.validate(); err != nil {
		fmt.Fprintln(stderr, "hndlscan:", err)
		return exitError
	}
	if len(pos) == 0 {
		fmt.Fprintln(stderr, "hndlscan: import needs at least one file")
		return exitError
	}
	co, err := parseDate(*cutoff)
	if err != nil {
		fmt.Fprintln(stderr, "hndlscan: --cutoff must be YYYY-MM-DD")
		return exitError
	}
	opts := importer.Options{Cutoff: co, MaxAgeDays: *maxAge}
	var all []finding.Finding
	var cov []any
	for _, p := range pos {
		fsd, detected, err := importer.LoadFile(p, *typ, opts)
		if err != nil {
			fmt.Fprintln(stderr, "hndlscan:", err)
			return exitError
		}
		cov = append(cov, map[string]any{"file": p, "type": detected, "findings": len(fsd)})
		all = append(all, fsd...)
	}
	r := report.New(toolVersion(), "import", pos, all, cov...)
	return c.emit(stdout, stderr, r)
}

func cmdGitHub(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("github", stderr, "Usage: hndlscan github --org NAME | --user NAME | --repo OWNER/NAME [flags]\n\nMirror-clones each repository to a temporary directory, scans its full history, and lists\ndeploy keys and Actions secret metadata (names and dates only). Token: $GITHUB_TOKEN or $GH_TOKEN.")
	var c common
	c.register(fs, "P1")
	org := fs.String("org", "", "GitHub organization")
	user := fs.String("user", "", "GitHub user")
	var repos multiFlag
	fs.Var(&repos, "repo", "OWNER/NAME (repeatable)")
	api := fs.String("api-url", "https://api.github.com", "GitHub API URL (GitHub Enterprise: https://HOST/api/v3)")
	forks := fs.Bool("include-forks", false, "include forks")
	archived := fs.Bool("include-archived", false, "include archived repositories")
	noClone := fs.Bool("no-clone", false, "only list deploy keys and Actions secrets; do not clone")
	conc := fs.Int("concurrency", 4, "repositories scanned in parallel")
	workdir := fs.String("workdir", "", "directory for clones (default: temporary)")
	keep := fs.Bool("keep-clones", false, "keep clones after scanning")
	includeInterim := fs.Bool("include-interim", false, "also report interim algorithms")
	cutoff := fs.String("cutoff", "", "YYYY-MM-DD post-quantum cutover for Actions secrets (default: today)")
	maxAge := fs.Int("max-age", 90, "Actions secrets older than this many days are P1")
	pos, err := parse(fs, args)
	if err != nil {
		return flagErr(err)
	}
	if err := c.validate(); err != nil {
		fmt.Fprintln(stderr, "hndlscan:", err)
		return exitError
	}
	if len(pos) > 0 {
		fmt.Fprintln(stderr, "hndlscan: unexpected arguments:", strings.Join(pos, " "))
		return exitError
	}
	co, err := parseDate(*cutoff)
	if err != nil {
		fmt.Fprintln(stderr, "hndlscan: --cutoff must be YYYY-MM-DD")
		return exitError
	}
	if !scan.GitAvailable() && !*noClone {
		fmt.Fprintln(stderr, "hndlscan: git is required (or pass --no-clone)")
		return exitError
	}
	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		token = os.Getenv("GH_TOKEN")
	}
	if token == "" {
		fmt.Fprintln(stderr, "hndlscan: warning: no GITHUB_TOKEN/GH_TOKEN; only public repositories are visible and rate limits are low")
	}
	so := scan.DefaultOptions("")
	so.IncludeInterim = *includeInterim
	o := githubsrc.Options{
		Org: *org, User: *user, Repos: repos, Token: token, APIURL: *api,
		IncludeForks: *forks, IncludeArchived: *archived, NoClone: *noClone, Concurrency: *conc,
		Workdir: *workdir, KeepClones: *keep, Cutoff: co, MaxAgeDays: *maxAge, Scan: so, Log: stderr,
	}
	fsd, st, err := githubsrc.Run(ctx, o)
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(stderr, "hndlscan:", err)
		return exitError
	}
	target := *org
	if target == "" {
		target = *user
	}
	if target == "" {
		target = strings.Join(repos, ",")
	}
	r := report.New(toolVersion(), "github", []string{"github:" + target}, fsd, st)
	code := c.emit(stdout, stderr, r)
	if st.Repositories > 0 && st.Scanned == 0 {
		return exitError
	}
	return code
}

func cmdMerge(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("merge", stderr, "Usage: hndlscan merge [flags] report.json...\n\nCombines JSON reports (from scan, github, probe, import) into one report.")
	var c common
	c.register(fs, "P1")
	pos, err := parse(fs, args)
	if err != nil {
		return flagErr(err)
	}
	if err := c.validate(); err != nil {
		fmt.Fprintln(stderr, "hndlscan:", err)
		return exitError
	}
	if len(pos) == 0 {
		fmt.Fprintln(stderr, "hndlscan: merge needs at least one JSON report")
		return exitError
	}
	var rs []report.Report
	for _, p := range pos {
		r, err := report.ReadJSON(p)
		if err != nil {
			fmt.Fprintln(stderr, "hndlscan:", err)
			return exitError
		}
		rs = append(rs, r)
	}
	out := report.Merge(toolVersion(), rs)
	if len(rs) == 1 {
		out.Command = rs[0].Command
	}
	return c.emit(stdout, stderr, out)
}

func cmdExplain(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "Usage: hndlscan explain <rule-id>   (see: hndlscan rules)")
		return exitError
	}
	r, ok := rules.Get(args[0])
	if !ok {
		fmt.Fprintf(stderr, "hndlscan: unknown rule %q (see: hndlscan rules)\n", args[0])
		return exitError
	}
	fmt.Fprintf(stdout, "%s  [class %s]\n%s\n\nWhy it matters:\n  %s\n\nWhat to do:\n", r.ID, r.Class, r.Title, r.Why)
	for i, s := range r.Remediation {
		fmt.Fprintf(stdout, "  %d. %s\n", i+1, s)
	}
	fmt.Fprintf(stdout, "\nPolicy %s. Sources:\n", policy.Version)
	for _, s := range policy.Sources {
		fmt.Fprintf(stdout, "  - %s\n", s)
	}
	return exitOK
}

func cmdPolicy(stdout io.Writer) int {
	fmt.Fprintf(stdout, "Policy %s\n\n", policy.Version)
	t := policy.Table()
	keys := make([]string, 0, len(t))
	for k := range t {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := t[keys[i]], t[keys[j]]
		if policy.Severity(a.Status) != policy.Severity(b.Status) {
			return policy.Severity(a.Status) > policy.Severity(b.Status)
		}
		return keys[i] < keys[j]
	})
	for _, k := range keys {
		a := t[k]
		fmt.Fprintf(stdout, "  %-13s %-28s %s\n", a.Status, a.Name, a.Note)
	}
	fmt.Fprintf(stdout, "  %-13s %-28s %s\n", policy.Legacy, "RSA < 3072", policy.RSA(2048).Note)
	fmt.Fprintf(stdout, "  %-13s %-28s %s\n", policy.Interim, "RSA >= 3072", policy.RSA(3072).Note)
	fmt.Fprintln(stdout, "\nSources:")
	for _, s := range policy.Sources {
		fmt.Fprintf(stdout, "  - %s\n", s)
	}
	return exitOK
}

func flagErr(err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return exitOK
	}
	return exitError
}

func githubPublic(ctx context.Context, slug string) (bool, error) {
	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		token = os.Getenv("GH_TOKEN")
	}
	return githubsrc.Visibility(ctx, "", slug, token)
}
