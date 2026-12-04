// Package report renders findings as table, JSON, SARIF or Markdown.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/shivankur-code/hndlscan/internal/finding"
	"github.com/shivankur-code/hndlscan/internal/policy"
	"github.com/shivankur-code/hndlscan/internal/rules"
)

// Formats lists supported output formats.
var Formats = []string{"table", "json", "sarif", "md"}

const disclaimer = "Exposure is not compromise: a finding means the data would be readable or forgeable if the listed algorithm is broken, per policy " + policy.Version + ". It does not mean anyone has done so."

// Report is the stable JSON document produced by hndlscan.
type Report struct {
	Schema        string            `json:"schema"`
	Tool          string            `json:"tool"`
	Version       string            `json:"version"`
	PolicyVersion string            `json:"policy_version"`
	GeneratedAt   time.Time         `json:"generated_at"`
	Command       string            `json:"command"`
	Targets       []string          `json:"targets"`
	Summary       finding.Summary   `json:"summary"`
	Coverage      []json.RawMessage `json:"coverage,omitempty"`
	Findings      []finding.Finding `json:"findings"`
}

// New builds a report.
func New(version, command string, targets []string, fs []finding.Finding, coverage ...any) Report {
	if fs == nil {
		fs = []finding.Finding{}
	}
	finding.Sort(fs)
	r := Report{
		Schema: "https://github.com/shivankur-code/hndlscan/schema/report-v1", Tool: "hndlscan", Version: version,
		PolicyVersion: policy.Version, GeneratedAt: time.Now().UTC().Truncate(time.Second), Command: command,
		Targets: targets, Summary: finding.Summarize(fs), Findings: fs,
	}
	for _, c := range coverage {
		if c == nil {
			continue
		}
		if b, err := json.Marshal(c); err == nil {
			r.Coverage = append(r.Coverage, b)
		}
	}
	return r
}

// ReadJSON loads a report written with --format json.
func ReadJSON(path string) (Report, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Report{}, err
	}
	var r Report
	if err := json.Unmarshal(b, &r); err != nil {
		return Report{}, fmt.Errorf("%s: not an hndlscan JSON report: %w", path, err)
	}
	if r.Tool != "hndlscan" {
		return Report{}, fmt.Errorf("%s: not an hndlscan JSON report", path)
	}
	for i := range r.Findings {
		p, ok := finding.ParsePriority(r.Findings[i].PriorityS)
		if !ok {
			return Report{}, fmt.Errorf("%s: finding %s has invalid priority %q", path, r.Findings[i].ID, r.Findings[i].PriorityS)
		}
		r.Findings[i].Priority = p
	}
	return r, nil
}

// Merge combines reports, de-duplicating by finding ID.
func Merge(version string, rs []Report) Report {
	seen := map[string]bool{}
	var fs []finding.Finding
	var targets []string
	var cov []json.RawMessage
	for _, r := range rs {
		targets = append(targets, r.Targets...)
		cov = append(cov, r.Coverage...)
		for _, f := range r.Findings {
			if seen[f.ID] {
				continue
			}
			seen[f.ID] = true
			fs = append(fs, f)
		}
	}
	out := New(version, "merge", targets, fs)
	out.Coverage = cov
	return out
}

// Write renders r in the given format.
func Write(w io.Writer, r Report, format string, color bool) error {
	switch format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	case "sarif":
		return writeSARIF(w, r)
	case "md", "markdown":
		return writeMarkdown(w, r)
	case "table", "":
		return writeTable(w, r, color)
	}
	return fmt.Errorf("unknown format %q (%s)", format, strings.Join(Formats, ", "))
}

func where(f finding.Finding) string {
	var parts []string
	l := f.Location
	switch {
	case l.Path != "" && l.Repo != "":
		parts = append(parts, l.Repo+":"+l.Path+lineSuffix(l.Line))
	case l.Path != "" && l.System != "":
		parts = append(parts, l.System+": "+l.Path)
	case l.Path != "":
		parts = append(parts, l.Path+lineSuffix(l.Line))
	case l.Host != "":
		parts = append(parts, l.Host)
	case l.System != "":
		parts = append(parts, l.System)
	case l.Repo != "":
		parts = append(parts, l.Repo)
	}
	if l.InHistory {
		h := "in git history"
		if l.FirstCommitted != nil {
			h += " since " + l.FirstCommitted.Format("2006-01-02")
		}
		if l.Commit != "" {
			c := l.Commit
			if len(c) > 8 {
				c = c[:8]
			}
			h += " (" + c + ")"
		}
		parts = append(parts, h)
		if !l.InWorkingTree {
			parts = append(parts, "no longer in current tree")
		}
	}
	if l.Public != nil && *l.Public && (f.Class == finding.ClassStored || f.Class == finding.ClassCredential) {
		parts = append(parts, "PUBLIC repository")
	}
	return strings.Join(parts, " · ")
}

func lineSuffix(n int) string {
	if n > 0 {
		return fmt.Sprintf(":%d", n)
	}
	return ""
}

func list(items []string, max int) string {
	if len(items) <= max {
		return strings.Join(items, ", ")
	}
	return strings.Join(items[:max], ", ") + fmt.Sprintf(", … (+%d more)", len(items)-max)
}

const (
	red    = "\x1b[31;1m"
	yellow = "\x1b[33;1m"
	cyan   = "\x1b[36m"
	dim    = "\x1b[2m"
	reset  = "\x1b[0m"
)

func writeTable(w io.Writer, r Report, color bool) error {
	c := func(code, s string) string {
		if !color {
			return s
		}
		return code + s + reset
	}
	fmt.Fprintf(w, "%s %s · policy %s · %s\n", c(cyan, "hndlscan"), r.Version, r.PolicyVersion, strings.Join(r.Targets, ", "))
	for _, cv := range r.Coverage {
		fmt.Fprintf(w, "%s\n", c(dim, "coverage: "+coverageLine(cv)))
	}
	fmt.Fprintln(w)
	if len(r.Findings) == 0 {
		fmt.Fprintln(w, "No findings.")
	}
	for _, f := range r.Findings {
		pc := dim
		switch f.Priority {
		case finding.P0:
			pc = red
		case finding.P1:
			pc = yellow
		}
		fmt.Fprintf(w, "%s  [%s] %s\n", c(pc, f.Priority.String()), string(f.Class)[:1], f.Title)
		if s := where(f); s != "" {
			fmt.Fprintf(w, "    %s\n", s)
		}
		if len(f.Secrets) > 0 {
			label := "Rotate"
			if f.Class == finding.ClassSigning || f.Class == finding.ClassTransport {
				label = "Affects"
			}
			fmt.Fprintf(w, "    %s (%d): %s\n", label, len(f.Secrets), list(f.Secrets, 12))
		}
		if f.Detail != "" {
			fmt.Fprintf(w, "    %s\n", f.Detail)
		}
		if f.Evidence["test_path"] == "true" {
			fmt.Fprintf(w, "    %s\n", c(dim, "test, example, docs or vendored path: priority lowered one level"))
		}
		fmt.Fprintf(w, "    %s\n\n", c(dim, "→ hndlscan explain "+f.Rule+"   id "+f.ID))
	}
	s := r.Summary
	fmt.Fprintf(w, "Summary: %d secrets/credentials to rotate · %d signing keys to migrate · %d endpoints without PQ key exchange\n",
		s.SecretsToRotate, s.SigningKeys, s.EndpointsNotPQ)
	fmt.Fprintf(w, "         P0: %d  P1: %d  P2: %d  P3: %d\n", s.ByPriority["P0"], s.ByPriority["P1"], s.ByPriority["P2"], s.ByPriority["P3"])
	fmt.Fprintf(w, "%s\n", c(dim, disclaimer))
	return nil
}

func coverageLine(raw json.RawMessage) string {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return string(raw)
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		v := m[k]
		switch t := v.(type) {
		case []any:
			if len(t) == 0 {
				continue
			}
			v = fmt.Sprintf("%d item(s)", len(t))
		case nil:
			continue
		}
		parts = append(parts, fmt.Sprintf("%s=%v", k, v))
	}
	return strings.Join(parts, " ")
}

func writeMarkdown(w io.Writer, r Report) error {
	s := r.Summary
	fmt.Fprintf(w, "# hndlscan report\n\n")
	fmt.Fprintf(w, "- Tool: hndlscan %s, policy `%s`\n- Generated: %s\n- Targets: %s\n\n", r.Version, r.PolicyVersion, r.GeneratedAt.Format(time.RFC3339), strings.Join(r.Targets, ", "))
	fmt.Fprintf(w, "| Secrets/credentials to rotate | Signing keys to migrate | Endpoints without PQ key exchange | P0 | P1 | P2 | P3 |\n|---|---|---|---|---|---|---|\n")
	fmt.Fprintf(w, "| %d | %d | %d | %d | %d | %d | %d |\n\n", s.SecretsToRotate, s.SigningKeys, s.EndpointsNotPQ, s.ByPriority["P0"], s.ByPriority["P1"], s.ByPriority["P2"], s.ByPriority["P3"])
	sections := []struct {
		title   string
		classes []finding.Class
	}{
		{"Rotate: stored ciphertext and credentials", []finding.Class{finding.ClassStored, finding.ClassCredential}},
		{"Migrate: signing and authentication keys", []finding.Class{finding.ClassSigning}},
		{"Upgrade: transport endpoints", []finding.Class{finding.ClassTransport}},
	}
	for _, sec := range sections {
		var rows []finding.Finding
		for _, f := range r.Findings {
			for _, c := range sec.classes {
				if f.Class == c {
					rows = append(rows, f)
				}
			}
		}
		if len(rows) == 0 {
			continue
		}
		fmt.Fprintf(w, "## %s\n\n| Priority | Finding | Where | Secrets | Rule |\n|---|---|---|---|---|\n", sec.title)
		for _, f := range rows {
			fmt.Fprintf(w, "| %s | %s | %s | %s | `%s` |\n", f.Priority, mdEsc(f.Title), mdEsc(where(f)), mdEsc(list(f.Secrets, 20)), f.Rule)
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "> %s\n", disclaimer)
	return nil
}

func mdEsc(s string) string {
	return strings.NewReplacer("|", `\|`, "\n", " ").Replace(s)
}

// SARIF 2.1.0 output, suitable for GitHub code scanning.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifText struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	ShortDescription sarifText      `json:"shortDescription"`
	FullDescription  sarifText      `json:"fullDescription"`
	Help             sarifText      `json:"help"`
	Properties       map[string]any `json:"properties"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysical `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogical `json:"logicalLocations,omitempty"`
}

type sarifPhysical struct {
	ArtifactLocation struct {
		URI string `json:"uri"`
	} `json:"artifactLocation"`
	Region *struct {
		StartLine int `json:"startLine"`
	} `json:"region,omitempty"`
}

type sarifLogical struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName,omitempty"`
	Kind               string `json:"kind,omitempty"`
}

var classSeverity = map[string]string{"A": "9.0", "B": "8.0", "T": "6.5", "C": "5.0"}

// virtualURI builds a relative URI for findings that are not files.
func virtualURI(kind, name string) string {
	if name == "" {
		name = "unknown"
	}
	var segs []string
	for _, s := range strings.FieldsFunc(name, func(r rune) bool { return r == '/' || r == '\\' }) {
		if s == "." || s == ".." {
			s = "_"
		}
		segs = append(segs, url.PathEscape(s))
	}
	return "hndlscan-virtual/" + kind + "/" + strings.Join(segs, "/")
}

func writeSARIF(w io.Writer, r Report) error {
	used := map[string]bool{}
	for _, f := range r.Findings {
		used[f.Rule] = true
	}
	var srules []sarifRule
	for _, rl := range rules.All() {
		if !used[rl.ID] {
			continue
		}
		help := rl.Why + "\n\nRemediation:\n- " + strings.Join(rl.Remediation, "\n- ")
		srules = append(srules, sarifRule{
			ID: rl.ID, Name: rl.ID,
			ShortDescription: sarifText{Text: rl.Title},
			FullDescription:  sarifText{Text: rl.Why},
			Help:             sarifText{Text: help, Markdown: "**Why:** " + rl.Why + "\n\n**Remediation:**\n- " + strings.Join(rl.Remediation, "\n- ")},
			Properties: map[string]any{
				"tags":              []string{"security", "cryptography", "post-quantum", "hndl"},
				"security-severity": classSeverity[rl.Class],
				"precision":         "high",
			},
		})
	}
	results := []sarifResult{}
	for _, f := range r.Findings {
		level := "note"
		switch f.Priority {
		case finding.P0, finding.P1:
			level = "error"
		case finding.P2:
			level = "warning"
		}
		msg := f.Title
		if len(f.Secrets) > 0 {
			msg += ". Rotate: " + list(f.Secrets, 25)
		}
		if f.Detail != "" {
			msg += ". " + f.Detail
		}
		res := sarifResult{
			RuleID: f.Rule, Level: level, Message: sarifText{Text: msg},
			PartialFingerprints: map[string]string{"hndlscan/v1": f.ID},
			Properties:          map[string]any{"priority": f.PriorityS, "class": f.Class, "algorithm": f.Algorithm.Name, "algorithm_status": f.Algorithm.Status, "policy": r.PolicyVersion},
		}
		if f.Location.Path != "" && f.Location.System == "" && !strings.Contains(f.Location.Path, "://") {
			pl := &sarifPhysical{}
			uri := f.Location.Path
			if f.Location.RepoPath != "" {
				uri = f.Location.RepoPath
			}
			pl.ArtifactLocation.URI = strings.TrimPrefix(uri, "./")
			if f.Location.Line > 0 {
				pl.Region = &struct {
					StartLine int `json:"startLine"`
				}{f.Location.Line}
			}
			res.Locations = []sarifLocation{{PhysicalLocation: pl}}
		} else {
			name := f.Location.Host
			kind := "endpoint"
			if name == "" {
				name = strings.Trim(f.Location.System+":"+f.Location.Path, ":")
				kind = "resource"
				if f.Location.Repo != "" {
					name = strings.Trim(f.Location.Repo+":"+name, ":")
				}
			}
			// GitHub code scanning rejects a whole upload if any result lacks
			// an artifact location, so non-file findings get a stable virtual path.
			pl := &sarifPhysical{}
			pl.ArtifactLocation.URI = virtualURI(kind, name)
			res.Locations = []sarifLocation{{PhysicalLocation: pl, LogicalLocations: []sarifLogical{{Name: name, Kind: "resource"}}}}
		}
		if f.Location.FirstCommitted != nil {
			res.Properties["first_committed"] = f.Location.FirstCommitted.Format("2006-01-02")
		}
		if f.Location.InHistory && !f.Location.InWorkingTree {
			res.Properties["history_only"] = true
		}
		results = append(results, res)
	}
	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool:    sarifTool{Driver: sarifDriver{Name: "hndlscan", Version: r.Version, InformationURI: "https://github.com/shivankur-code/hndlscan", Rules: srules}},
			Results: results,
		}},
	}
	if log.Runs[0].Tool.Driver.Rules == nil {
		log.Runs[0].Tool.Driver.Rules = []sarifRule{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}
