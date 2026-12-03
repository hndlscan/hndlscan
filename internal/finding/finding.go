// Package finding defines the result model shared by all scanners.
package finding

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"time"

	"github.com/shivankur-code/hndlscan/internal/policy"
)

// Class groups findings by why they matter.
type Class string

const (
	// ClassStored: secrets stored as ciphertext encrypted to a vulnerable key.
	// The ciphertext may already have been copied (git history, clones,
	// backups), so the secrets inside must be rotated.
	ClassStored Class = "A-stored-ciphertext"
	// ClassCredential: live credentials whose values may have crossed
	// non-post-quantum channels, or are already exposed in plaintext.
	ClassCredential Class = "B-credential"
	// ClassSigning: signing/authentication keys on vulnerable algorithms.
	// Forgery risk rather than disclosure.
	ClassSigning Class = "C-signing-key"
	// ClassTransport: endpoints whose key exchange is not post-quantum.
	ClassTransport Class = "T-transport"
)

// Priority: P0 is most urgent.
type Priority int

const (
	P0 Priority = iota
	P1
	P2
	P3
)

func (p Priority) String() string { return "P" + string(rune('0'+int(p))) }

// ParsePriority parses "P0".."P3" (case-insensitive). ok=false on error.
func ParsePriority(s string) (Priority, bool) {
	s = strings.ToUpper(strings.TrimSpace(s))
	if len(s) == 2 && s[0] == 'P' && s[1] >= '0' && s[1] <= '3' {
		return Priority(s[1] - '0'), true
	}
	return 0, false
}

// Location says where a finding was observed.
type Location struct {
	Repo string `json:"repo,omitempty"`
	Path string `json:"path,omitempty"`
	// RepoPath is Path relative to the repository root, when a subdirectory
	// was scanned. SARIF uses it so code-scanning alerts resolve correctly.
	RepoPath string `json:"repo_path,omitempty"`
	Line     int    `json:"line,omitempty"`
	Host     string `json:"host,omitempty"`
	System   string `json:"system,omitempty"`

	// Git history context.
	Commit         string     `json:"commit,omitempty"`
	FirstCommitted *time.Time `json:"first_committed,omitempty"`
	InHistory      bool       `json:"in_git_history,omitempty"`
	InWorkingTree  bool       `json:"in_working_tree,omitempty"`
	Public         *bool      `json:"public,omitempty"`
}

// Finding is a single result.
type Finding struct {
	ID        string            `json:"id"`
	Rule      string            `json:"rule"`
	Class     Class             `json:"class"`
	Priority  Priority          `json:"-"`
	PriorityS string            `json:"priority"`
	Title     string            `json:"title"`
	Algorithm policy.Algo       `json:"algorithm"`
	Location  Location          `json:"location"`
	Secrets   []string          `json:"secrets_to_rotate,omitempty"`
	Detail    string            `json:"detail,omitempty"`
	Evidence  map[string]string `json:"evidence,omitempty"`
	// Fingerprint is a truncated SHA-256 of a secret value, when one was seen
	// by an importer. The value itself is never stored.
	Fingerprint string `json:"fingerprint,omitempty"`
	Source      string `json:"source"`
}

// Finalize fills derived fields. Call before reporting.
func (f *Finding) Finalize() {
	f.PriorityS = f.Priority.String()
	if f.ID == "" {
		h := sha256.New()
		for _, s := range []string{f.Rule, f.Location.Repo, f.Location.Path, f.Location.Host, f.Location.System, f.Algorithm.Name, f.Fingerprint, f.Evidence["key"]} {
			h.Write([]byte(s))
			h.Write([]byte{0})
		}
		f.ID = "HN-" + strings.ToUpper(hex.EncodeToString(h.Sum(nil))[:10])
	}
	sort.Strings(f.Secrets)
}

// Fingerprint returns a short, non-reversible identifier for a secret value.
func Fingerprint(secret string) string {
	if secret == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(secret))
	return "sha256:" + hex.EncodeToString(sum[:])[:16]
}

// Sort orders findings by priority, then class, then location.
func Sort(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Priority != b.Priority {
			return a.Priority < b.Priority
		}
		if a.Class != b.Class {
			return a.Class < b.Class
		}
		ka := a.Location.Repo + "\x00" + a.Location.Path + a.Location.Host + a.Location.System
		kb := b.Location.Repo + "\x00" + b.Location.Path + b.Location.Host + b.Location.System
		if ka != kb {
			return ka < kb
		}
		return a.Rule < b.Rule
	})
}

// Summary aggregates counts for reports.
type Summary struct {
	Total           int            `json:"total"`
	ByPriority      map[string]int `json:"by_priority"`
	ByClass         map[string]int `json:"by_class"`
	SecretsToRotate int            `json:"secrets_to_rotate"`
	SigningKeys     int            `json:"signing_keys_to_migrate"`
	EndpointsNotPQ  int            `json:"endpoints_without_pq_key_exchange"`
}

// Summarize computes a Summary.
func Summarize(fs []Finding) Summary {
	s := Summary{ByPriority: map[string]int{}, ByClass: map[string]int{}}
	seenSecret := map[string]bool{}
	for _, f := range fs {
		s.Total++
		s.ByPriority[f.Priority.String()]++
		s.ByClass[string(f.Class)]++
		switch f.Class {
		case ClassStored, ClassCredential:
			if f.Priority <= P2 {
				for _, n := range f.Secrets {
					k := f.Location.Repo + "|" + f.Location.Path + "|" + n
					if !seenSecret[k] {
						seenSecret[k] = true
						s.SecretsToRotate++
					}
				}
				if len(f.Secrets) == 0 && f.Class == ClassCredential {
					s.SecretsToRotate++
				}
			}
		case ClassSigning:
			if f.Algorithm.Weak() {
				s.SigningKeys++
			}
		case ClassTransport:
			if f.Algorithm.Status != policy.PostQuantum {
				s.EndpointsNotPQ++
			}
		}
	}
	return s
}
