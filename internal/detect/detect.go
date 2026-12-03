// Package detect contains content detectors. Detectors never return secret
// values: only names, algorithms, line numbers and public metadata.
package detect

import (
	"bytes"
	"path"
	"strings"

	"github.com/shivankur-code/hndlscan/internal/finding"
	"github.com/shivankur-code/hndlscan/internal/policy"
)

// Kind tells the scanner how to prioritize a hit.
type Kind string

const (
	KindCiphertext Kind = "ciphertext"  // stored secrets encrypted to a public key
	KindConfig     Kind = "config"      // configuration that will create new ciphertext
	KindPrivateKey Kind = "private-key" // plaintext private key material
	KindSigning    Kind = "signing"     // public signing/auth keys and certificates
	KindTransport  Kind = "transport"   // tunnel/transport configuration
)

// Hit is a detector result.
type Hit struct {
	Rule      string
	Class     finding.Class
	Kind      Kind
	Title     string
	Algorithm policy.Algo
	Secrets   []string
	Line      int
	Detail    string
	Evidence  map[string]string
}

// Detector inspects one file's content.
type Detector struct {
	Name string
	// Match is a cheap prefilter on path and content.
	Match func(p string, data []byte) bool
	Run   func(p string, data []byte) []Hit
}

var detectors = []Detector{
	{"sops", matchSOPS, detectSOPS},
	{"sops-config", matchSOPSConfig, detectSOPSConfig},
	{"age", matchAge, detectAge},
	{"pgp", matchPGP, detectPGP},
	{"ssh", matchSSH, detectSSH},
	{"pem", matchPEM, detectPEM},
	{"jwk", matchJWK, detectJWK},
	{"jwe", matchJWE, detectJWE},
	{"wireguard", matchWireGuard, detectWireGuard},
}

// Names lists detector names.
func Names() []string {
	out := make([]string, len(detectors))
	for i, d := range detectors {
		out[i] = d.Name
	}
	return out
}

// Run applies all detectors to a file. It recovers from detector panics so a
// single malformed file can never abort a scan.
func Run(p string, data []byte) (hits []Hit) {
	for _, d := range detectors {
		if !d.Match(p, data) {
			continue
		}
		func() {
			defer func() { _ = recover() }()
			hits = append(hits, d.Run(p, data)...)
		}()
	}
	return hits
}

// LooksBinary reports whether data appears to be binary.
func LooksBinary(data []byte) bool {
	n := len(data)
	if n > 8000 {
		n = 8000
	}
	return bytes.IndexByte(data[:n], 0) >= 0
}

var nonProdTokens = map[string]bool{
	"test": true, "tests": true, "testing": true, "testdata": true, "testutil": true, "testutils": true,
	"fixture": true, "fixtures": true, "example": true, "examples": true, "sample": true, "samples": true,
	"demo": true, "demos": true, "mock": true, "mocks": true, "fake": true, "fakes": true, "dummy": true,
	"spec": true, "specs": true, "e2e": true, "__tests__": true,
}

var nonProdDirs = []string{"/vendor/", "/third_party/", "/third-party/", "/node_modules/", "/docs/", "/doc/"}

// IsTestPath reports whether a path looks like test, example, documentation
// or vendored third-party data. Such findings are still reported, one
// priority lower.
func IsTestPath(p string) bool {
	p = "/" + strings.ToLower(strings.ReplaceAll(p, "\\", "/"))
	for _, d := range nonProdDirs {
		if strings.Contains(p, d) {
			return true
		}
	}
	switch path.Ext(p) {
	case ".md", ".rst", ".adoc", ".markdown":
		return true
	}
	for _, tok := range strings.FieldsFunc(p, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	}) {
		if nonProdTokens[tok] {
			return true
		}
	}
	return false
}

func lineOf(data []byte, offset int) int {
	if offset < 0 || offset > len(data) {
		return 0
	}
	return bytes.Count(data[:offset], []byte("\n")) + 1
}

func ext(p string) string { return strings.ToLower(path.Ext(strings.ReplaceAll(p, "\\", "/"))) }

func base(p string) string { return strings.ToLower(path.Base(strings.ReplaceAll(p, "\\", "/"))) }
