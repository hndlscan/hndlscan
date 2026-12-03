package detect

import (
	"bytes"
	"crypto/dsa" //nolint:staticcheck // classification only
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	"github.com/shivankur-code/hndlscan/internal/finding"
	"github.com/shivankur-code/hndlscan/internal/policy"
)

// Now is the clock used to decide certificate expiry; tests may override it.
var Now = time.Now

func matchPEM(p string, data []byte) bool {
	return bytes.Contains(data, []byte("-----BEGIN "))
}

// ClassifyPublicKey classifies a Go crypto public key.
func ClassifyPublicKey(k any) policy.Algo {
	switch k := k.(type) {
	case *rsa.PublicKey:
		return policy.RSA(k.N.BitLen())
	case *ecdsa.PublicKey:
		n := k.Curve.Params().Name
		return withName2(policy.Lookup(n), "ECDSA "+n)
	case ed25519.PublicKey:
		return withName2(policy.Lookup("ed25519"), "Ed25519")
	case *ecdh.PublicKey:
		switch k.Curve() {
		case ecdh.X25519():
			return withName2(policy.Lookup("x25519"), "X25519")
		case ecdh.P256():
			return withName2(policy.Lookup("p-256"), "ECDH P-256")
		case ecdh.P384():
			return withName2(policy.Lookup("p-384"), "ECDH P-384")
		case ecdh.P521():
			return withName2(policy.Lookup("p-521"), "ECDH P-521")
		}
	case *dsa.PublicKey:
		return policy.Lookup("dsa")
	}
	return policy.Algo{Name: fmt.Sprintf("%T", k), Status: policy.Unknown}
}

func classifyPrivateKey(k any) policy.Algo {
	switch k := k.(type) {
	case *rsa.PrivateKey:
		return ClassifyPublicKey(&k.PublicKey)
	case *ecdsa.PrivateKey:
		return ClassifyPublicKey(&k.PublicKey)
	case ed25519.PrivateKey:
		return ClassifyPublicKey(k.Public())
	case *ecdh.PrivateKey:
		return ClassifyPublicKey(k.PublicKey())
	}
	return policy.Algo{Name: "private key", Status: policy.Unknown}
}

func detectPEM(p string, data []byte) []Hit {
	var hits []Hit
	type certInfo struct {
		algo policy.Algo
		line int
		ev   map[string]string
		info bool
	}
	var certs []certInfo
	rest := data
	consumed := 0
	for i := 0; i < 1000; i++ {
		idx := bytes.Index(rest, []byte("-----BEGIN "))
		if idx < 0 {
			break
		}
		line := lineOf(data, consumed+idx)
		block, after := pem.Decode(rest[idx:])
		if block == nil {
			consumed += idx + 11
			rest = rest[idx+11:]
			continue
		}
		consumed += len(rest) - len(after)
		rest = after
		encrypted := strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED")
		switch block.Type {
		case "CERTIFICATE":
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				continue
			}
			sum := sha256.Sum256(block.Bytes)
			ev := map[string]string{
				"subject":   c.Subject.String(),
				"not_after": c.NotAfter.Format("2006-01-02"),
				"sha256":    hex.EncodeToString(sum[:8]),
				"key":       hex.EncodeToString(sum[:]),
			}
			if c.IsCA {
				ev["ca"] = "true"
			}
			expired := c.NotAfter.Before(Now())
			if expired {
				ev["expired"] = "true"
			}
			certs = append(certs, certInfo{ClassifyPublicKey(c.PublicKey), line, ev, expired})
		case "PUBLIC KEY":
			k, err := x509.ParsePKIXPublicKey(block.Bytes)
			if err != nil {
				continue
			}
			a := ClassifyPublicKey(k)
			title := "PEM public key uses " + a.Name
			if b := base(p); strings.Contains(b, "cosign") {
				title = "cosign signing key uses " + a.Name
			}
			sum := sha256.Sum256(block.Bytes)
			hits = append(hits, Hit{Rule: "x509-classical", Class: finding.ClassSigning, Kind: KindSigning, Title: title, Algorithm: a, Line: line,
				Evidence: map[string]string{"key": hex.EncodeToString(sum[:])}})
		case "RSA PUBLIC KEY":
			k, err := x509.ParsePKCS1PublicKey(block.Bytes)
			if err != nil {
				continue
			}
			a := ClassifyPublicKey(k)
			hits = append(hits, Hit{Rule: "x509-classical", Class: finding.ClassSigning, Kind: KindSigning, Title: "PEM public key uses " + a.Name, Algorithm: a, Line: line})
		case "RSA PRIVATE KEY", "EC PRIVATE KEY", "PRIVATE KEY", "DSA PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "OPENSSH PRIVATE KEY":
			a := policy.Algo{Name: strings.ToLower(block.Type), Status: policy.Unknown}
			if !encrypted {
				switch block.Type {
				case "RSA PRIVATE KEY":
					if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
						a = classifyPrivateKey(k)
					}
				case "EC PRIVATE KEY":
					if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
						a = classifyPrivateKey(k)
					}
				case "PRIVATE KEY":
					if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
						a = classifyPrivateKey(k)
					}
				case "DSA PRIVATE KEY":
					a = policy.Lookup("dsa")
				case "OPENSSH PRIVATE KEY":
					var enc bool
					a, enc = parseOpenSSHPrivate(block.Bytes)
					encrypted = encrypted || enc
				}
			}
			if block.Type == "ENCRYPTED PRIVATE KEY" {
				encrypted = true
			}
			ev := map[string]string{"type": block.Type}
			title := "Private key committed (" + a.Name + ")"
			if encrypted {
				ev["passphrase_protected"] = "true"
				title = "Passphrase-protected private key committed (" + a.Name + ")"
			}
			hits = append(hits, Hit{Rule: "private-key-committed", Class: finding.ClassCredential, Kind: KindPrivateKey, Title: title, Algorithm: a, Line: line, Evidence: ev})
		}
	}
	// Large bundles are usually third-party trust stores: summarize them.
	if len(certs) > 10 {
		var algos []policy.Algo
		weak := 0
		for _, c := range certs {
			algos = append(algos, c.algo)
			if c.algo.Weak() {
				weak++
			}
		}
		if weak > 0 {
			hits = append(hits, Hit{
				Rule: "x509-classical", Class: finding.ClassSigning, Kind: KindSigning,
				Title:     fmt.Sprintf("Certificate bundle: %d of %d certificates use vulnerable or legacy keys", weak, len(certs)),
				Algorithm: policy.Worst(algos...), Line: certs[0].line,
				Evidence: map[string]string{"certificates": fmt.Sprint(len(certs)), "weak": fmt.Sprint(weak), "bundle": "true"},
			})
		}
		return markBundleInfo(hits)
	}
	for _, c := range certs {
		title := "Certificate uses " + c.algo.Name + " (" + c.ev["subject"] + ")"
		h := Hit{Rule: "x509-classical", Class: finding.ClassSigning, Kind: KindSigning, Title: title, Algorithm: c.algo, Line: c.line, Evidence: c.ev}
		if c.info {
			h.Evidence["informational"] = "expired"
		}
		hits = append(hits, h)
	}
	return hits
}

func markBundleInfo(hits []Hit) []Hit {
	for i := range hits {
		if hits[i].Evidence["bundle"] == "true" {
			hits[i].Evidence["informational"] = "trust-store bundle"
		}
	}
	return hits
}
