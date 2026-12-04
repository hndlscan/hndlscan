// Package policy maps cryptographic algorithms to a migration status.
//
// The table is data, not detection logic, so it can be tightened quickly if
// the public understanding of the December 2026 disclosures changes.
package policy

import (
	"fmt"
	"strings"
)

// Version identifies the policy table. It is printed in every report so that
// results can be reproduced and compared after policy updates.
const Version = "2026-12-02-nsa-pqc"

// Sources are the public documents the policy is based on.
var Sources = []string{
	"NSA advisory 'Immediate Actions to Push Toward Post-Quantum' (2026-12-02): https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF",
	"ONCD/NSA/CISA joint statement (2026-12-02): https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities",
	"NIST IR 8547 final (2026-10-27): RSA and ECC deprecated after 2030, disallowed after 2035",
}

// Status is the migration status of an algorithm under this policy.
type Status string

const (
	// Vulnerable: elliptic curves the NSA advisory excludes from its approved
	// list (anything other than P-384/P-521), including P-256 and Curve25519.
	Vulnerable Status = "vulnerable"
	// Legacy: classical algorithms below the advisory's interim floor
	// (for example RSA-2048, finite-field DH).
	Legacy Status = "legacy"
	// Interim: classical algorithms the advisory accepts as stopgaps
	// (RSA >= 3072, P-384, P-521). Still quantum-vulnerable long term.
	Interim Status = "interim"
	// PostQuantum: ML-KEM / ML-DSA / SLH-DSA / LMS / XMSS, or hybrids that
	// include one of them.
	PostQuantum Status = "post-quantum"
	// Symmetric: symmetric or password-based protection; not affected by the
	// public-key concerns this tool tracks.
	Symmetric Status = "symmetric"
	Unknown   Status = "unknown"
)

// Algo is a classified algorithm.
type Algo struct {
	Name   string `json:"name"`
	Status Status `json:"status"`
	Note   string `json:"note,omitempty"`
}

func (a Algo) String() string { return fmt.Sprintf("%s (%s)", a.Name, a.Status) }

// Weak reports whether the algorithm should be migrated now.
func (a Algo) Weak() bool { return a.Status == Vulnerable || a.Status == Legacy }

const noteECC256 = "256-bit-class elliptic curve; excluded from the NSA 2026-12-02 approved list (only P-384/P-521 remain)"

var table = map[string]Algo{
	// Elliptic curves and ECC-based schemes.
	"x25519":          {"X25519", Vulnerable, noteECC256},
	"curve25519":      {"Curve25519", Vulnerable, noteECC256},
	"ed25519":         {"Ed25519", Vulnerable, noteECC256},
	"p-256":           {"P-256", Vulnerable, noteECC256},
	"secp256k1":       {"secp256k1", Vulnerable, noteECC256 + " (not named explicitly, excluded by omission)"},
	"brainpoolp256r1": {"brainpoolP256r1", Vulnerable, noteECC256},
	"x448":            {"X448", Interim, "not on the NSA approved list; not 256-bit; treat as interim"},
	"ed448":           {"Ed448", Interim, "not on the NSA approved list; not 256-bit; treat as interim"},
	"p-384":           {"P-384", Interim, "interim floor per NSA advisory; quantum-vulnerable"},
	"p-521":           {"P-521", Interim, "interim; quantum-vulnerable"},
	"brainpoolp384r1": {"brainpoolP384r1", Interim, "not on the NSA approved list; treat as interim"},
	"brainpoolp512r1": {"brainpoolP512r1", Interim, "not on the NSA approved list; treat as interim"},

	// Post-quantum and hybrids.
	"mlkem768x25519":     {"ML-KEM-768+X25519 (hybrid)", PostQuantum, ""},
	"x25519mlkem768":     {"X25519MLKEM768 (hybrid)", PostQuantum, ""},
	"secp256r1mlkem768":  {"SecP256r1MLKEM768 (hybrid)", PostQuantum, ""},
	"secp384r1mlkem1024": {"SecP384r1MLKEM1024 (hybrid)", PostQuantum, ""},
	"mlkem512":           {"ML-KEM-512", PostQuantum, "lowest ML-KEM level; prefer 768/1024"},
	"mlkem768":           {"ML-KEM-768", PostQuantum, ""},
	"mlkem1024":          {"ML-KEM-1024", PostQuantum, ""},
	"ml-dsa-44":          {"ML-DSA-44", PostQuantum, ""},
	"ml-dsa-65":          {"ML-DSA-65", PostQuantum, ""},
	"ml-dsa-87":          {"ML-DSA-87", PostQuantum, ""},
	"sntrup761x25519":    {"sntrup761+X25519 (hybrid)", PostQuantum, "PQ hybrid, but not a NIST standard; prefer mlkem768x25519"},

	// Symmetric / password based.
	"scrypt":  {"scrypt (passphrase)", Symmetric, "passphrase-based; strength depends on the passphrase"},
	"aws-kms": {"AWS KMS", Symmetric, "symmetric key held by the cloud provider"},
	"gcp-kms": {"GCP KMS", Symmetric, "symmetric key held by the cloud provider"},
	"azure-kv": {"Azure Key Vault", Unknown,
		"depends on the vault key type (RSA or EC); check the key"},
	"hc-vault": {"HashiCorp Vault Transit", Unknown, "depends on the transit key type"},

	// Finite-field.
	"dsa":     {"DSA", Legacy, "finite-field DSA; deprecated"},
	"elgamal": {"ElGamal", Legacy, "finite-field; deprecated"},
	"dh":      {"finite-field DH", Legacy, "deprecated groups"},
}

// Lookup classifies a normalized algorithm name.
func Lookup(name string) Algo {
	if strings.TrimSpace(name) == "" {
		return Algo{Name: "unknown", Status: Unknown}
	}
	key := strings.ToLower(strings.TrimSpace(name))
	key = strings.NewReplacer("_", "-", " ", "").Replace(key)
	switch key {
	case "prime256v1", "secp256r1", "nistp256", "p256":
		key = "p-256"
	case "secp384r1", "nistp384", "p384":
		key = "p-384"
	case "secp521r1", "nistp521", "p521":
		key = "p-521"
	}
	if a, ok := table[key]; ok {
		return a
	}
	return Algo{Name: name, Status: Unknown}
}

// RSA classifies an RSA key by modulus size in bits.
func RSA(bits int) Algo {
	name := fmt.Sprintf("RSA-%d", bits)
	switch {
	case bits <= 0:
		return Algo{"RSA (size unknown)", Unknown, "check the key size: RSA >= 3072 is interim, below is legacy"}
	case bits < 3000:
		return Algo{name, Legacy, "below the RSA-3072 interim floor; NIST deprecates after 2030"}
	default:
		return Algo{name, Interim, "interim per NSA advisory; quantum-vulnerable"}
	}
}

// RoundRSABits rounds an observed RSA modulus/ciphertext size to the nearest
// common key size.
func RoundRSABits(bits int) int {
	for _, s := range []int{1024, 2048, 3072, 4096, 8192} {
		if bits <= s && bits > s-64 {
			return s
		}
	}
	return bits
}

// TLSGroup classifies an IANA TLS NamedGroup code point.
func TLSGroup(id uint16) Algo {
	switch id {
	case 23:
		return Lookup("p-256")
	case 24:
		return Lookup("p-384")
	case 25:
		return Lookup("p-521")
	case 29:
		return Lookup("x25519")
	case 30:
		return Lookup("x448")
	case 4587:
		return Lookup("secp256r1mlkem768")
	case 4588:
		return Lookup("x25519mlkem768")
	case 4589:
		return Lookup("secp384r1mlkem1024")
	case 512:
		return Lookup("mlkem512")
	case 513:
		return Lookup("mlkem768")
	case 514:
		return Lookup("mlkem1024")
	case 0:
		return Algo{"RSA key transport or unknown", Legacy, "no ephemeral key exchange reported (TLS 1.2 RSA key exchange or unknown)"}
	}
	if id >= 256 && id <= 260 {
		return Algo{fmt.Sprintf("ffdhe group 0x%04x", id), Legacy, "finite-field DH"}
	}
	return Algo{fmt.Sprintf("group 0x%04x", id), Unknown, ""}
}

// SSHKex classifies an SSH key-exchange method name.
func SSHKex(name string) Algo {
	if strings.TrimSpace(name) == "" {
		return Algo{Name: "unknown", Status: Unknown}
	}
	n := strings.ToLower(name)
	switch {
	case strings.HasPrefix(n, "mlkem768x25519"):
		return Lookup("mlkem768x25519")
	case strings.HasPrefix(n, "mlkem768nistp256"), strings.HasPrefix(n, "mlkem1024nistp384"):
		return Algo{name, PostQuantum, ""}
	case strings.HasPrefix(n, "sntrup761x25519"):
		return Lookup("sntrup761x25519")
	case strings.HasPrefix(n, "curve25519"):
		return Algo{name, Vulnerable, noteECC256}
	case n == "ecdh-sha2-nistp256":
		return Algo{name, Vulnerable, noteECC256}
	case n == "ecdh-sha2-nistp384" || n == "ecdh-sha2-nistp521":
		return Algo{name, Interim, "interim; quantum-vulnerable"}
	case strings.HasPrefix(n, "diffie-hellman"):
		return Algo{name, Legacy, "finite-field DH"}
	case strings.HasPrefix(n, "ext-info") || strings.HasPrefix(n, "kex-strict") || strings.HasPrefix(n, "kex-guess"):
		return Algo{name, Unknown, "extension marker"}
	}
	return Algo{name, Unknown, ""}
}

// SSHKeyType classifies an SSH public key or host key algorithm name.
// rsaBits may be 0 if unknown.
func SSHKeyType(name string, rsaBits int) Algo {
	if strings.TrimSpace(name) == "" {
		return Algo{Name: "unknown", Status: Unknown}
	}
	n := strings.ToLower(name)
	switch {
	case strings.Contains(n, "mldsa") || strings.Contains(n, "ml-dsa"):
		return Algo{name, PostQuantum, "hybrid or pure ML-DSA SSH key"}
	case strings.Contains(n, "ed25519"):
		a := Lookup("ed25519")
		a.Name = name
		return a
	case strings.Contains(n, "nistp256"):
		a := Lookup("p-256")
		a.Name = name
		return a
	case strings.Contains(n, "nistp384"):
		a := Lookup("p-384")
		a.Name = name
		return a
	case strings.Contains(n, "nistp521"):
		a := Lookup("p-521")
		a.Name = name
		return a
	case strings.Contains(n, "ed448"):
		a := Lookup("ed448")
		a.Name = name
		return a
	case strings.HasPrefix(n, "ssh-rsa") || strings.HasPrefix(n, "rsa-sha2"):
		a := RSA(rsaBits)
		if rsaBits > 0 {
			a.Name = fmt.Sprintf("%s (%d-bit)", name, rsaBits)
		} else {
			a.Name = name
		}
		return a
	case n == "ssh-dss":
		return Lookup("dsa")
	}
	return Algo{name, Unknown, ""}
}

// JOSE classifies a JOSE (JWK/JWS/JWE) algorithm, given kty/crv/alg and the
// RSA modulus size if known.
func JOSE(kty, crv, alg string, rsaBits int) Algo {
	switch strings.ToUpper(kty) {
	case "EC":
		return withName(Lookup(crv), "EC "+crv)
	case "OKP":
		return withName(Lookup(crv), "OKP "+crv)
	case "RSA":
		return RSA(rsaBits)
	case "AKP", "ML-DSA":
		return Algo{"AKP " + alg, PostQuantum, ""}
	}
	switch strings.ToUpper(alg) {
	case "ES256", "ES256K", "EDDSA", "ED25519":
		return Algo{alg, Vulnerable, noteECC256}
	case "ES384", "ES512":
		return Algo{alg, Interim, "interim; quantum-vulnerable"}
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512":
		return RSA(rsaBits)
	case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		return Algo{alg, PostQuantum, ""}
	}
	name := strings.TrimSpace(kty + " " + crv + " " + alg)
	if name == "" {
		name = "JOSE (unspecified)"
	}
	return Algo{name, Unknown, ""}
}

func withName(a Algo, name string) Algo {
	if a.Status != Unknown {
		a.Name = name
	}
	return a
}

var severity = map[Status]int{Vulnerable: 5, Legacy: 4, Unknown: 3, Interim: 2, Symmetric: 1, PostQuantum: 0}

// Severity ranks statuses: higher is worse.
func Severity(s Status) int { return severity[s] }

// Worst returns the most severe algorithm in the list. With an empty list it
// returns an Unknown algorithm.
func Worst(algos ...Algo) Algo {
	if len(algos) == 0 {
		return Algo{Name: "unknown", Status: Unknown}
	}
	w := algos[0]
	for _, a := range algos[1:] {
		if severity[a.Status] > severity[w.Status] {
			w = a
		}
	}
	return w
}

// Table returns the static policy table, for display.
func Table() map[string]Algo {
	out := make(map[string]Algo, len(table))
	for k, v := range table {
		out[k] = v
	}
	return out
}
