// Package rules is the catalog of finding types, used by `explain`, SARIF
// output and the README.
package rules

import "sort"

// Rule documents one finding type.
type Rule struct {
	ID          string
	Title       string
	Class       string
	Why         string
	Remediation []string
}

var catalog = map[string]Rule{
	"sops-age-x25519": {
		ID:    "sops-age-x25519",
		Title: "SOPS file encrypted to a classical (X25519) age recipient",
		Class: "A",
		Why: "SOPS encrypts each file's data key to every listed recipient. If any recipient is a classical " +
			"age X25519 key (age1...), anyone holding the ciphertext can recover every value once X25519 " +
			"falls, regardless of other recipients such as KMS. Ciphertext committed to git is in every clone, " +
			"fork and CI cache, so re-encrypting does not remove the exposure.",
		Remediation: []string{
			"Rotate every listed secret at its provider (the secret value itself, not just the file).",
			"Generate a post-quantum age identity: age-keygen -pq (age >= v1.3) and use the age1pq1... recipient.",
			"Update .sops.yaml creation rules, then run: sops updatekeys <file>, removing the age1... recipient.",
			"Do not rely on rewriting git history: existing clones and forks keep the old ciphertext.",
		},
	},
	"sops-pgp-recipient": {
		ID:    "sops-pgp-recipient",
		Title: "SOPS file encrypted to a PGP recipient on a classical algorithm",
		Class: "A",
		Why: "hndlscan reads the algorithm from the PGP-wrapped data key stored in the file (no decryption). " +
			"Curve25519 (cv25519) and NIST P-256 ECDH are vulnerable under the current policy; RSA below 3072 is legacy. " +
			"Any one classical recipient is enough to decrypt every value. If the algorithm cannot be read, the finding says \"not verified\".",
		Remediation: []string{
			"Rotate every listed secret at its provider.",
			"Replace the PGP recipient with an age1pq1... recipient (age >= v1.3) in .sops.yaml and run sops updatekeys.",
			"If the algorithm was not verified, check it: gpg --list-keys --with-subkey-fingerprints <fingerprint>.",
		},
	},
	"sops-config-classical": {
		ID:    "sops-config-classical",
		Title: ".sops.yaml creates new files for classical age recipients",
		Class: "A",
		Why:   "New secrets encrypted with these rules will be exposed in the same way as existing ones.",
		Remediation: []string{
			"Replace age1... recipients with age1pq1... recipients (age-keygen -pq, age >= v1.3).",
			"Re-encrypt existing files with sops updatekeys, then rotate the secrets they contain.",
		},
	},
	"age-file-classical": {
		ID:    "age-file-classical",
		Title: "age-encrypted file with a classical recipient stanza",
		Class: "A",
		Why: "The file's key is wrapped to an X25519 (or ssh-ed25519, which uses X25519) recipient. " +
			"Whoever holds the ciphertext can decrypt it once that key exchange is broken.",
		Remediation: []string{
			"Rotate any secrets contained in the file.",
			"Re-encrypt to age1pq1... recipients (age >= v1.3); do not mix classical and PQ recipients.",
		},
	},
	"pgp-message-classical": {
		ID:    "pgp-message-classical",
		Title: "OpenPGP-encrypted data with a classical public-key session key",
		Class: "A",
		Why: "The OpenPGP message's session key is encrypted with ECDH or RSA. The curve or key size is read " +
			"from the packet. 256-bit curves are vulnerable under the current policy; RSA is legacy/interim.",
		Remediation: []string{
			"Rotate any secrets contained in the message.",
			"Re-encrypt with a post-quantum capable tool (for example age >= v1.3 with age1pq1... recipients).",
		},
	},
	"pgp-key-classical": {
		ID:    "pgp-key-classical",
		Title: "OpenPGP public key with a classical encryption or signing algorithm",
		Class: "C",
		Why:   "Data encrypted to this key in future, and signatures made by it, rely on a vulnerable or legacy algorithm.",
		Remediation: []string{
			"Plan replacement of the key. For encryption use cases prefer age1pq1... recipients.",
		},
	},
	"jwe-ecdh-classical": {
		ID:    "jwe-ecdh-classical",
		Title: "JWE token encrypted with ECDH-ES over a vulnerable curve",
		Class: "A",
		Why:   "The JWE content key is derived with ECDH over the curve in the header's ephemeral key.",
		Remediation: []string{
			"Treat the token's payload as exposed; rotate any credentials it carries.",
			"Stop committing encrypted tokens; move the issuer to a post-quantum KEM when supported.",
		},
	},
	"wireguard-no-psk": {
		ID:    "wireguard-no-psk",
		Title: "WireGuard peer without a pre-shared key",
		Class: "T",
		Why: "WireGuard's handshake uses Curve25519. A PresharedKey mixes a symmetric secret into the handshake " +
			"and is WireGuard's documented post-quantum mitigation. Without it, recorded tunnel traffic may be decryptable later.",
		Remediation: []string{
			"Add PresharedKey (wg genpsk) to every peer, distributed out of band.",
			"Rotate credentials that crossed the tunnel if the traffic was sensitive.",
		},
	},
	"private-key-committed": {
		ID:    "private-key-committed",
		Title: "Private key committed to the repository",
		Class: "B",
		Why:   "A private key in a repository is exposed in plaintext to everyone with read access, independent of any cryptographic break.",
		Remediation: []string{
			"Revoke and replace the key now. Use a post-quantum or interim algorithm for the replacement.",
			"Move the replacement into a secret manager.",
		},
	},
	"ssh-key-classical": {
		ID:    "ssh-key-classical",
		Title: "SSH key on a vulnerable or legacy algorithm",
		Class: "C",
		Why:   "Authentication with this key relies on Ed25519/ECDSA P-256 (vulnerable) or RSA < 3072 (legacy).",
		Remediation: []string{
			"Upgrade to OpenSSH >= 10.6 and generate a hybrid ML-DSA key (ssh-mldsa44-ed25519); if unavailable use RSA-3072 or ECDSA P-384.",
			"Replace the key in authorized_keys, deploy keys and CI, then remove the old key.",
		},
	},
	"x509-classical": {
		ID:    "x509-classical",
		Title: "Certificate or public key on a vulnerable or legacy algorithm",
		Class: "C",
		Why:   "Signatures from this key (TLS, code signing, JWT, cosign) could be forged if the algorithm is broken.",
		Remediation: []string{
			"Reissue with ML-DSA where supported, otherwise RSA-3072 or P-384 as an interim root/leaf.",
			"For cosign/sigstore keys, rotate the signing key and re-sign artifacts.",
		},
	},
	"jwks-classical": {
		ID:    "jwks-classical",
		Title: "JWK/JWKS key on a vulnerable or legacy algorithm",
		Class: "C",
		Why:   "Tokens signed with ES256/EdDSA keys could be forged; JWE keys with use=enc expose encrypted payloads.",
		Remediation: []string{
			"Add a replacement key (ML-DSA when your stack supports it, otherwise ES384/RS3072+) to the JWKS, switch issuers, then remove the old key.",
		},
	},
	"tls-endpoint-classical": {
		ID:    "tls-endpoint-classical",
		Title: "TLS endpoint negotiated a classical key exchange",
		Class: "T",
		Why: "Traffic to this endpoint, including API keys, tokens and passwords sent in requests, can be recorded " +
			"today and decrypted later if the key exchange is broken.",
		Remediation: []string{
			"Enable hybrid post-quantum key exchange (X25519MLKEM768) on the server or load balancer, with TLS 1.3.",
			"Rotate long-lived credentials that were sent to this endpoint before the change.",
		},
	},
	"tls-endpoint-pq": {
		ID:          "tls-endpoint-pq",
		Title:       "TLS endpoint negotiates post-quantum key exchange",
		Class:       "T",
		Why:         "Informational. New traffic is protected; credentials sent before the change may still be exposed.",
		Remediation: []string{"Record the date this endpoint became post-quantum; use it as the cutover date for credential rotation."},
	},
	"tls-cert-classical": {
		ID:          "tls-cert-classical",
		Title:       "TLS server certificate on a vulnerable or legacy algorithm",
		Class:       "C",
		Why:         "Server authentication could be forged if the certificate's algorithm is broken.",
		Remediation: []string{"Reissue the certificate with an ML-DSA, RSA-3072 or P-384 key as your CA allows."},
	},
	"ssh-endpoint-classical": {
		ID:    "ssh-endpoint-classical",
		Title: "SSH server offers no post-quantum key exchange",
		Class: "T",
		Why:   "SSH sessions (including credentials and data transferred over them) can be recorded and decrypted later.",
		Remediation: []string{
			"Upgrade the server to OpenSSH >= 10.0 (mlkem768x25519-sha256 is the default there).",
		},
	},
	"ssh-endpoint-pq": {
		ID:          "ssh-endpoint-pq",
		Title:       "SSH server offers post-quantum key exchange",
		Class:       "T",
		Why:         "Informational. Clients that support it (OpenSSH >= 9.0 for sntrup761x25519, >= 9.9 for mlkem768x25519) negotiate PQ key exchange.",
		Remediation: []string{"Make sure clients and automation are recent enough to negotiate it; remove classical-only kex where possible."},
	},
	"ssh-hostkey-classical": {
		ID:          "ssh-hostkey-classical",
		Title:       "SSH server host key on a vulnerable or legacy algorithm",
		Class:       "C",
		Why:         "Host authentication could be forged, enabling interception of future sessions.",
		Remediation: []string{"Add a post-quantum or interim host key and update known_hosts in clients."},
	},
	"credential-plaintext": {
		ID:    "credential-plaintext",
		Title: "Credential exposed in plaintext (imported from a secret scanner)",
		Class: "B",
		Why:   "The value is readable by anyone with access to the source. This needs rotation regardless of post-quantum concerns.",
		Remediation: []string{
			"Revoke and reissue the credential at the provider, then remove it from the source.",
		},
	},
	"credential-long-lived": {
		ID:    "credential-long-lived",
		Title: "Long-lived credential issued before a verified post-quantum transport cutover",
		Class: "B",
		Why: "The credential is still valid and has existed while it may have been sent over classical TLS/SSH. " +
			"Recorded traffic could reveal it once that key exchange is broken.",
		Remediation: []string{
			"Rotate the credential after confirming the endpoints it is sent to use post-quantum key exchange (hndlscan probe).",
			"Prefer short-lived, automatically rotated credentials (workload identity, OIDC federation).",
		},
	},
	"github-actions-secret": {
		ID:    "github-actions-secret",
		Title: "GitHub Actions secret older than the rotation cutoff",
		Class: "B",
		Why: "Actions secrets are uploaded encrypted with a libsodium sealed box (X25519) inside TLS. A secret not " +
			"updated since before the cutoff may have been recorded in classical form.",
		Remediation: []string{
			"Rotate the underlying credential at its provider, then update the Actions secret.",
			"Prefer OIDC federation over static cloud credentials in workflows.",
		},
	},
	"github-deploy-key": {
		ID:          "github-deploy-key",
		Title:       "GitHub deploy key on a vulnerable or legacy algorithm",
		Class:       "C",
		Why:         "Deploy keys authenticate automation to repositories.",
		Remediation: []string{"Replace with a hybrid ML-DSA SSH key once GitHub supports it, otherwise RSA-3072+; prefer GitHub Apps with short-lived tokens."},
	},
}

// Get returns the rule and whether it exists.
func Get(id string) (Rule, bool) {
	r, ok := catalog[id]
	return r, ok
}

// All returns every rule sorted by ID.
func All() []Rule {
	out := make([]Rule, 0, len(catalog))
	for _, r := range catalog {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
