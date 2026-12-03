package detect

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/shivankur-code/hndlscan/internal/policy"
)

const x25519Recipient = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
const pqRecipient = "age1pq1qvzmh9k3wgc6dnxluq7e8qcw8nu8h5yrwy8rge6dc4m6v0glkxyswq6t7a"

func hitsFor(t *testing.T, path, content string) []Hit {
	t.Helper()
	return Run(path, []byte(content))
}

func requireRule(t *testing.T, hits []Hit, rule string) Hit {
	t.Helper()
	for _, h := range hits {
		if h.Rule == rule {
			return h
		}
	}
	t.Fatalf("expected rule %s, got %+v", rule, hits)
	return Hit{}
}

func TestClassifyAgeRecipient(t *testing.T) {
	cases := map[string]policy.Status{
		x25519Recipient:            policy.Vulnerable,
		pqRecipient:                policy.PostQuantum,
		"age1tag1qqqqqqqqqqqqqqqq": policy.Vulnerable,
		"age1tagpq1qqqqqqqqqqqqqq": policy.PostQuantum,
		"age1yubikey1qqqqqqqqqqqq": policy.Vulnerable,
		"age1somethingnew1qqqqqqq": policy.Unknown,
		"not-a-recipient":          policy.Unknown,
	}
	for r, want := range cases {
		if got := ClassifyAgeRecipient(r).Status; got != want {
			t.Errorf("%s: got %s want %s", r, got, want)
		}
	}
}

const sopsMixed = `db:
    password: ENC[AES256_GCM,data:abc=,iv:x=,tag:y=,type:str]
    host: ENC[AES256_GCM,data:abc=,iv:x=,tag:y=,type:str]
api_key: ENC[AES256_GCM,data:abc=,iv:x=,tag:y=,type:str]
items:
    - ENC[AES256_GCM,data:abc=,iv:x=,tag:y=,type:str]
sops:
    kms:
        - arn: arn:aws:kms:us-east-1:111122223333:key/abcd
          enc: AQICAHg
    age:
        - recipient: ` + x25519Recipient + `
          enc: |
            -----BEGIN AGE ENCRYPTED FILE-----
            YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSBhYmMKZGVmCi0tLSBnaGkK
            -----END AGE ENCRYPTED FILE-----
    lastmodified: "2024-03-11T10:00:00Z"
    mac: ENC[AES256_GCM,data:abc=,iv:x=,tag:y=,type:str]
    version: 3.9.0
`

func TestSOPSMixedRecipientsIsFlagged(t *testing.T) {
	h := requireRule(t, hitsFor(t, "deploy/prod/secrets.enc.yaml", sopsMixed), "sops-age-x25519")
	want := []string{"api_key", "db.host", "db.password", "items[0]"}
	got := append([]string{}, h.Secrets...)
	if strings.Join(sorted(got), ",") != strings.Join(want, ",") {
		t.Fatalf("secrets: got %v want %v", got, want)
	}
	if h.Algorithm.Status != policy.Vulnerable || h.Kind != KindCiphertext {
		t.Fatalf("unexpected hit %+v", h)
	}
	if !strings.Contains(h.Evidence["other_recipients"], "kms") {
		t.Fatalf("other recipients not recorded: %v", h.Evidence)
	}
	// The armored age blob inside the SOPS file must not be double-reported.
	for _, x := range hitsFor(t, "deploy/prod/secrets.enc.yaml", sopsMixed) {
		if x.Rule == "age-file-classical" {
			t.Fatal("age blob inside SOPS file reported separately")
		}
	}
}

func sorted(s []string) []string {
	for i := range s {
		for j := i + 1; j < len(s); j++ {
			if s[j] < s[i] {
				s[i], s[j] = s[j], s[i]
			}
		}
	}
	return s
}

func TestSOPSPostQuantumOnlyIsClean(t *testing.T) {
	c := strings.Replace(sopsMixed, x25519Recipient, pqRecipient, 1)
	if hs := hitsFor(t, "secrets.yaml", c); len(hs) != 0 {
		t.Fatalf("expected no hits, got %+v", hs)
	}
}

func TestSOPSJSONAndDotenv(t *testing.T) {
	js := `{"token":"ENC[AES256_GCM,data:a,iv:b,tag:c,type:str]","sops":{"age":[{"recipient":"` + x25519Recipient + `","enc":"x"}],"mac":"m"}}`
	h := requireRule(t, hitsFor(t, "s.json", js), "sops-age-x25519")
	if len(h.Secrets) != 1 || h.Secrets[0] != "token" {
		t.Fatalf("json secrets: %v", h.Secrets)
	}
	env := "DB_PASSWORD=ENC[AES256_GCM,data:a,iv:b,tag:c,type:str]\nSTRIPE_KEY=ENC[AES256_GCM,data:a,iv:b,tag:c,type:str]\n" +
		"sops_age__list_0__map_recipient=" + x25519Recipient + "\nsops_mac=ENC[AES256_GCM,data:a]\nsops_version=3.9.0\n"
	h = requireRule(t, hitsFor(t, ".env.enc", env), "sops-age-x25519")
	if strings.Join(sorted(h.Secrets), ",") != "DB_PASSWORD,STRIPE_KEY" {
		t.Fatalf("dotenv secrets: %v", h.Secrets)
	}
}

func TestSOPSPGPOnlyIsUnverified(t *testing.T) {
	y := "a: ENC[AES256_GCM,data:a,iv:b,tag:c,type:str]\nsops:\n    pgp:\n        - fp: FBC7B9E2A4F9289AC0C1D4843D16CEE4A27381B4\n          enc: x\n    mac: m\n"
	h := requireRule(t, hitsFor(t, "x.yaml", y), "sops-pgp-recipient")
	if h.Algorithm.Status != policy.Unknown {
		t.Fatalf("pgp should be unknown, got %s", h.Algorithm.Status)
	}
}

func TestSOPSPGPAlgorithmFromEncField(t *testing.T) {
	body := []byte{3, 1, 2, 3, 4, 5, 6, 7, 8, 18, 0x01, 0x07, 0x40}
	body = append(body, make([]byte, 32)...)
	body = append(body, 48)
	body = append(body, make([]byte, 48)...)
	arm := "-----BEGIN PGP MESSAGE-----\n\n" + base64.StdEncoding.EncodeToString(pgpPkt(1, body)) + "\n=abcd\n-----END PGP MESSAGE-----\n"
	var ind strings.Builder
	for _, l := range strings.Split(strings.TrimSpace(arm), "\n") {
		ind.WriteString("            " + l + "\n")
	}
	y := "token: ENC[AES256_GCM,data:a,iv:b,tag:c,type:str]\nsops:\n    pgp:\n        - created_at: \"2024-01-01T00:00:00Z\"\n          enc: |\n" + ind.String() + "          fp: FBC7B9E2A4F9289AC0C1D4843D16CEE4A27381B4\n    mac: m\n"
	hs := hitsFor(t, "secrets.yaml", y)
	if len(hs) != 1 {
		t.Fatalf("want exactly one hit (no duplicate PGP message hit), got %+v", hs)
	}
	h := hs[0]
	if h.Rule != "sops-pgp-recipient" || h.Algorithm.Status != policy.Vulnerable || !strings.Contains(h.Algorithm.Name, "Curve25519") || h.Secrets[0] != "token" {
		t.Fatalf("pgp recipient algorithm not resolved: %+v", h)
	}
}

func TestSOPSConfig(t *testing.T) {
	cfg := "creation_rules:\n  - path_regex: prod/.*\n    age: " + x25519Recipient + "," + pqRecipient + "\n  - path_regex: dev/.*\n    age: " + pqRecipient + "\n  - key_groups:\n      - age:\n          - " + x25519Recipient + "\n"
	var n int
	for _, h := range hitsFor(t, ".sops.yaml", cfg) {
		if h.Rule == "sops-config-classical" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("expected 2 classical creation rules, got %d", n)
	}
}

func TestAgeFiles(t *testing.T) {
	classic := "age-encryption.org/v1\n-> X25519 abc\ndef\n-> foo-grease x\n--- ghi\nBINARY"
	requireRule(t, hitsFor(t, "secret.age", classic), "age-file-classical")
	pq := "age-encryption.org/v1\n-> mlkem768x25519 abc\ndef\n-> foo-grease x\n--- ghi\n"
	if hs := hitsFor(t, "secret.age", pq); len(hs) != 0 {
		t.Fatalf("pq age file flagged: %+v", hs)
	}
	armored := "-----BEGIN AGE ENCRYPTED FILE-----\n" + base64.StdEncoding.EncodeToString([]byte("age-encryption.org/v1\n-> ssh-ed25519 Zm9v abc\ndef\n--- x\n")) + "\n-----END AGE ENCRYPTED FILE-----\n"
	h := requireRule(t, hitsFor(t, "secret.age.asc", armored), "age-file-classical")
	if h.Algorithm.Status != policy.Vulnerable {
		t.Fatalf("ssh-ed25519 stanza should be vulnerable: %+v", h)
	}
}

// pgpPacket builds a new-format packet.
func pgpPkt(tag byte, body []byte) []byte {
	return append([]byte{0xC0 | tag, byte(len(body))}, body...)
}

func TestPGPMessageCurves(t *testing.T) {
	// v3 PKESK, ECDH with a native Curve25519 point (0x40 || 32 bytes = 263 bits).
	body := []byte{3, 1, 2, 3, 4, 5, 6, 7, 8, 18, 0x01, 0x07, 0x40}
	body = append(body, make([]byte, 32)...)
	body = append(body, 48)
	body = append(body, make([]byte, 48)...)
	msg := append(pgpPkt(1, body), pgpPkt(18, []byte{1, 2, 3})...)
	h := requireRule(t, Run("x.gpg", msg), "pgp-message-classical")
	if !strings.Contains(h.Algorithm.Name, "Curve25519") || h.Algorithm.Status != policy.Vulnerable {
		t.Fatalf("got %+v", h.Algorithm)
	}
	arm := "-----BEGIN PGP MESSAGE-----\n\n" + base64.StdEncoding.EncodeToString(msg) + "\n=abcd\n-----END PGP MESSAGE-----\n"
	requireRule(t, hitsFor(t, "notes.txt", arm), "pgp-message-classical")

	// RSA-3072 PKESK is interim: not reported by the detector.
	rsaBody := []byte{3, 1, 2, 3, 4, 5, 6, 7, 8, 1, 0x0C, 0x00}
	rsaBody = append(rsaBody, make([]byte, 384)...)
	rsaBody[12] = 0x80
	long := append([]byte{0xC1, 0xFF, 0, 0, byte(len(rsaBody) >> 8), byte(len(rsaBody))}, rsaBody...)
	if hs := Run("y.gpg", long); len(hs) != 0 {
		t.Fatalf("RSA-3072 message should not be flagged by detector: %+v", hs)
	}
}

func sshStr(b []byte) []byte {
	out := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(out, uint32(len(b)))
	copy(out[4:], b)
	return out
}

func mpint(n *big.Int) []byte {
	b := n.Bytes()
	if len(b) > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return sshStr(b)
}

func TestSSHKeys(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	ed := append(sshStr([]byte("ssh-ed25519")), sshStr(pub)...)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	rb := append(append(sshStr([]byte("ssh-rsa")), mpint(big.NewInt(int64(rk.E)))...), mpint(rk.N)...)
	content := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(ed) + " alice\n" +
		`command="x" ssh-ed25519 ` + base64.StdEncoding.EncodeToString(ed) + " bob\n" +
		"ssh-rsa " + base64.StdEncoding.EncodeToString(rb) + " ci\n"
	hs := hitsFor(t, "infra/authorized_keys", content)
	if len(hs) != 2 {
		t.Fatalf("expected 2 grouped hits, got %+v", hs)
	}
	for _, h := range hs {
		switch {
		case strings.Contains(h.Algorithm.Name, "ed25519"):
			if h.Evidence["count"] != "2" || h.Algorithm.Status != policy.Vulnerable {
				t.Fatalf("ed25519 group wrong: %+v", h)
			}
		case strings.Contains(h.Algorithm.Name, "2048"):
			if h.Algorithm.Status != policy.Legacy {
				t.Fatalf("rsa-2048 should be legacy: %+v", h)
			}
		default:
			t.Fatalf("unexpected hit %+v", h)
		}
	}
	if hs := hitsFor(t, "home/.ssh/known_hosts", content); len(hs) != 0 {
		t.Fatal("known_hosts should be skipped")
	}
}

func selfSigned(t *testing.T) []byte {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "svc.internal"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestPEMCertsKeysAndPrivateKeys(t *testing.T) {
	h := requireRule(t, Run("tls/server.crt", selfSigned(t)), "x509-classical")
	if !strings.Contains(h.Algorithm.Name, "P-256") || h.Algorithm.Status != policy.Vulnerable {
		t.Fatalf("got %+v", h.Algorithm)
	}
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pk, _ := x509.MarshalPKIXPublicKey(&ek.PublicKey)
	h = requireRule(t, Run("cosign.pub", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pk})), "x509-classical")
	if !strings.HasPrefix(h.Title, "cosign signing key") {
		t.Fatalf("cosign title: %s", h.Title)
	}
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	p8, _ := x509.MarshalPKCS8PrivateKey(edPriv)
	data := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8})
	h = requireRule(t, Run("deploy/key.pem", data), "private-key-committed")
	if h.Algorithm.Name != "Ed25519" {
		t.Fatalf("private key algo: %+v", h.Algorithm)
	}
	for _, hit := range Run("deploy/key.pem", data) {
		for _, v := range hit.Evidence {
			if strings.Contains(string(data), v) && len(v) > 20 {
				t.Fatal("private key material leaked into evidence")
			}
		}
	}
}

func TestJWKAndJWE(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	n := base64.RawURLEncoding.EncodeToString(rk.N.Bytes())
	jwks := `{"keys":[{"kty":"EC","crv":"P-256","kid":"sig-1","x":"a","y":"b"},{"kty":"RSA","kid":"rsa-1","n":"` + n + `","e":"AQAB"},{"kty":"OKP","crv":"Ed25519","kid":"priv","x":"a","d":"secret"}]}`
	hs := hitsFor(t, "config/jwks.json", jwks)
	var ec, rs, priv bool
	for _, h := range hs {
		switch {
		case h.Rule == "jwks-classical" && strings.Contains(h.Title, "sig-1"):
			ec = h.Algorithm.Status == policy.Vulnerable
		case h.Rule == "jwks-classical" && strings.Contains(h.Title, "rsa-1"):
			rs = h.Algorithm.Name == "RSA-2048"
		case h.Rule == "private-key-committed":
			priv = true
		}
	}
	if !ec || !rs || !priv {
		t.Fatalf("jwks hits wrong: %+v", hs)
	}
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ECDH-ES","enc":"A256GCM","epk":{"kty":"OKP","crv":"X25519","x":"abc"}}`))
	tok := hdr + "..aaaaaaaaaaaa.bbbbbbbbbbbbbbbb.cccccccccccccccc"
	h := requireRule(t, hitsFor(t, "fixtures.txt", "token: "+tok+"\n"), "jwe-ecdh-classical")
	if h.Algorithm.Status != policy.Vulnerable {
		t.Fatalf("jwe algo: %+v", h.Algorithm)
	}
}

func TestWireGuard(t *testing.T) {
	cfg := "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n\n[Peer]\nPublicKey = TrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0=\nPresharedKey = /UwcSPg38hW/D9Y3tcS1FOV0K1wuURMbS0sesJEP5ak=\n"
	hs := hitsFor(t, "wg0.conf", cfg)
	requireRule(t, hs, "private-key-committed")
	h := requireRule(t, hs, "wireguard-no-psk")
	if h.Evidence["peers"] != "2" || h.Evidence["peers_with_psk"] != "1" {
		t.Fatalf("peers: %+v", h.Evidence)
	}
	cfg2 := strings.Replace(cfg, "PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", "PrivateKey = <redacted>", 1)
	for _, h := range hitsFor(t, "wg0.conf", cfg2) {
		if h.Rule == "private-key-committed" {
			t.Fatal("placeholder private key reported")
		}
	}
}

func TestMalformedInputsDoNotPanic(t *testing.T) {
	inputs := []string{
		"sops:\n  age: [\n", "ENC[ sops", "-----BEGIN PGP MESSAGE-----\n\n!!!notbase64\n-----END PGP MESSAGE-----",
		"age-encryption.org/v1\n-> \n", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
		`{"kty": 5}`, "ssh-ed25519 AAAAAAAAAAAAAAAAAAAAAAAA", "[Interface]\nPrivateKey\n", "eyJhbGciOiJ.x.y.z.w",
		string([]byte{0xC1, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}),
	}
	for _, in := range inputs {
		_ = Run("x.gpg", []byte(in))
		_ = Run(".sops.yaml", []byte(in))
	}
}

func TestIsTestPath(t *testing.T) {
	for p, want := range map[string]bool{
		"deploy/prod/secrets.enc.yaml":                         false,
		"config/latest.yaml":                                   false,
		"contest/key.pem":                                      false,
		"pgp/sops_functional_tests_key.asc":                    true,
		"functional-tests/res/a.yaml":                          true,
		"vendor/github.com/x/y/server.key":                     true,
		"internal/testing.go":                                  true,
		"docs/quick_start.md":                                  true,
		"api/test-fixtures/keys/key.pem":                       true,
		"third_party/lib/certs/ca.pem":                         true,
		"services/payments/k8s/overlays/prod/secrets.enc.yaml": false,
	} {
		if got := IsTestPath(p); got != want {
			t.Errorf("%s: got %v want %v", p, got, want)
		}
	}
}

func TestPlainConfigHasNoHits(t *testing.T) {
	y := "server:\n  port: 8080\n  url: https://api.example.com\npassword: hunter2\n"
	if hs := hitsFor(t, "config.yaml", y); len(hs) != 0 {
		t.Fatalf("unexpected hits: %+v", hs)
	}
}
