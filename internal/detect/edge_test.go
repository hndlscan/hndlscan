package detect

import (
	"crypto/ecdh"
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
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/hndlscan/hndlscan/internal/policy"
)

// ---------- shared builders ----------

func newPkt(tag byte, body []byte) []byte {
	n := len(body)
	switch {
	case n < 192:
		return append([]byte{0xC0 | tag, byte(n)}, body...)
	case n < 8384:
		n -= 192
		return append([]byte{0xC0 | tag, byte(n>>8) + 192, byte(n)}, body...)
	default:
		return append([]byte{0xC0 | tag, 0xFF, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}, body...)
	}
}

func oldPkt(tag byte, lenType byte, body []byte) []byte {
	h := 0x80 | tag<<2 | lenType
	n := len(body)
	switch lenType {
	case 0:
		return append([]byte{h, byte(n)}, body...)
	case 1:
		return append([]byte{h, byte(n >> 8), byte(n)}, body...)
	case 2:
		return append([]byte{h, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}, body...)
	}
	return append([]byte{h}, body...) // indeterminate
}

func mpiOf(b []byte) []byte {
	bits := new(big.Int).SetBytes(b).BitLen()
	return append([]byte{byte(bits >> 8), byte(bits)}, b...)
}

func pkeskV3(algo byte, fields []byte) []byte {
	return append([]byte{3, 1, 2, 3, 4, 5, 6, 7, 8, algo}, fields...)
}

func ecdhPoint(n int, first byte) []byte {
	p := make([]byte, n)
	p[0] = first
	for i := 1; i < n; i++ {
		p[i] = 0xAA
	}
	return append(mpiOf(p), 1, 0)
}

func rsaMPI(bits int) []byte {
	b := make([]byte, bits/8)
	b[0] = 0x80
	return mpiOf(b)
}

func armor(kind string, data []byte, headers ...string) string {
	var sb strings.Builder
	sb.WriteString("-----BEGIN PGP " + kind + "-----\r\n")
	for _, h := range headers {
		sb.WriteString(h + "\r\n")
	}
	sb.WriteString("\r\n")
	enc := base64.StdEncoding.EncodeToString(data)
	for len(enc) > 64 {
		sb.WriteString(enc[:64] + "\r\n")
		enc = enc[64:]
	}
	sb.WriteString(enc + "\r\n=AbCd\r\n-----END PGP " + kind + "-----\r\n")
	return sb.String()
}

func onlyRule(t *testing.T, hs []Hit, rule string) Hit {
	t.Helper()
	if len(hs) != 1 || hs[0].Rule != rule {
		t.Fatalf("want exactly one %s hit, got %+v", rule, hs)
	}
	return hs[0]
}

// ---------- age ----------

func TestAgeStanzaTable(t *testing.T) {
	cases := map[string]policy.Status{
		"X25519": policy.Vulnerable, "ssh-ed25519": policy.Vulnerable, "p256tag": policy.Vulnerable, "p256tagv2": policy.Vulnerable,
		"piv-p256": policy.Vulnerable, "tpm-ecc": policy.Vulnerable, "ledger-k256": policy.Vulnerable, "tlock": policy.Vulnerable,
		"mlkem768x25519": policy.PostQuantum, "mlkem768p256tag": policy.PostQuantum, "mlkem768p256tagv2": policy.PostQuantum, "sntrup761x25519": policy.PostQuantum,
		"scrypt": policy.Symmetric, "age-encryption.org/fido2prf": policy.Symmetric, "fido": policy.Symmetric,
		"ssh-rsa": policy.Unknown, "gpg-v1": policy.Unknown, "resign-pkesk-v1": policy.Unknown, "brand-new": policy.Unknown,
	}
	for st, want := range cases {
		if got := ClassifyAgeStanza(st).Status; got != want {
			t.Errorf("%s: got %s want %s", st, got, want)
		}
	}
}

func TestAgeRecipientPlugins(t *testing.T) {
	cases := map[string]policy.Status{
		"age1ledger1qqq": policy.Vulnerable, "age1tlock1qqq": policy.Vulnerable, "age1tpm1qqq": policy.Vulnerable, "age1se1qqq": policy.Vulnerable,
		"age1sntrup761x25519": policy.PostQuantum, // note: last '1' splits "age1sntrup76" | "x25519"?
		"age1fido2prf1qqq":    policy.Symmetric, "age1fido1qqq": policy.Symmetric,
		"AGE1QL3Z7HJY54PW3HYWW5AYYFG7ZQGVC7W3J2ELW8ZMRJ2KG5SFN9AQMCAC8P": policy.Vulnerable,
	}
	for r, want := range cases {
		got := ClassifyAgeRecipient(r).Status
		if r == "age1sntrup761x25519" {
			// Bech32 data never contains '1'; this malformed value must not crash
			// and must not be classified as safe by accident.
			if got == policy.PostQuantum || got == policy.Symmetric {
				t.Errorf("malformed recipient classified as safe: %s", got)
			}
			continue
		}
		if got != want {
			t.Errorf("%s: got %s want %s", r, got, want)
		}
	}
	if ClassifyAgeRecipient("age1sntrup761x255191qqq").Status != policy.PostQuantum {
		t.Error("sntrup761x25519 plugin recipient")
	}
}

func TestAgeFileEdgeCases(t *testing.T) {
	hdr := func(stanzas ...string) string {
		var b strings.Builder
		b.WriteString("age-encryption.org/v1\n")
		for _, s := range stanzas {
			b.WriteString("-> " + s + " arg\nYm9keQ\n")
		}
		b.WriteString("--- mac\n\x00\x01binary-payload")
		return b.String()
	}
	if h := onlyRule(t, Run("f.age", []byte(hdr("ssh-rsa"))), "age-file-classical"); h.Algorithm.Status != policy.Unknown {
		t.Fatalf("ssh-rsa only should be unknown: %+v", h)
	}
	if h := onlyRule(t, Run("f.age", []byte(hdr("mlkem768x25519", "tlock"))), "age-file-classical"); h.Algorithm.Status != policy.Vulnerable {
		t.Fatal("one classical stanza among PQ ones must be flagged")
	}
	for _, clean := range []string{hdr("scrypt"), hdr("x-grease"), hdr("fido"), hdr("unknown-plugin"), "age-encryption.org/v2\n-> X25519 a\n--- m\n", "  \n" + hdr("mlkem768x25519")} {
		if hs := Run("f.age", []byte(clean)); len(hs) != 0 {
			t.Errorf("should be clean: %q -> %+v", clean[:20], hs)
		}
	}
	if hs := Run("f.age", []byte("\n\t"+hdr("X25519"))); len(hs) != 1 {
		t.Fatal("leading whitespace before header")
	}
	if hs := Run("f.age", []byte("-----BEGIN AGE ENCRYPTED FILE-----\n!!!not-base64!!!\n-----END AGE ENCRYPTED FILE-----\n")); len(hs) != 0 {
		t.Fatal("invalid armor must be ignored")
	}
	// age header text that is not at the start of the file (e.g. inside docs) is not an age file.
	if hs := Run("README.txt", []byte("Example:\n"+hdr("X25519"))); len(hs) != 0 {
		t.Fatalf("age header not at file start: %+v", hs)
	}
}

// ---------- SOPS ----------

func pgpEncArmored(t *testing.T, pkesk []byte) string {
	t.Helper()
	return armor("MESSAGE", append(newPkt(1, pkesk), newPkt(18, []byte{1})...))
}

func indent(s, pad string) string {
	var b strings.Builder
	for _, l := range strings.Split(strings.TrimRight(strings.ReplaceAll(s, "\r\n", "\n"), "\n"), "\n") {
		b.WriteString(pad + l + "\n")
	}
	return b.String()
}

func TestSOPSEncodings(t *testing.T) {
	// INI: metadata in a [sops] section, secrets in other sections.
	ini := "[database]\npassword = ENC[AES256_GCM,data:a,type:str]\n[app]\ntoken = ENC[AES256_GCM,data:a,type:str]\n[sops]\nage__list_0__map_recipient = " + x25519Recipient + "\nmac = ENC[AES256_GCM,data:m]\n"
	h := onlyRule(t, Run("cfg.enc.ini", []byte(ini)), "sops-age-x25519")
	if strings.Join(sorted(h.Secrets), ",") != "app.token,database.password" {
		t.Fatalf("ini secrets: %v", h.Secrets)
	}
	// dotenv with export, quotes and comments.
	env := "# comment\nexport API_KEY=\"ENC[AES256_GCM,data:a,type:str]\"\nPLAIN=value\nsops_age__list_0__map_recipient=\"" + x25519Recipient + "\"\nsops_mac=ENC[x]\n"
	h = onlyRule(t, Run(".env", []byte(env)), "sops-age-x25519")
	if strings.Join(h.Secrets, ",") != "API_KEY" {
		t.Fatalf("dotenv secrets: %v", h.Secrets)
	}
	// key_groups (Shamir) in YAML.
	kg := "a: ENC[AES256_GCM,data:a,type:str]\nsops:\n    key_groups:\n        - age:\n            - recipient: " + pqRecipient + "\n              enc: x\n        - age:\n            - recipient: " + x25519Recipient + "\n              enc: x\n    mac: m\n"
	h = onlyRule(t, Run("s.yaml", []byte(kg)), "sops-age-x25519")
	if !strings.Contains(h.Detail, "1 of 2") {
		t.Fatalf("key group detail: %s", h.Detail)
	}
	// Binary-format JSON stores the whole file in "data".
	bin := `{"data":"ENC[AES256_GCM,data:abc,type:str]","sops":{"age":[{"recipient":"` + x25519Recipient + `","enc":"x"}],"mac":"m"}}`
	if h = onlyRule(t, Run("blob.json", []byte(bin)), "sops-age-x25519"); strings.Join(h.Secrets, ",") != "data" {
		t.Fatalf("binary secrets: %v", h.Secrets)
	}
	// YAML anchors and nested lists.
	anch := "base: &b\n  user: ENC[AES256_GCM,data:a,type:str]\nother: *b\nlist:\n  - k: ENC[AES256_GCM,data:a,type:str]\nsops:\n  age:\n    - recipient: " + x25519Recipient + "\n      enc: x\n  mac: m\n"
	h = onlyRule(t, Run("anchors.yaml", []byte(anch)), "sops-age-x25519")
	if !strings.Contains(strings.Join(h.Secrets, ","), "list[0].k") || !strings.Contains(strings.Join(h.Secrets, ","), "base.user") {
		t.Fatalf("anchor secrets: %v", h.Secrets)
	}
}

// SOPS encrypts every document of a multi-document YAML file and repeats the
// metadata in each one, so names after the first "---" need rotating too.
func TestSOPSMultiDocumentYAML(t *testing.T) {
	doc := func(key, recipient string) string {
		return "stringData:\n    " + key + ": ENC[AES256_GCM,data:a,type:str]\nsops:\n    age:\n        - recipient: " + recipient + "\n          enc: x\n    mac: m\n"
	}
	first, second := doc("DB_PASSWORD", x25519Recipient), doc("API_KEY", x25519Recipient)
	for name, c := range map[string]struct{ in, want string }{
		"two documents":             {first + "---\n" + second, "stringData.API_KEY,stringData.DB_PASSWORD"},
		"empty and plain documents": {"---\n---\nkind: Namespace\n---\n" + first + "---\n" + second + "---\n", "stringData.API_KEY,stringData.DB_PASSWORD"},
		"malformed later document":  {first + "---\na: [unclosed\n", "stringData.DB_PASSWORD"},
		"classical in second only":  {doc("OTHER", pqRecipient) + "---\n" + second, "stringData.API_KEY,stringData.OTHER"},
	} {
		h := onlyRule(t, Run("s.yaml", []byte(c.in)), "sops-age-x25519")
		if got := strings.Join(sorted(h.Secrets), ","); got != c.want {
			t.Errorf("%s: got %s, want %s", name, got, c.want)
		}
	}
	h := onlyRule(t, Run("s.yaml", []byte(first+"---\n"+second)), "sops-age-x25519")
	if !strings.Contains(h.Detail, "1 of 1") || h.Line != 5 {
		t.Errorf("a recipient repeated in each document must count once, at its first line: line %d, %s", h.Line, h.Detail)
	}
	if hs := Run("s.yaml", []byte(doc("A", pqRecipient)+"---\n"+doc("B", pqRecipient))); len(hs) != 0 {
		t.Errorf("post-quantum documents flagged: %+v", hs)
	}
}

func TestSOPSRecipientCombinations(t *testing.T) {
	rsa2048 := pgpEncArmored(t, pkeskV3(1, rsaMPI(2048)))
	rsa4096 := pgpEncArmored(t, pkeskV3(1, rsaMPI(4096)))
	doc := func(age string, pgpEnc ...string) string {
		var b strings.Builder
		b.WriteString("k: ENC[AES256_GCM,data:a,type:str]\nsops:\n")
		if age != "" {
			b.WriteString("    age:\n        - recipient: " + age + "\n          enc: x\n")
		}
		if len(pgpEnc) > 0 {
			b.WriteString("    pgp:\n")
			for i, e := range pgpEnc {
				b.WriteString("        - enc: |\n" + indent(e, "            ") + fmt.Sprintf("          fp: %040d\n", i))
			}
		}
		b.WriteString("    kms:\n        - arn: arn:aws:kms:x\n    mac: m\n")
		return b.String()
	}
	if hs := Run("a.yaml", []byte(doc(pqRecipient, rsa4096))); len(hs) != 0 {
		t.Fatalf("PQ age + RSA-4096 PGP + KMS is not weak: %+v", hs)
	}
	h := onlyRule(t, Run("a.yaml", []byte(doc(pqRecipient, rsa2048))), "sops-pgp-recipient")
	if h.Algorithm.Name != "OpenPGP RSA-2048" || h.Algorithm.Status != policy.Legacy {
		t.Fatalf("weak PGP among PQ: %+v", h.Algorithm)
	}
	h = onlyRule(t, Run("a.yaml", []byte(doc(x25519Recipient, rsa2048))), "sops-age-x25519")
	if !strings.Contains(h.Evidence["classical_recipients"], "RSA-2048") || !strings.Contains(h.Evidence["other_recipients"], "kms") {
		t.Fatalf("both weak recipients must be listed: %v", h.Evidence)
	}
	if hs := Run("a.yaml", []byte(doc(""))); len(hs) != 0 {
		t.Fatalf("KMS-only is symmetric: %+v", hs)
	}
	// dotenv stores enc with escaped newlines.
	esc := strings.ReplaceAll(strings.ReplaceAll(rsa2048, "\r\n", "\n"), "\n", `\n`)
	env := "K=ENC[AES256_GCM,data:a,type:str]\nsops_pgp__list_0__map_enc=" + esc + "\nsops_pgp__list_0__map_fp=ABCDEF\nsops_mac=ENC[x]\n"
	if h = onlyRule(t, Run(".env", []byte(env)), "sops-pgp-recipient"); h.Algorithm.Status != policy.Legacy {
		t.Fatalf("dotenv pgp enc (enc before fp): %+v", h.Algorithm)
	}
}

func TestSOPSNotSOPS(t *testing.T) {
	for name, s := range map[string]string{
		"no metadata":    "a: ENC[AES256_GCM,data:a,type:str]\nnote: mentions sops\n",
		"sops not a map": "a: ENC[AES256_GCM,data:a]\nsops: true\n",
		"list root":      "- ENC[AES256_GCM,data:a]\n- sops\n",
	} {
		if hs := Run("x.yaml", []byte(s)); len(hs) != 0 {
			t.Errorf("%s: %+v", name, hs)
		}
	}
}

func TestSOPSConfigEdgeCases(t *testing.T) {
	list := "creation_rules:\n  - path_regex: .*\n    age:\n      - " + x25519Recipient + "\n      - " + pqRecipient + "\n"
	h := onlyRule(t, Run(".sops.yml", []byte(list)), "sops-config-classical")
	if h.Evidence["path_regex"] != ".*" || h.Line != 4 {
		t.Fatalf("list syntax: %+v", h)
	}
	for _, s := range []string{"creation_rules: []\n", "stores: {}\n", "creation_rules:\n  - age: " + pqRecipient + "\n", "::: not yaml"} {
		if hs := Run(".sops.yaml", []byte(s)); len(hs) != 0 {
			t.Errorf("%q: %+v", s, hs)
		}
	}
	if hs := Run("sops.yaml", []byte(list)); len(hs) != 0 {
		t.Fatal("only .sops.yaml/.sops.yml are creation-rule configs")
	}
}

// ---------- OpenPGP ----------

func TestPGPPacketHeaderFormats(t *testing.T) {
	cv := pkeskV3(18, ecdhPoint(33, 0x40))
	stop := newPkt(18, []byte{1})
	for name, msg := range map[string][]byte{
		"old 1-byte len": append(oldPkt(1, 0, cv), stop...),
		"old 2-byte len": append(oldPkt(1, 1, cv), stop...),
		"old 4-byte len": append(oldPkt(1, 2, cv), stop...),
		"new 2-byte len": append(newPkt(1, append(cv, make([]byte, 300)...)), stop...),
		"new 5-byte len": append(newPkt(1, append(cv, make([]byte, 9000)...)), stop...),
	} {
		if hs := Run("m.gpg", msg); len(hs) != 1 || hs[0].Algorithm.Status != policy.Vulnerable {
			t.Errorf("%s: %+v", name, hs)
		}
	}
	// Indeterminate and partial lengths stop parsing without a crash.
	for name, msg := range map[string][]byte{
		"old indeterminate": oldPkt(1, 3, cv),
		"new partial":       append([]byte{0xC1, 0xE5}, cv...),
		"truncated":         newPkt(1, cv)[:8],
		"not a packet":      {0x01, 0x02, 0x03},
	} {
		if hs := Run("m.gpg", msg); len(hs) != 0 {
			t.Errorf("%s: expected no hit, got %+v", name, hs)
		}
	}
}

func TestPGPRecipientAlgorithms(t *testing.T) {
	cases := []struct {
		name   string
		pkesk  []byte
		status policy.Status
		hit    bool
	}{
		{"ECDH P-256", pkeskV3(18, ecdhPoint(65, 0x04)), policy.Vulnerable, true},
		{"ECDH P-384", pkeskV3(18, ecdhPoint(97, 0x04)), policy.Interim, false},
		{"ECDH P-521", pkeskV3(18, ecdhPoint(133, 0x04)), policy.Interim, false},
		{"ECDH X448 (legacy encoding)", pkeskV3(18, ecdhPoint(57, 0x40)), policy.Interim, false},
		{"ECDH brainpoolP512", pkeskV3(18, ecdhPoint(129, 0x04)), policy.Interim, false},
		{"ECDH odd size", pkeskV3(18, ecdhPoint(40, 0x04)), policy.Unknown, true},
		{"RSA-2048", pkeskV3(1, rsaMPI(2048)), policy.Legacy, true},
		{"RSA-3072", pkeskV3(2, rsaMPI(3072)), policy.Interim, false},
		{"ElGamal", pkeskV3(16, rsaMPI(2048)), policy.Legacy, true},
		{"X25519 (RFC 9580)", pkeskV3(25, make([]byte, 33)), policy.Vulnerable, true},
		{"ML-KEM-768+X25519", pkeskV3(35, make([]byte, 40)), policy.PostQuantum, false},
		{"v6 X25519", append([]byte{6, 33, 6}, append(make([]byte, 32), append([]byte{25}, make([]byte, 33)...)...)...), policy.Vulnerable, true},
		{"v6 anonymous", append([]byte{6, 0, 25}, make([]byte, 33)...), policy.Vulnerable, true},
		{"unknown version", []byte{9, 1, 2, 3}, policy.Unknown, true},
	}
	for _, c := range cases {
		hs := Run("m.gpg", append(newPkt(1, c.pkesk), newPkt(18, []byte{1})...))
		if !c.hit {
			if len(hs) != 0 {
				t.Errorf("%s: expected no hit, got %+v", c.name, hs)
			}
			continue
		}
		if len(hs) != 1 || hs[0].Algorithm.Status != c.status {
			t.Errorf("%s: want %s, got %+v", c.name, c.status, hs)
		}
	}
	// Multiple recipients: one classical is enough.
	mixed := append(append(newPkt(1, pkeskV3(35, make([]byte, 40))), newPkt(1, pkeskV3(18, ecdhPoint(33, 0x40)))...), newPkt(18, []byte{1})...)
	if h := onlyRule(t, Run("m.gpg", mixed), "pgp-message-classical"); !strings.Contains(h.Evidence["recipients"], "0102030405060708") {
		t.Fatalf("key IDs should be listed: %v", h.Evidence)
	}
	// Symmetric-only (SKESK) messages are not flagged.
	if hs := Run("m.gpg", append(newPkt(3, []byte{4, 9, 3, 2}), newPkt(18, []byte{1})...)); len(hs) != 0 {
		t.Fatalf("SKESK only: %+v", hs)
	}
}

func v4Key(algo byte, material []byte) []byte {
	return append([]byte{4, 0x60, 0, 0, 0, algo}, material...)
}

func oidField(hexOID string) []byte {
	var b []byte
	fmt.Sscanf(hexOID, "%x", &b)
	return append([]byte{byte(len(b))}, b...)
}

func TestPGPKeys(t *testing.T) {
	ed := v4Key(22, append(oidField("2b06010401da470f01"), mpiOf(append([]byte{0x40}, make([]byte, 32)...))...))
	cv := v4Key(18, append(oidField("2b060104019755010501"), mpiOf(append([]byte{0x40}, make([]byte, 32)...))...))
	block := armor("PUBLIC KEY BLOCK", append(append(newPkt(6, ed), newPkt(13, []byte("user"))...), newPkt(14, cv)...), "Version: GnuPG v2", "Comment: test")
	h := onlyRule(t, Run("keys/team.asc", []byte("intro text\n"+block)), "pgp-key-classical")
	if h.Algorithm.Status != policy.Vulnerable || !strings.Contains(h.Evidence["keys"], "primary: EdDSA Ed25519") || !strings.Contains(h.Evidence["keys"], "subkey: ECDH Curve25519") || h.Line != 2 {
		t.Fatalf("key block: %+v", h)
	}
	rsaKey := v4Key(1, append(rsaMPI(4096), mpiOf([]byte{1, 0, 1})...))
	if h = onlyRule(t, Run("k.asc", []byte(armor("PUBLIC KEY BLOCK", newPkt(6, rsaKey)))), "pgp-key-classical"); h.Algorithm.Name != "RSA-4096" || h.Algorithm.Status != policy.Interim {
		t.Fatalf("rsa key: %+v", h.Algorithm)
	}
	v6 := append([]byte{6, 0x60, 0, 0, 0, 27, 0, 0, 0, 32}, make([]byte, 32)...)
	if h = onlyRule(t, Run("k.asc", []byte(armor("PUBLIC KEY BLOCK", newPkt(6, v6)))), "pgp-key-classical"); h.Algorithm.Status != policy.Vulnerable {
		t.Fatalf("v6 Ed25519: %+v", h.Algorithm)
	}
	v3 := append([]byte{3, 0x60, 0, 0, 0, 0, 0, 1}, rsaMPI(2048)...)
	if h = onlyRule(t, Run("k.gpg", newPkt(6, v3)), "pgp-key-classical"); h.Algorithm.Status != policy.Legacy {
		t.Fatalf("binary v3 RSA-2048: %+v", h.Algorithm)
	}
	unk := v4Key(19, oidField("2a0304"))
	if h = onlyRule(t, Run("k.asc", []byte(armor("PUBLIC KEY BLOCK", newPkt(6, unk)))), "pgp-key-classical"); h.Algorithm.Status != policy.Unknown {
		t.Fatalf("unknown OID: %+v", h.Algorithm)
	}
	priv := armor("PRIVATE KEY BLOCK", newPkt(5, ed))
	if h = onlyRule(t, Run("k.asc", []byte(priv)), "private-key-committed"); !strings.Contains(h.Algorithm.Name, "Ed25519") {
		t.Fatalf("private key block: %+v", h.Algorithm)
	}
	if h = onlyRule(t, Run("k.gpg", newPkt(5, ed)), "private-key-committed"); h.Kind != KindPrivateKey {
		t.Fatal("binary secret key")
	}
	// Signatures are not scanned; empty armor is ignored.
	if hs := Run("s.asc", []byte("-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----\n-----BEGIN PGP MESSAGE-----\n\n-----END PGP MESSAGE-----\n")); len(hs) != 0 {
		t.Fatalf("signature/empty armor: %+v", hs)
	}
	// A .gpg extension with non-OpenPGP content.
	if hs := Run("notes.gpg", []byte("plain text")); len(hs) != 0 {
		t.Fatal("non-binary .gpg")
	}
}

// ---------- SSH ----------

func sshBlob(parts ...[]byte) string {
	var b []byte
	for _, p := range parts {
		b = append(b, sshStr(p)...)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func TestSSHKeyVariants(t *testing.T) {
	pt := elliptic.Marshal(elliptic.P256(), elliptic.P256().Params().Gx, elliptic.P256().Params().Gy) //nolint:staticcheck
	lines := map[string]policy.Status{
		"sk-ssh-ed25519@openssh.com " + sshBlob([]byte("sk-ssh-ed25519@openssh.com"), make([]byte, 32), []byte("ssh:")): policy.Vulnerable,
		"ecdsa-sha2-nistp256 " + sshBlob([]byte("ecdsa-sha2-nistp256"), []byte("nistp256"), pt):                         policy.Vulnerable,
		"ecdsa-sha2-nistp384 " + sshBlob([]byte("ecdsa-sha2-nistp384"), []byte("nistp384"), make([]byte, 97)):           policy.Interim,
		"ssh-dss " + sshBlob([]byte("ssh-dss"), []byte{1}, []byte{2}, []byte{3}, []byte{4}):                             policy.Legacy,
		"ssh-mldsa44-ed25519@openssh.com " + sshBlob([]byte("ssh-mldsa44-ed25519@openssh.com"), make([]byte, 64)):       policy.PostQuantum,
		`from="10.0.0.1",command="echo hi" ssh-ed25519 ` + sshBlob([]byte("ssh-ed25519"), make([]byte, 32)) + " bot@ci": policy.Vulnerable,
		`deploy_key: "ssh-ed25519 ` + sshBlob([]byte("ssh-ed25519"), make([]byte, 32)) + `"`:                            policy.Vulnerable,
	}
	for line, want := range lines {
		hs := Run("authorized_keys", []byte(line+"\n"))
		if len(hs) != 1 || hs[0].Algorithm.Status != want {
			t.Errorf("%.40s…: want %s, got %+v", line, want, hs)
		}
	}
	bad := []string{
		"ssh-ed25519 " + sshBlob([]byte("ssh-rsa"), []byte{1}, []byte{1}),       // type mismatch
		"ssh-ed25519 AAAA!!!!notbase64AAAAAAAAAAAAAAAAAAAA",                     // bad base64
		"ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte{0, 0, 0, 99}), // truncated string
		"myssh-ed25519 " + sshBlob([]byte("ssh-ed25519"), make([]byte, 32)),     // no boundary
	}
	for _, l := range bad {
		if hs := Run("authorized_keys", []byte(l+"\n")); len(hs) != 0 {
			t.Errorf("%.30s…: expected no hit, got %+v", l, hs)
		}
	}
	var many strings.Builder
	key := "ssh-ed25519 " + sshBlob([]byte("ssh-ed25519"), make([]byte, 32))
	for i := 0; i < 600; i++ {
		many.WriteString(key + "\n")
	}
	if h := onlyRule(t, Run("authorized_keys", []byte(many.String())), "ssh-key-classical"); h.Evidence["count"] != "500" || strings.Count(h.Evidence["fingerprints"], "SHA256:") != 5 {
		t.Fatalf("cap and fingerprint sample: %v", h.Evidence)
	}
	for _, kh := range []string{"known_hosts", "ssh_known_hosts", "corp.known_hosts", "dir/known_hosts"} {
		if hs := Run(kh, []byte("host "+key+"\n")); len(hs) != 0 {
			t.Errorf("%s must be skipped", kh)
		}
	}
}

func opensshPrivate(cipher string, pubBlob []byte) []byte {
	b := []byte("openssh-key-v1\x00")
	b = append(b, sshStr([]byte(cipher))...)
	kdf := "none"
	if cipher != "none" {
		kdf = "bcrypt"
	}
	b = append(b, sshStr([]byte(kdf))...)
	b = append(b, sshStr(nil)...)
	b = binary.BigEndian.AppendUint32(b, 1)
	b = append(b, sshStr(pubBlob)...)
	return append(b, sshStr(make([]byte, 64))...)
}

// ---------- PEM / X.509 ----------

func certPEM(t *testing.T, pub, priv any, cn string, notAfter time.Time, ca bool) string {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: notAfter, IsCA: ca, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestPEMPrivateKeyTypes(t *testing.T) {
	r2048, _ := rsa.GenerateKey(rand.Reader, 2048)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	xk, _ := ecdh.X25519().GenerateKey(rand.Reader)
	ec384, _ := x509.MarshalECPrivateKey(p384)
	p8x, _ := x509.MarshalPKCS8PrivateKey(xk)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	edBlob := append(sshStr([]byte("ssh-ed25519")), sshStr(edPub)...)
	cases := []struct {
		name      string
		block     *pem.Block
		algo      string
		protected bool
	}{
		{"pkcs1 rsa", &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(r2048)}, "RSA-2048", false},
		{"sec1 p384", &pem.Block{Type: "EC PRIVATE KEY", Bytes: ec384}, "ECDSA P-384", false},
		{"pkcs8 x25519", &pem.Block{Type: "PRIVATE KEY", Bytes: p8x}, "X25519", false},
		{"legacy encrypted", &pem.Block{Type: "RSA PRIVATE KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-128-CBC,00"}, Bytes: []byte{1, 2, 3}}, "rsa private key", true},
		{"pkcs8 encrypted", &pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte{1, 2, 3}}, "encrypted private key", true},
		{"openssh none", &pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: opensshPrivate("none", edBlob)}, "ssh-ed25519", false},
		{"openssh encrypted", &pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: opensshPrivate("aes256-ctr", edBlob)}, "ssh-ed25519", true},
		{"openssh garbage", &pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: []byte("garbage")}, "OpenSSH private key", false},
		{"dsa", &pem.Block{Type: "DSA PRIVATE KEY", Bytes: []byte{1}}, "DSA", false},
		{"pkcs1 garbage", &pem.Block{Type: "RSA PRIVATE KEY", Bytes: []byte{1}}, "rsa private key", false},
	}
	for _, c := range cases {
		data := pem.EncodeToMemory(c.block)
		h := onlyRule(t, Run("k.pem", data), "private-key-committed")
		if h.Algorithm.Name != c.algo || (h.Evidence["passphrase_protected"] == "true") != c.protected {
			t.Errorf("%s: algo=%q protected=%v", c.name, h.Algorithm.Name, h.Evidence["passphrase_protected"])
		}
		body := base64.StdEncoding.EncodeToString(c.block.Bytes)
		for _, v := range h.Evidence {
			if len(v) >= 8 && strings.Contains(body, v) {
				t.Errorf("%s: key material in evidence: %q", c.name, v)
			}
		}
	}
}

func TestPEMCertificatesAndPublicKeys(t *testing.T) {
	k256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	r3072, _ := rsa.GenerateKey(rand.Reader, 3072)
	future := time.Now().Add(240 * time.Hour)

	expired := certPEM(t, &k256.PublicKey, k256, "old", time.Now().Add(-time.Hour), false)
	h := onlyRule(t, Run("old.crt", []byte(expired)), "x509-classical")
	if h.Evidence["informational"] != "expired" || h.Evidence["expired"] != "true" {
		t.Fatalf("expired cert: %v", h.Evidence)
	}
	ca := certPEM(t, &k256.PublicKey, k256, "root", future, true)
	if h = onlyRule(t, Run("ca.crt", []byte(ca)), "x509-classical"); h.Evidence["ca"] != "true" || !strings.Contains(h.Title, "CN=root") {
		t.Fatalf("CA cert: %+v", h)
	}
	if h = onlyRule(t, Run("r.crt", []byte(certPEM(t, &r3072.PublicKey, r3072, "rsa", future, false))), "x509-classical"); h.Algorithm.Status != policy.Interim {
		t.Fatalf("RSA-3072 cert is interim: %+v", h.Algorithm)
	}
	// Two blocks: line numbers of each.
	two := "line1\n" + ca + "\n" + certPEM(t, &k256.PublicKey, k256, "leaf", future, false)
	hs := Run("chain.pem", []byte(two))
	if len(hs) != 2 || hs[0].Line != 2 || hs[1].Line <= hs[0].Line {
		t.Fatalf("chain lines: %+v", hs)
	}
	// Bundles of more than 10 are summarized once and informational.
	var bundle strings.Builder
	for i := 0; i < 12; i++ {
		bundle.WriteString(certPEM(t, &k256.PublicKey, k256, fmt.Sprint("ca", i), future, true))
	}
	h = onlyRule(t, Run("ca-bundle.crt", []byte(bundle.String())), "x509-classical")
	if h.Evidence["bundle"] != "true" || h.Evidence["informational"] == "" || h.Evidence["certificates"] != "12" {
		t.Fatalf("bundle: %+v", h)
	}
	var tenBundle strings.Builder
	for i := 0; i < 10; i++ {
		tenBundle.WriteString(certPEM(t, &k256.PublicKey, k256, fmt.Sprint("c", i), future, false))
	}
	if hs := Run("ten.pem", []byte(tenBundle.String())); len(hs) != 10 {
		t.Fatalf("10 certs are reported individually: %d", len(hs))
	}
	// Public keys.
	xk, _ := ecdh.X25519().GenerateKey(rand.Reader)
	xpub, _ := x509.MarshalPKIXPublicKey(xk.PublicKey())
	if h = onlyRule(t, Run("x.pub", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: xpub})), "x509-classical"); h.Algorithm.Name != "X25519" {
		t.Fatalf("X25519 PKIX: %+v", h.Algorithm)
	}
	if h = onlyRule(t, Run("r.pub", pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&r3072.PublicKey)})), "x509-classical"); h.Algorithm.Name != "RSA-3072" {
		t.Fatalf("PKCS1 public: %+v", h.Algorithm)
	}
	// Malformed and irrelevant blocks.
	for name, s := range map[string]string{
		"no end":       "-----BEGIN CERTIFICATE-----\nMIIB\n",
		"bad der":      "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
		"bad pub":      "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
		"csr":          string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: []byte{1}})),
		"text mention": "use -----BEGIN CERTIFICATE----- markers",
	} {
		if hs := Run("x.pem", []byte(s)); len(hs) != 0 {
			t.Errorf("%s: %+v", name, hs)
		}
	}
}

// ---------- JWK / JWE ----------

func TestJWKVariants(t *testing.T) {
	cases := map[string]struct {
		rule, use string
		status    policy.Status
	}{
		`{"kty":"EC","crv":"P-256","x":"a","y":"b"}`:                  {"jwks-classical", "signature", policy.Vulnerable},
		`{"kty":"OKP","crv":"X25519","use":"enc","x":"a"}`:            {"jwks-classical", "encryption", policy.Vulnerable},
		`{"kty":"EC","crv":"P-256","alg":"ECDH-ES+A256KW","x":"a"}`:   {"jwks-classical", "encryption", policy.Vulnerable},
		`{"kty":"EC","crv":"P-384","alg":"ES384","x":"a"}`:            {"jwks-classical", "signature", policy.Interim},
		`{"kty":"AKP","alg":"ML-DSA-65","pub":"a"}`:                   {"jwks-classical", "signature", policy.PostQuantum},
		`{"keys":[],"kty":"EC","crv":"P-256"}`:                        {"jwks-classical", "signature", policy.Vulnerable},
		`{"kty":"EC","crv":"P-256","d":"private","x":"a","kid":"k1"}`: {"private-key-committed", "", policy.Vulnerable},
	}
	for in, want := range cases {
		h := onlyRule(t, Run("k.json", []byte(in)), want.rule)
		if h.Algorithm.Status != want.status || (want.use != "" && h.Evidence["use"] != want.use) {
			t.Errorf("%s: %+v", in, h)
		}
		if strings.Contains(fmt.Sprint(h), "private") && want.rule == "private-key-committed" && strings.Contains(fmt.Sprint(h.Evidence), "private") {
			t.Errorf("private JWK value leaked: %v", h.Evidence)
		}
	}
	for _, s := range []string{`{"kty": 5}`, `{"kty":"EC",`, `["kty"]`, `{"name":"x","note":"kty"}`, `{"keYs":[{"kty":""}]}`, `{"kty":"  "}`} {
		if hs := Run("k.json", []byte(s)); len(hs) != 0 {
			t.Errorf("%s: %+v", s, hs)
		}
	}
	multi := "{\n\"keys\":[\n{\"kty\":\"EC\",\"crv\":\"P-256\"},\n{\"kty\":\"OKP\",\"crv\":\"Ed25519\"}]}"
	hs := Run("jwks.json", []byte(multi))
	if len(hs) != 2 || hs[0].Line != 3 || hs[1].Line != 4 {
		t.Fatalf("per-key lines: %+v", hs)
	}
}

func jwe(header string, encKeyLen int) string {
	ek := base64.RawURLEncoding.EncodeToString(make([]byte, encKeyLen))
	return base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + ek + ".aaaaaaaaaaaa.bbbbbbbbbbbbbbbb.cccccccccccccccc"
}

func TestJWEVariants(t *testing.T) {
	cases := map[string]struct {
		hit    bool
		status policy.Status
	}{
		jwe(`{"alg":"RSA-OAEP-256","enc":"A256GCM"}`, 256):                                   {true, policy.Legacy},
		jwe(`{"alg":"RSA-OAEP","enc":"A256GCM"}`, 384):                                       {false, ""},
		jwe(`{"alg":"ECDH-ES+A256KW","enc":"A256GCM","epk":{"kty":"EC","crv":"P-256"}}`, 40): {true, policy.Vulnerable},
		jwe(`{"alg":"ECDH-ES","enc":"A256GCM","epk":{"kty":"EC","crv":"P-384"}}`, 0):         {false, ""},
		jwe(`{"alg":"ECDH-ES","enc":"A256GCM","epk":{"kty":"EC","crv":"brand-new"}}`, 0):     {true, policy.Unknown},
		jwe(`{"alg":"dir","enc":"A256GCM"}`, 0):                                              {false, ""},
		jwe(`{"alg":"A256KW","enc":"A256GCM"}`, 40):                                          {false, ""},
		jwe(`{"alg":"PBES2-HS256+A128KW","enc":"A128GCM"}`, 40):                              {false, ""},
		jwe(`{"alg":"ECDH-ES"}`, 0):                                                          {false, ""}, // no enc: not a JWE
		"eyJub3Rqc29u" + "..aaaaaaaaaaaa.bbbbbbbbbbbbbbbb.cccccccccccccccc":                  {false, ""},
	}
	for tok, want := range cases {
		hs := Run("t.txt", []byte("x="+tok+"\n"))
		if !want.hit {
			if len(hs) != 0 {
				t.Errorf("%.40s: expected none, got %+v", tok, hs)
			}
			continue
		}
		if len(hs) != 1 || hs[0].Algorithm.Status != want.status {
			t.Errorf("%.40s: want %s, got %+v", tok, want.status, hs)
		}
	}
	tok := jwe(`{"alg":"ECDH-ES","enc":"A256GCM","epk":{"kty":"OKP","crv":"X25519"}}`, 0)
	if h := onlyRule(t, Run("t.txt", []byte(tok+"\n"+tok+"\n"+tok+"\n")), "jwe-ecdh-classical"); h.Evidence["count"] != "3" {
		t.Fatalf("aggregation: %v", h.Evidence)
	}
}

// ---------- WireGuard ----------

func TestWireGuardVariants(t *testing.T) {
	key := "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
	allPSK := "[interface]\r\nprivatekey=" + key + "\r\n[Peer]\r\npublickey = " + key + "\r\npresharedkey = " + key + "\r\n"
	if h := onlyRule(t, Run("wg.conf", []byte(allPSK)), "private-key-committed"); h.Line != 2 {
		t.Fatalf("lowercase/CRLF: %+v", h)
	}
	noPeers := "[Interface]\n# PrivateKey = commented\nPrivateKey = " + key + "\n"
	onlyRule(t, Run("wg.conf", []byte(noPeers)), "private-key-committed")
	badPSK := "[Interface]\nPrivateKey = {{ vault }}\n[Peer]\nPresharedKey = not-a-key\n"
	if h := onlyRule(t, Run("wg.conf", []byte(badPSK)), "wireguard-no-psk"); h.Evidence["peers_with_psk"] != "0" {
		t.Fatalf("invalid PSK counts as missing: %v", h.Evidence)
	}
	if hs := Run("notes.md", []byte("[Interface] docs without private key setting")); len(hs) != 0 {
		t.Fatal("no PrivateKey setting")
	}
}

// ---------- framework ----------

func TestRunRecoversFromDetectorPanics(t *testing.T) {
	saved := detectors
	defer func() { detectors = saved }()
	detectors = append([]Detector{{"boom", func(string, []byte) bool { return true }, func(string, []byte) []Hit { panic("boom") }}}, saved...)
	hs := Run("s.yaml", []byte(strings.Replace(sopsMixed, "", "", 1)))
	if len(hs) == 0 {
		t.Fatal("a panicking detector must not stop the others")
	}
	if len(Names()) != len(detectors) || Names()[0] != "boom" {
		t.Fatal("Names")
	}
}

func TestClassifyPublicKeyAndPGPAlgoIDs(t *testing.T) {
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	keys := map[string]any{"Ed25519": edPub}
	for name, c := range map[string]ecdh.Curve{"ECDH P-256": ecdh.P256(), "ECDH P-384": ecdh.P384(), "ECDH P-521": ecdh.P521(), "X25519": ecdh.X25519()} {
		k, _ := c.GenerateKey(rand.Reader)
		keys[name] = k.PublicKey()
	}
	for want, k := range keys {
		if got := ClassifyPublicKey(k).Name; got != want {
			t.Errorf("ClassifyPublicKey: got %q want %q", got, want)
		}
	}
	if ClassifyPublicKey("not a key").Status != policy.Unknown {
		t.Error("unknown key type")
	}
	for id, want := range map[byte]policy.Status{17: policy.Legacy, 16: policy.Legacy, 20: policy.Legacy, 25: policy.Vulnerable, 26: policy.Interim, 27: policy.Vulnerable, 28: policy.Interim, 30: policy.PostQuantum, 36: policy.PostQuantum, 99: policy.Unknown} {
		if got := pgpAlgoID(id).Status; got != want {
			t.Errorf("pgpAlgoID(%d) = %s want %s", id, got, want)
		}
	}
}

func TestLooksBinary(t *testing.T) {
	if LooksBinary([]byte("plain text")) || !LooksBinary([]byte("a\x00b")) || LooksBinary(nil) {
		t.Fatal("basic")
	}
	late := append([]byte(strings.Repeat("a", 9000)), 0)
	if LooksBinary(late) {
		t.Fatal("only the first 8000 bytes are sampled")
	}
}
