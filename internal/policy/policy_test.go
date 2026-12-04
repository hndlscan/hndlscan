package policy

import (
	"strings"
	"testing"
)

func TestLookupAliasesAndNormalization(t *testing.T) {
	cases := map[string]Status{
		"X25519": Vulnerable, " x25519 ": Vulnerable, "Ed25519": Vulnerable, "curve25519": Vulnerable,
		"P-256": Vulnerable, "p256": Vulnerable, "prime256v1": Vulnerable, "secp256r1": Vulnerable, "nistp256": Vulnerable,
		"secp256k1": Vulnerable, "brainpoolP256r1": Vulnerable,
		"P-384": Interim, "secp384r1": Interim, "nistp384": Interim, "P-521": Interim, "secp521r1": Interim,
		"x448": Interim, "ed448": Interim, "brainpoolP384r1": Interim,
		"x25519mlkem768": PostQuantum, "mlkem768x25519": PostQuantum, "ML-DSA-65": PostQuantum, "sntrup761x25519": PostQuantum,
		"scrypt": Symmetric, "aws-kms": Symmetric, "dsa": Legacy, "elgamal": Legacy,
		"azure-kv": Unknown, "totally-new-algo": Unknown, "": Unknown,
	}
	for in, want := range cases {
		if got := Lookup(in).Status; got != want {
			t.Errorf("Lookup(%q) = %s, want %s", in, got, want)
		}
	}
	if Lookup("unknown-thing").Name != "unknown-thing" {
		t.Error("unknown algorithms must keep their name")
	}
}

func TestRSAThresholds(t *testing.T) {
	cases := []struct {
		bits int
		want Status
	}{{0, Unknown}, {-1, Unknown}, {1024, Legacy}, {2048, Legacy}, {2999, Legacy}, {3000, Interim}, {3072, Interim}, {4096, Interim}, {8192, Interim}}
	for _, c := range cases {
		if got := RSA(c.bits).Status; got != c.want {
			t.Errorf("RSA(%d) = %s, want %s", c.bits, got, c.want)
		}
	}
	if RSA(2048).Name != "RSA-2048" {
		t.Errorf("name: %s", RSA(2048).Name)
	}
}

func TestRoundRSABits(t *testing.T) {
	cases := map[int]int{2048: 2048, 2047: 2048, 2041: 2048, 1985: 2048, 1984: 1984, 3072: 3072, 3065: 3072, 4096: 4096, 4090: 4096, 8192: 8192, 777: 777, 0: 0}
	for in, want := range cases {
		if got := RoundRSABits(in); got != want {
			t.Errorf("RoundRSABits(%d) = %d, want %d", in, got, want)
		}
	}
}

func TestTLSGroup(t *testing.T) {
	cases := map[uint16]Status{
		23: Vulnerable, 29: Vulnerable, 24: Interim, 25: Interim, 30: Interim,
		4587: PostQuantum, 4588: PostQuantum, 4589: PostQuantum, 512: PostQuantum, 513: PostQuantum, 514: PostQuantum,
		0: Legacy, 256: Legacy, 260: Legacy, 0x1234: Unknown, 261: Unknown,
	}
	for id, want := range cases {
		if got := TLSGroup(id).Status; got != want {
			t.Errorf("TLSGroup(%d) = %s, want %s", id, got, want)
		}
	}
}

func TestSSHKex(t *testing.T) {
	cases := map[string]Status{
		"mlkem768x25519-sha256": PostQuantum, "mlkem768nistp256-sha256": PostQuantum, "mlkem1024nistp384-sha384": PostQuantum,
		"sntrup761x25519-sha512": PostQuantum, "sntrup761x25519-sha512@openssh.com": PostQuantum,
		"curve25519-sha256": Vulnerable, "curve25519-sha256@libssh.org": Vulnerable, "ecdh-sha2-nistp256": Vulnerable,
		"ecdh-sha2-nistp384": Interim, "ecdh-sha2-nistp521": Interim,
		"diffie-hellman-group14-sha256": Legacy, "diffie-hellman-group-exchange-sha256": Legacy,
		"ext-info-s": Unknown, "kex-strict-s-v00@openssh.com": Unknown, "something-new": Unknown,
	}
	for in, want := range cases {
		if got := SSHKex(in).Status; got != want {
			t.Errorf("SSHKex(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestSSHKeyType(t *testing.T) {
	cases := []struct {
		name string
		bits int
		want Status
	}{
		{"ssh-ed25519", 0, Vulnerable}, {"sk-ssh-ed25519@openssh.com", 0, Vulnerable},
		{"ecdsa-sha2-nistp256", 0, Vulnerable}, {"sk-ecdsa-sha2-nistp256@openssh.com", 0, Vulnerable},
		{"ecdsa-sha2-nistp384", 0, Interim}, {"ecdsa-sha2-nistp521", 0, Interim}, {"ssh-ed448", 0, Interim},
		{"ssh-rsa", 2048, Legacy}, {"ssh-rsa", 4096, Interim}, {"ssh-rsa", 0, Unknown}, {"rsa-sha2-512", 0, Unknown},
		{"ssh-dss", 0, Legacy}, {"ssh-mldsa44-ed25519", 0, PostQuantum}, {"x-unknown", 0, Unknown},
	}
	for _, c := range cases {
		if got := SSHKeyType(c.name, c.bits).Status; got != c.want {
			t.Errorf("SSHKeyType(%q,%d) = %s, want %s", c.name, c.bits, got, c.want)
		}
	}
	if n := SSHKeyType("ssh-rsa", 2048).Name; !strings.Contains(n, "2048") {
		t.Errorf("rsa name should include size: %s", n)
	}
}

func TestJOSE(t *testing.T) {
	cases := []struct {
		kty, crv, alg string
		bits          int
		want          Status
	}{
		{"EC", "P-256", "", 0, Vulnerable}, {"EC", "P-384", "", 0, Interim}, {"EC", "secp256k1", "", 0, Vulnerable},
		{"OKP", "Ed25519", "", 0, Vulnerable}, {"OKP", "X25519", "", 0, Vulnerable}, {"OKP", "Ed448", "", 0, Interim},
		{"RSA", "", "", 2048, Legacy}, {"rsa", "", "", 3072, Interim}, {"RSA", "", "", 0, Unknown},
		{"AKP", "", "ML-DSA-65", 0, PostQuantum},
		{"", "", "ES256", 0, Vulnerable}, {"", "", "EdDSA", 0, Vulnerable}, {"", "", "ES384", 0, Interim},
		{"", "", "RS256", 2048, Legacy}, {"", "", "ML-DSA-87", 0, PostQuantum}, {"", "", "HS256", 0, Unknown},
		{"EC", "P-999", "", 0, Unknown},
	}
	for _, c := range cases {
		if got := JOSE(c.kty, c.crv, c.alg, c.bits).Status; got != c.want {
			t.Errorf("JOSE(%q,%q,%q,%d) = %s, want %s", c.kty, c.crv, c.alg, c.bits, got, c.want)
		}
	}
}

func TestWorstAndSeverity(t *testing.T) {
	if w := Worst(); w.Status != Unknown {
		t.Fatalf("empty Worst: %+v", w)
	}
	order := []Status{PostQuantum, Symmetric, Interim, Unknown, Legacy, Vulnerable}
	for i := 1; i < len(order); i++ {
		if Severity(order[i]) <= Severity(order[i-1]) {
			t.Errorf("severity of %s must exceed %s", order[i], order[i-1])
		}
	}
	w := Worst(Algo{"a", PostQuantum, ""}, Algo{"b", Vulnerable, ""}, Algo{"c", Legacy, ""}, Algo{"d", Vulnerable, ""})
	if w.Name != "b" {
		t.Errorf("Worst must return the first most-severe algorithm, got %s", w.Name)
	}
	if !(Algo{Status: Vulnerable}).Weak() || !(Algo{Status: Legacy}).Weak() || (Algo{Status: Interim}).Weak() || (Algo{Status: Unknown}).Weak() {
		t.Error("Weak() must be true exactly for vulnerable and legacy")
	}
}

func TestNoEmptyNames(t *testing.T) {
	for _, a := range []Algo{Lookup(""), Lookup("  "), SSHKex(""), SSHKeyType("", 0), JOSE("", "", "", 0), TLSGroup(0), RSA(0), Worst()} {
		if strings.TrimSpace(a.Name) == "" {
			t.Errorf("empty algorithm name: %+v", a)
		}
	}
}

func TestTableInvariants(t *testing.T) {
	tb := Table()
	if len(tb) == 0 {
		t.Fatal("empty table")
	}
	for k, a := range tb {
		if a.Name == "" {
			t.Errorf("%s: empty name", k)
		}
		if a.Status == Vulnerable && a.Note == "" {
			t.Errorf("%s: vulnerable entries must explain why", k)
		}
		if k != strings.ToLower(k) {
			t.Errorf("%s: keys must be lowercase", k)
		}
	}
	tb["x25519"] = Algo{Name: "mutated", Status: PostQuantum}
	if Lookup("x25519").Status != Vulnerable {
		t.Fatal("Table() must return a copy")
	}
	if Version == "" || len(Sources) == 0 {
		t.Fatal("policy must be versioned and sourced")
	}
	if !strings.Contains(Algo{"n", Vulnerable, ""}.String(), "vulnerable") {
		t.Error("String() should include status")
	}
}
