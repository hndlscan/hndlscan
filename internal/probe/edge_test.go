package probe

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/shivankur-code/hndlscan/internal/finding"
	"github.com/shivankur-code/hndlscan/internal/policy"
)

func selfCert(t *testing.T, key any, pub any) tls.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "127.0.0.1"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// rawTLS starts a TLS listener that completes handshakes and closes.
func rawTLS(t *testing.T, cfg *tls.Config) Target {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				c.(*tls.Conn).Handshake()
				c.Close()
			}(c)
		}
	}()
	return target(t, l.Addr().String())
}

func TestProbeTLSVersionsAndKeyExchange(t *testing.T) {
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecCert := selfCert(t, ek, &ek.PublicKey)
	rk, _ := rsa.GenerateKey(rand.Reader, 3072)
	rsaCert := selfCert(t, rk, &rk.PublicKey)
	ctx := t.Context()

	// TLS 1.2 with ECDHE.
	fs, err := ProbeTLS(ctx, rawTLS(t, &tls.Config{Certificates: []tls.Certificate{ecCert}, MaxVersion: tls.VersionTLS12}), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	f := ruleOf(fs, "tls-endpoint-classical")
	if f == nil || f.Priority != finding.P1 || f.Evidence["tls_version"] != "TLS 1.2" || !strings.Contains(f.Detail, "TLS 1.2") {
		t.Fatalf("TLS 1.2: %+v", fs)
	}
	if c := ruleOf(fs, "tls-cert-classical"); c == nil || !strings.Contains(c.Algorithm.Name, "P-256") {
		t.Fatalf("P-256 certificate should be reported: %+v", fs)
	}

	// TLS 1.2 with RSA key transport only: the worst case for recorded traffic.
	fs, err = ProbeTLS(ctx, rawTLS(t, &tls.Config{Certificates: []tls.Certificate{rsaCert}, MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}}), 5*time.Second)
	if err != nil {
		t.Fatalf("RSA key exchange servers must be classified, not error: %v", err)
	}
	f = ruleOf(fs, "tls-endpoint-classical")
	if f == nil || f.Algorithm.Status != policy.Legacy || !strings.Contains(f.Algorithm.Name, "RSA key transport") {
		t.Fatalf("RSA kex: %+v", fs)
	}
	if ruleOf(fs, "tls-cert-classical") != nil {
		t.Fatal("RSA-3072 certificate is interim and must not be reported")
	}

	// TLS 1.3 with a P-256-only server.
	fs, _ = ProbeTLS(ctx, rawTLS(t, &tls.Config{Certificates: []tls.Certificate{ecCert}, CurvePreferences: []tls.CurveID{tls.CurveP256}}), 5*time.Second)
	if f = ruleOf(fs, "tls-endpoint-classical"); f == nil || !strings.Contains(f.Algorithm.Name, "P-256") {
		t.Fatalf("P-256 group: %+v", fs)
	}

	// Server that supports PQ but prefers classical.
	fs, _ = ProbeTLS(ctx, rawTLS(t, &tls.Config{Certificates: []tls.Certificate{ecCert}, CurvePreferences: []tls.CurveID{tls.X25519, tls.X25519MLKEM768}}), 5*time.Second)
	if f = ruleOf(fs, "tls-endpoint-classical"); f != nil {
		if f.Priority != finding.P2 || f.Evidence["pq_supported_when_required"] != "true" {
			t.Fatalf("PQ-capable server preferring classical must be P2: %+v", f)
		}
	} else if ruleOf(fs, "tls-endpoint-pq") == nil {
		t.Fatalf("unexpected: %+v", fs)
	}

	// Non-TLS listener.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err == nil {
			c.Write([]byte("HTTP/1.0 400 Bad Request\r\n\r\n"))
			c.Close()
		}
	}()
	if _, err := ProbeTLS(ctx, target(t, l.Addr().String()), 3*time.Second); err == nil {
		t.Fatal("plain-text server must error")
	}
}

func rawSSH(t *testing.T, serve func(c net.Conn)) Target {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		serve(c)
	}()
	tg := target(t, l.Addr().String())
	tg.Scheme = "ssh"
	return tg
}

func TestProbeSSHMalformed(t *testing.T) {
	ctx := t.Context()
	pkt := func(payload []byte) []byte {
		var h [5]byte
		binary.BigEndian.PutUint32(h[:4], uint32(len(payload)+1+4))
		h[4] = 4
		return append(append(h[:], payload...), 0, 0, 0, 0)
	}
	cases := map[string]func(net.Conn){
		"closes immediately": func(c net.Conn) {},
		"no SSH banner":      func(c net.Conn) { c.Write([]byte(strings.Repeat("hello\r\n", 60))) },
		"oversized packet":   func(c net.Conn) { c.Write([]byte("SSH-2.0-x\r\n\xff\xff\xff\xff\x04")) },
		"not KEXINIT": func(c net.Conn) {
			c.Write(append([]byte("SSH-2.0-x\r\n"), pkt(append([]byte{21}, make([]byte, 20)...))...))
		},
		"truncated list": func(c net.Conn) {
			p := append([]byte{20}, make([]byte, 16)...)
			p = append(p, 0, 0, 1, 0, 'a')
			c.Write(append([]byte("SSH-2.0-x\r\n"), pkt(p)...))
		},
		"silent": func(c net.Conn) { time.Sleep(3 * time.Second) },
	}
	for name, serve := range cases {
		start := time.Now()
		if _, err := ProbeSSH(ctx, rawSSH(t, serve), time.Second); err == nil {
			t.Errorf("%s: expected error", name)
		}
		if time.Since(start) > 2500*time.Millisecond {
			t.Errorf("%s: timeout not enforced", name)
		}
	}
}

func TestProbeSSHBannerAndHostKeys(t *testing.T) {
	ctx := t.Context()
	// Pre-banner lines are allowed by RFC 4253.
	tg := sshServer(t, "curve25519-sha256", "rsa-sha2-512,rsa-sha2-256")
	fs, err := Probe(ctx, tg, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if ruleOf(fs, "ssh-hostkey-classical") != nil {
		t.Fatal("RSA host keys of unknown size must not be reported as weak")
	}
	fs, _ = ProbeSSH(ctx, sshServer(t, "mlkem768x25519-sha256", "ssh-mldsa44-ed25519@openssh.com,ssh-ed25519"), 5*time.Second)
	if ruleOf(fs, "ssh-hostkey-classical") != nil {
		t.Fatal("a PQ host key must suppress the host key finding")
	}
	pre := rawSSH(t, func(c net.Conn) {
		c.Write([]byte("Welcome to bastion\r\nAuthorized use only\r\n"))
		sshServerWrite(c, "diffie-hellman-group14-sha256", "ssh-ed25519")
	})
	fs, err = ProbeSSH(ctx, pre, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if f := ruleOf(fs, "ssh-endpoint-classical"); f == nil || f.Algorithm.Status != policy.Legacy || !strings.HasPrefix(f.Evidence["banner"], "SSH-2.0") {
		t.Fatalf("pre-banner lines / DH kex: %+v", fs)
	}
}

func sshServerWrite(c net.Conn, kex, hostKeys string) {
	c.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
	p := append([]byte{20}, make([]byte, 16)...)
	for _, s := range []string{kex, hostKeys, "a", "a", "m", "m", "none", "none", "", ""} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(s)))
		p = append(append(p, n[:]...), s...)
	}
	p = append(p, 0, 0, 0, 0, 0)
	pad := 8 - (len(p)+5)%8
	if pad < 4 {
		pad += 8
	}
	var h [5]byte
	binary.BigEndian.PutUint32(h[:4], uint32(len(p)+pad+1))
	h[4] = byte(pad)
	c.Write(h[:])
	c.Write(p)
	c.Write(make([]byte, pad))
	time.Sleep(200 * time.Millisecond)
}

func TestParseTargetEdgeCases(t *testing.T) {
	ok := map[string]string{
		"[::1]:8443":     "tls://[::1]:8443",
		"ssh://[::1]":    "ssh://[::1]:22",
		"wss://h/socket": "tls://h:443",
		"smtps://mail":   "tls://mail:465",
		"imaps://mail":   "tls://mail:993",
		"sftp://files":   "ssh://files:22",
		"HTTPS://H":      "tls://h:443",
		"  h:443  ":      "tls://h:443",
	}
	for in, want := range ok {
		got, err := ParseTarget(in)
		if err != nil || got.String() != want {
			t.Errorf("%q: got %v %v want %s", in, got, err, want)
		}
	}
	for _, bad := range []string{"h:", "h:0", "h:65536", "h:99999", "https://:443", "https://h:abc", "ssh://", ":443"} {
		if tg, err := ParseTarget(bad); err == nil {
			t.Errorf("%q should fail, got %v", bad, tg)
		}
	}
}
