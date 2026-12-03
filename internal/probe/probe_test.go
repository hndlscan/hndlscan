package probe

import (
	"crypto/tls"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shivankur-code/hndlscan/internal/finding"
)

func target(t *testing.T, addr string) Target {
	t.Helper()
	tg, err := ParseTarget(addr)
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

func TestParseTarget(t *testing.T) {
	cases := map[string]string{
		"example.com":               "tls://example.com:443",
		"https://api.stripe.com/v1": "tls://api.stripe.com:443",
		"ssh://git.example.com":     "ssh://git.example.com:22",
		"host:8443":                 "tls://host:8443",
		"host:22":                   "ssh://host:22",
		"ldaps://dc1:636":           "tls://dc1:636",
	}
	for in, want := range cases {
		if got := target(t, in).String(); got != want {
			t.Errorf("%s: got %s want %s", in, got, want)
		}
	}
	for _, bad := range []string{"", "ftp://x", "host:notaport"} {
		if _, err := ParseTarget(bad); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
}

func tlsServer(t *testing.T, curves []tls.CurveID) Target {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	s.TLS = &tls.Config{CurvePreferences: curves}
	s.StartTLS()
	t.Cleanup(s.Close)
	return target(t, s.Listener.Addr().String())
}

func ruleOf(fs []finding.Finding, rule string) *finding.Finding {
	for i := range fs {
		if fs[i].Rule == rule {
			return &fs[i]
		}
	}
	return nil
}

func TestProbeTLS(t *testing.T) {
	ctx := t.Context()
	fs, err := ProbeTLS(ctx, tlsServer(t, nil), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	f := ruleOf(fs, "tls-endpoint-pq")
	if f == nil || f.Priority != finding.P3 {
		t.Fatalf("default Go server should negotiate PQ: %+v", fs)
	}
	if f.Evidence["certificate_verified"] != "false" {
		t.Fatal("self-signed certificate should be marked unverified")
	}

	fs, err = ProbeTLS(ctx, tlsServer(t, []tls.CurveID{tls.X25519}), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	f = ruleOf(fs, "tls-endpoint-classical")
	if f == nil || f.Priority != finding.P1 || f.Evidence["pq_supported_when_required"] != "false" {
		t.Fatalf("X25519-only server should be classical P1: %+v", fs)
	}
	if !strings.Contains(f.Algorithm.Name, "X25519") {
		t.Fatalf("algorithm: %+v", f.Algorithm)
	}
	if _, err := ProbeTLS(ctx, target(t, "127.0.0.1:1"), 2*time.Second); err == nil {
		t.Fatal("closed port should error")
	}
}

func sshServer(t *testing.T, kex, hostKeys string) Target {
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
		c.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
		var p []byte
		p = append(p, 20)
		p = append(p, make([]byte, 16)...)
		for _, s := range []string{kex, hostKeys, "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""} {
			var n [4]byte
			binary.BigEndian.PutUint32(n[:], uint32(len(s)))
			p = append(p, n[:]...)
			p = append(p, s...)
		}
		p = append(p, 0, 0, 0, 0, 0)
		pad := 8 - (len(p)+5)%8
		if pad < 4 {
			pad += 8
		}
		var hdr [5]byte
		binary.BigEndian.PutUint32(hdr[:4], uint32(len(p)+pad+1))
		hdr[4] = byte(pad)
		c.Write(hdr[:])
		c.Write(p)
		c.Write(make([]byte, pad))
		time.Sleep(200 * time.Millisecond)
	}()
	tg := target(t, l.Addr().String())
	tg.Scheme = "ssh"
	return tg
}

func TestProbeSSH(t *testing.T) {
	ctx := t.Context()
	fs, err := ProbeSSH(ctx, sshServer(t, "curve25519-sha256,ecdh-sha2-nistp256,kex-strict-s-v00@openssh.com", "rsa-sha2-512,ssh-ed25519"), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if f := ruleOf(fs, "ssh-endpoint-classical"); f == nil || f.Priority != finding.P1 {
		t.Fatalf("classical kex not reported: %+v", fs)
	}
	if ruleOf(fs, "ssh-hostkey-classical") == nil {
		t.Fatalf("classical host key not reported: %+v", fs)
	}
	fs, err = ProbeSSH(ctx, sshServer(t, "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256", "ssh-ed25519"), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if f := ruleOf(fs, "ssh-endpoint-pq"); f == nil || f.Priority != finding.P3 {
		t.Fatalf("pq kex not recognized: %+v", fs)
	}
}
