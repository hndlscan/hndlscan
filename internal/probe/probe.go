// Package probe checks which key exchange live TLS and SSH endpoints use.
// It performs handshakes only; it never sends application data.
package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/shivankur-code/hndlscan/internal/detect"
	"github.com/shivankur-code/hndlscan/internal/finding"
	"github.com/shivankur-code/hndlscan/internal/policy"
)

// Target is a parsed endpoint.
type Target struct {
	Scheme string // "tls" or "ssh"
	Host   string
	Port   string
}

func (t Target) Addr() string { return net.JoinHostPort(t.Host, t.Port) }

func (t Target) String() string { return t.Scheme + "://" + t.Addr() }

// ParseTarget accepts host, host:port, https://host[:port]/..., tls://..., ssh://host[:port].
func ParseTarget(s string) (Target, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Target{}, errors.New("empty target")
	}
	scheme := "tls"
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return Target{}, fmt.Errorf("invalid target %q: %w", s, err)
		}
		switch strings.ToLower(u.Scheme) {
		case "ssh", "sftp":
			scheme = "ssh"
		case "https", "tls", "wss", "ldaps", "imaps", "smtps":
			scheme = "tls"
		default:
			return Target{}, fmt.Errorf("unsupported scheme %q in %q (use https://, tls:// or ssh://)", u.Scheme, s)
		}
		host, port := u.Hostname(), u.Port()
		if host == "" {
			return Target{}, fmt.Errorf("no host in %q", s)
		}
		if port == "" {
			port = map[string]string{"ssh": "22", "sftp": "22", "ldaps": "636", "imaps": "993", "smtps": "465"}[strings.ToLower(u.Scheme)]
			if port == "" {
				port = "443"
			}
		}
		return finishTarget(s, scheme, host, port)
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		host, port = s, "443"
	}
	if port == "22" {
		scheme = "ssh"
	}
	return finishTarget(s, scheme, host, port)
}

func finishTarget(raw, scheme, host, port string) (Target, error) {
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strings.TrimSpace(host) == "" || strings.ContainsAny(host, " /") {
		return Target{}, fmt.Errorf("invalid target %q", raw)
	}
	return Target{scheme, strings.ToLower(host), strconv.Itoa(n)}, nil
}

// Probe dispatches on the target scheme.
func Probe(ctx context.Context, t Target, timeout time.Duration) ([]finding.Finding, error) {
	if t.Scheme == "ssh" {
		return ProbeSSH(ctx, t, timeout)
	}
	return ProbeTLS(ctx, t, timeout)
}

var pqGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

// allCipherSuites offers every suite Go implements, including RSA key
// transport, so that legacy servers are classified instead of failing the
// handshake. Only the handshake runs; no application data is exchanged.
func allCipherSuites() []uint16 {
	var ids []uint16
	for _, s := range tls.CipherSuites() {
		ids = append(ids, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		ids = append(ids, s.ID)
	}
	return ids
}

func handshake(ctx context.Context, t Target, timeout time.Duration, cfg *tls.Config) (tls.ConnectionState, error) {
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: timeout}, Config: cfg}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c, err := d.DialContext(cctx, "tcp", t.Addr())
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer c.Close()
	return c.(*tls.Conn).ConnectionState(), nil
}

// ProbeTLS reports the negotiated key exchange and certificate key algorithm.
func ProbeTLS(ctx context.Context, t Target, timeout time.Duration) ([]finding.Finding, error) {
	base := &tls.Config{ServerName: t.Host, MinVersion: tls.VersionTLS10, CipherSuites: allCipherSuites(), CurvePreferences: append(append([]tls.CurveID{}, pqGroups...), tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521)}
	verified := true
	st, err := handshake(ctx, t, timeout, base)
	if err != nil {
		var cv *tls.CertificateVerificationError
		var ua x509.UnknownAuthorityError
		var hn x509.HostnameError
		if errors.As(err, &cv) || errors.As(err, &ua) || errors.As(err, &hn) {
			verified = false
			cfg := base.Clone()
			cfg.InsecureSkipVerify = true // algorithm inventory only; no data is sent
			st, err = handshake(ctx, t, timeout, cfg)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", t, err)
		}
	}
	group := policy.TLSGroup(uint16(st.CurveID))
	version := tls.VersionName(st.Version)
	ev := map[string]string{"tls_version": version, "group": group.Name, "cipher_suite": tls.CipherSuiteName(st.CipherSuite)}
	if !verified {
		ev["certificate_verified"] = "false"
	}
	var out []finding.Finding
	f := finding.Finding{Class: finding.ClassTransport, Algorithm: group, Location: finding.Location{Host: t.Addr()}, Evidence: ev, Source: "probe"}
	if group.Status == policy.PostQuantum {
		f.Rule, f.Priority = "tls-endpoint-pq", finding.P3
		f.Title = "TLS endpoint negotiates post-quantum key exchange (" + group.Name + ")"
	} else {
		f.Rule, f.Priority = "tls-endpoint-classical", finding.P1
		f.Title = "TLS endpoint negotiated classical key exchange (" + group.Name + ", " + version + ")"
		if st.Version == tls.VersionTLS13 {
			cfg := base.Clone()
			cfg.InsecureSkipVerify = true
			cfg.CurvePreferences = pqGroups
			if _, err := handshake(ctx, t, timeout, cfg); err == nil {
				ev["pq_supported_when_required"] = "true"
				f.Detail = "The server supports post-quantum key exchange but did not select it when classical groups were offered; clients that offer both may still get classical."
				f.Priority = finding.P2
			} else {
				ev["pq_supported_when_required"] = "false"
			}
		} else {
			f.Detail = "TLS 1.2 or older cannot use the standard hybrid post-quantum groups. Upgrade to TLS 1.3."
		}
	}
	f.Finalize()
	out = append(out, f)
	if len(st.PeerCertificates) > 0 {
		leaf := st.PeerCertificates[0]
		a := detect.ClassifyPublicKey(leaf.PublicKey)
		if a.Weak() {
			cf := finding.Finding{
				Rule: "tls-cert-classical", Class: finding.ClassSigning, Priority: finding.P2,
				Title: "TLS certificate key uses " + a.Name, Algorithm: a, Location: finding.Location{Host: t.Addr()},
				Evidence: map[string]string{"subject": leaf.Subject.String(), "issuer": leaf.Issuer.String(), "not_after": leaf.NotAfter.Format("2006-01-02")},
				Source:   "probe",
			}
			cf.Finalize()
			out = append(out, cf)
		}
	}
	return out, nil
}

// ProbeSSH reads the server's KEXINIT and reports offered key exchange and
// host key algorithms. It does not authenticate.
func ProbeSSH(ctx context.Context, t Target, timeout time.Duration) ([]finding.Finding, error) {
	d := net.Dialer{Timeout: timeout}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c, err := d.DialContext(cctx, "tcp", t.Addr())
	if err != nil {
		return nil, fmt.Errorf("%s: %w", t, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	kex, hostKeys, banner, err := readKexInit(c)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", t, err)
	}
	return sshFindings(t, kex, hostKeys, banner), nil
}

func readKexInit(c io.ReadWriter) (kex, hostKeys []string, banner string, err error) {
	br := bufio.NewReader(c)
	for i := 0; i < 50; i++ {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, nil, "", fmt.Errorf("reading SSH banner: %w", err)
		}
		if strings.HasPrefix(line, "SSH-") {
			banner = strings.TrimSpace(line)
			break
		}
	}
	if banner == "" {
		return nil, nil, "", errors.New("no SSH banner")
	}
	if _, err := io.WriteString(c, "SSH-2.0-hndlscan_probe\r\n"); err != nil {
		return nil, nil, banner, err
	}
	var hdr [5]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, nil, banner, fmt.Errorf("reading KEXINIT: %w", err)
	}
	plen := binary.BigEndian.Uint32(hdr[:4])
	pad := int(hdr[4])
	if plen < 2 || plen > 256*1024 || int(plen) <= pad {
		return nil, nil, banner, fmt.Errorf("invalid SSH packet length %d", plen)
	}
	payload := make([]byte, plen-1)
	if _, err := io.ReadFull(br, payload); err != nil {
		return nil, nil, banner, fmt.Errorf("reading KEXINIT: %w", err)
	}
	payload = payload[:len(payload)-pad]
	if len(payload) < 17 || payload[0] != 20 {
		return nil, nil, banner, errors.New("first packet is not KEXINIT")
	}
	rest := payload[17:]
	lists := make([][]string, 2)
	for i := range lists {
		if len(rest) < 4 {
			return nil, nil, banner, errors.New("truncated KEXINIT")
		}
		n := binary.BigEndian.Uint32(rest)
		if uint64(n) > uint64(len(rest)-4) {
			return nil, nil, banner, errors.New("truncated KEXINIT")
		}
		if n > 0 {
			lists[i] = strings.Split(string(rest[4:4+n]), ",")
		}
		rest = rest[4+n:]
	}
	return lists[0], lists[1], banner, nil
}

func sshFindings(t Target, kex, hostKeys []string, banner string) []finding.Finding {
	var pq, classical []string
	for _, k := range kex {
		a := policy.SSHKex(k)
		switch a.Status {
		case policy.PostQuantum:
			pq = append(pq, k)
		case policy.Vulnerable, policy.Legacy, policy.Interim:
			classical = append(classical, k)
		}
	}
	ev := map[string]string{"banner": banner, "kex_offered": strings.Join(kex, ",")}
	f := finding.Finding{Class: finding.ClassTransport, Location: finding.Location{Host: t.Addr()}, Evidence: ev, Source: "probe"}
	if len(pq) > 0 {
		f.Rule, f.Priority = "ssh-endpoint-pq", finding.P3
		f.Algorithm = policy.SSHKex(pq[0])
		f.Title = "SSH server offers post-quantum key exchange (" + pq[0] + ")"
	} else {
		var algos []policy.Algo
		for _, k := range classical {
			algos = append(algos, policy.SSHKex(k))
		}
		f.Rule, f.Priority = "ssh-endpoint-classical", finding.P1
		f.Algorithm = policy.Worst(algos...)
		f.Title = "SSH server offers no post-quantum key exchange"
	}
	f.Finalize()
	out := []finding.Finding{f}
	var hk []policy.Algo
	hasPQ := false
	for _, k := range hostKeys {
		a := policy.SSHKeyType(k, 0)
		if a.Status == policy.PostQuantum {
			hasPQ = true
		}
		if a.Status != policy.Unknown {
			hk = append(hk, a)
		}
	}
	if !hasPQ && len(hk) > 0 {
		w := policy.Worst(hk...)
		if w.Weak() || w.Status == policy.Unknown {
			hf := finding.Finding{
				Rule: "ssh-hostkey-classical", Class: finding.ClassSigning, Priority: finding.P2,
				Title: "SSH host keys are classical (" + strings.Join(hostKeys, ",") + ")", Algorithm: w,
				Location: finding.Location{Host: t.Addr()}, Source: "probe",
			}
			hf.Finalize()
			out = append(out, hf)
		}
	}
	return out
}
