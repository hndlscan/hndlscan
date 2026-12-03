package detect

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math/big"
	"regexp"
	"strings"

	"github.com/shivankur-code/hndlscan/internal/finding"
	"github.com/shivankur-code/hndlscan/internal/policy"
)

var reSSHPub = regexp.MustCompile(`(?m)(?:^|[\s"'=,])((?:sk-)?(?:ssh-ed25519|ssh-ed448|ecdsa-sha2-nistp(?:256|384|521)|ssh-rsa|ssh-dss|ssh-mldsa[0-9a-z\-]*)(?:@openssh\.com)?)\s+(AAAA[A-Za-z0-9+/]{16,}={0,2})`)

func matchSSH(p string, data []byte) bool {
	b := base(p)
	if b == "known_hosts" || b == "ssh_known_hosts" || strings.HasSuffix(b, ".known_hosts") {
		return false // other parties' host keys, not keys this organization owns
	}
	return bytes.Contains(data, []byte(" AAAA")) &&
		(bytes.Contains(data, []byte("ssh-")) || bytes.Contains(data, []byte("ecdsa-sha2-")))
}

// sshString reads an SSH wire-format string.
func sshString(b []byte) ([]byte, []byte, bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

// SSHKeyBlob classifies an SSH public key blob.
func SSHKeyBlob(blob []byte) (policy.Algo, string, bool) {
	typ, rest, ok := sshString(blob)
	if !ok {
		return policy.Algo{}, "", false
	}
	bits := 0
	if string(typ) == "ssh-rsa" {
		if _, rest, ok = sshString(rest); ok { // e
			if n, _, ok2 := sshString(rest); ok2 {
				bits = new(big.Int).SetBytes(n).BitLen()
			}
		}
	}
	sum := sha256.Sum256(blob)
	fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	return policy.SSHKeyType(string(typ), bits), fp, true
}

func detectSSH(p string, data []byte) []Hit {
	type agg struct {
		algo  policy.Algo
		line  int
		count int
		fps   []string
	}
	groups := map[string]*agg{}
	var order []string
	for _, m := range reSSHPub.FindAllSubmatchIndex(data, 500) {
		typ := string(data[m[2]:m[3]])
		blob, err := base64.StdEncoding.DecodeString(string(data[m[4]:m[5]]))
		if err != nil {
			continue
		}
		algo, fp, ok := SSHKeyBlob(blob)
		if !ok {
			continue
		}
		if inner, _, _ := sshString(blob); string(inner) != typ {
			continue
		}
		g, ok := groups[algo.Name]
		if !ok {
			g = &agg{algo: algo, line: lineOf(data, m[2])}
			groups[algo.Name] = g
			order = append(order, algo.Name)
		}
		g.count++
		if len(g.fps) < 5 {
			g.fps = append(g.fps, fp)
		}
	}
	var hits []Hit
	for _, k := range order {
		g := groups[k]
		title := "SSH public key uses " + g.algo.Name
		if g.count > 1 {
			title = fmt.Sprintf("%d SSH public keys use %s", g.count, g.algo.Name)
		}
		hits = append(hits, Hit{
			Rule:      "ssh-key-classical",
			Class:     finding.ClassSigning,
			Kind:      KindSigning,
			Title:     title,
			Algorithm: g.algo,
			Line:      g.line,
			Evidence:  map[string]string{"count": fmt.Sprint(g.count), "fingerprints": strings.Join(g.fps, ", "), "key": "ssh:" + g.algo.Name},
		})
	}
	return hits
}

// parseOpenSSHPrivate extracts the algorithm and encryption state of an
// openssh-key-v1 private key without decrypting it.
func parseOpenSSHPrivate(der []byte) (policy.Algo, bool) {
	const magic = "openssh-key-v1\x00"
	if !bytes.HasPrefix(der, []byte(magic)) {
		return policy.Algo{Name: "OpenSSH private key", Status: policy.Unknown}, false
	}
	rest := der[len(magic):]
	cipher, rest, ok := sshString(rest)
	if !ok {
		return policy.Algo{Name: "OpenSSH private key", Status: policy.Unknown}, false
	}
	encrypted := string(cipher) != "none"
	if _, rest, ok = sshString(rest); !ok { // kdfname
		return policy.Algo{Name: "OpenSSH private key", Status: policy.Unknown}, encrypted
	}
	if _, rest, ok = sshString(rest); !ok || len(rest) < 4 { // kdfoptions
		return policy.Algo{Name: "OpenSSH private key", Status: policy.Unknown}, encrypted
	}
	pub, _, ok := sshString(rest[4:])
	if !ok {
		return policy.Algo{Name: "OpenSSH private key", Status: policy.Unknown}, encrypted
	}
	a, _, ok := SSHKeyBlob(pub)
	if !ok {
		return policy.Algo{Name: "OpenSSH private key", Status: policy.Unknown}, encrypted
	}
	return a, encrypted
}
