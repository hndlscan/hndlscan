package detect

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"regexp"
	"strings"

	"github.com/shivankur-code/hndlscan/internal/finding"
	"github.com/shivankur-code/hndlscan/internal/policy"
)

func matchJWK(p string, data []byte) bool {
	return bytes.Contains(data, []byte(`"kty"`))
}

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	D   string `json:"d"`
}

func b64urlLen(s string) []byte {
	s = strings.TrimRight(s, "=")
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}

func detectJWK(p string, data []byte) []Hit {
	var keys []jwk
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.Unmarshal(data, &set); err == nil && len(set.Keys) > 0 {
		keys = set.Keys
	} else {
		var one jwk
		if err := json.Unmarshal(data, &one); err != nil || one.Kty == "" {
			return nil
		}
		keys = []jwk{one}
	}
	var hits []Hit
	searchFrom := 0
	for _, k := range keys {
		line := 0
		if i := bytes.Index(data[searchFrom:], []byte(`"kty"`)); i >= 0 {
			line = lineOf(data, searchFrom+i)
			searchFrom += i + 5
		}
		if strings.TrimSpace(k.Kty) == "" {
			continue // not a JWK
		}
		bits := 0
		if strings.EqualFold(k.Kty, "RSA") {
			bits = new(big.Int).SetBytes(b64urlLen(k.N)).BitLen()
		}
		a := policy.JOSE(k.Kty, k.Crv, k.Alg, bits)
		label := strings.TrimSpace(fmt.Sprintf("kid=%s", k.Kid))
		if k.D != "" {
			hits = append(hits, Hit{
				Rule: "private-key-committed", Class: finding.ClassCredential, Kind: KindPrivateKey,
				Title: "Private JWK committed (" + a.Name + ", " + label + ")", Algorithm: a, Line: line,
				Evidence: map[string]string{"kid": k.Kid, "key": "jwk:" + k.Kid + ":" + k.Kty + k.Crv},
			})
			continue
		}
		use := "signature"
		if strings.EqualFold(k.Use, "enc") || strings.HasPrefix(strings.ToUpper(k.Alg), "ECDH-ES") || strings.HasPrefix(strings.ToUpper(k.Alg), "RSA-OAEP") {
			use = "encryption"
		}
		hits = append(hits, Hit{
			Rule: "jwks-classical", Class: finding.ClassSigning, Kind: KindSigning,
			Title: fmt.Sprintf("JWK %s key uses %s (%s)", use, a.Name, label), Algorithm: a, Line: line,
			Evidence: map[string]string{"kid": k.Kid, "use": use, "alg": k.Alg, "key": "jwk:" + k.Kid + ":" + k.Kty + k.Crv + k.Alg},
		})
	}
	return hits
}

var reJWE = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)

func matchJWE(p string, data []byte) bool { return bytes.Contains(data, []byte("eyJ")) }

func detectJWE(p string, data []byte) []Hit {
	type agg struct {
		a     policy.Algo
		line  int
		count int
	}
	groups := map[string]*agg{}
	var order []string
	for _, m := range reJWE.FindAllIndex(data, 200) {
		tok := string(data[m[0]:m[1]])
		parts := strings.Split(tok, ".")
		if len(parts) != 5 {
			continue
		}
		var hdr struct {
			Alg string `json:"alg"`
			Enc string `json:"enc"`
			Epk struct {
				Kty string `json:"kty"`
				Crv string `json:"crv"`
			} `json:"epk"`
		}
		if json.Unmarshal(b64urlLen(parts[0]), &hdr) != nil || hdr.Enc == "" {
			continue
		}
		var a policy.Algo
		alg := strings.ToUpper(hdr.Alg)
		switch {
		case strings.HasPrefix(alg, "ECDH-ES"):
			a = policy.JOSE(hdr.Epk.Kty, hdr.Epk.Crv, "", 0)
			a.Name = hdr.Alg + " " + a.Name
		case strings.HasPrefix(alg, "RSA"):
			a = policy.RSA(policy.RoundRSABits(len(b64urlLen(parts[1])) * 8))
			a.Name = hdr.Alg + " " + a.Name
		default:
			continue // direct/key-wrap/PBES2: symmetric
		}
		if !a.Weak() && a.Status != policy.Unknown {
			continue
		}
		g, ok := groups[a.Name]
		if !ok {
			g = &agg{a: a, line: lineOf(data, m[0])}
			groups[a.Name] = g
			order = append(order, a.Name)
		}
		g.count++
	}
	var hits []Hit
	for _, k := range order {
		g := groups[k]
		hits = append(hits, Hit{
			Rule: "jwe-ecdh-classical", Class: finding.ClassStored, Kind: KindCiphertext,
			Title:     fmt.Sprintf("%d JWE token(s) encrypted with %s", g.count, g.a.Name),
			Algorithm: g.a, Line: g.line,
			Evidence: map[string]string{"count": fmt.Sprint(g.count), "key": "jwe:" + g.a.Name},
		})
	}
	return hits
}

func matchWireGuard(p string, data []byte) bool {
	l := bytes.ToLower(data)
	return bytes.Contains(l, []byte("[interface]")) && bytes.Contains(l, []byte("privatekey"))
}

var reWGKey = regexp.MustCompile(`^[A-Za-z0-9+/]{42,43}=$`)

func detectWireGuard(p string, data []byte) []Hit {
	section := ""
	peers, withPSK := 0, 0
	privLine := 0
	inPeerHasPSK := false
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	flushPeer := func() {
		if section == "peer" {
			peers++
			if inPeerHasPSK {
				withPSK++
			}
		}
	}
	for i, raw := range lines {
		t := strings.TrimSpace(raw)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			flushPeer()
			section = strings.ToLower(strings.TrimSpace(t[1 : len(t)-1]))
			inPeerHasPSK = false
			continue
		}
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		switch {
		case section == "interface" && k == "privatekey" && reWGKey.MatchString(v):
			privLine = i + 1
		case section == "peer" && k == "presharedkey" && reWGKey.MatchString(v):
			inPeerHasPSK = true
		}
	}
	flushPeer()
	curve := withName2(policy.Lookup("curve25519"), "WireGuard Curve25519")
	var hits []Hit
	if privLine > 0 {
		hits = append(hits, Hit{
			Rule: "private-key-committed", Class: finding.ClassCredential, Kind: KindPrivateKey,
			Title: "WireGuard private key committed", Algorithm: curve, Line: privLine,
		})
	}
	if peers > withPSK {
		hits = append(hits, Hit{
			Rule: "wireguard-no-psk", Class: finding.ClassTransport, Kind: KindTransport,
			Title:     fmt.Sprintf("WireGuard: %d of %d peers have no PresharedKey", peers-withPSK, peers),
			Algorithm: curve, Line: 1,
			Evidence: map[string]string{"peers": fmt.Sprint(peers), "peers_with_psk": fmt.Sprint(withPSK)},
		})
	}
	return hits
}
