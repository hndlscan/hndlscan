package detect

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"regexp"
	"strings"

	"github.com/shivankur-code/hndlscan/internal/finding"
	"github.com/shivankur-code/hndlscan/internal/policy"
)

var rePGPArmor = regexp.MustCompile(`-----BEGIN PGP (MESSAGE|PUBLIC KEY BLOCK|PRIVATE KEY BLOCK)-----`)

func matchPGP(p string, data []byte) bool {
	if matchSOPS(p, data) {
		return false // SOPS files: their PGP data keys are classified by the SOPS detector
	}
	if bytes.Contains(data, []byte("-----BEGIN PGP ")) {
		return true
	}
	e := ext(p)
	return (e == ".gpg" || e == ".pgp") && len(data) > 2 && data[0]&0x80 != 0
}

func detectPGP(p string, data []byte) []Hit {
	var hits []Hit
	if locs := rePGPArmor.FindAllSubmatchIndex(data, -1); len(locs) > 0 {
		for _, loc := range locs {
			kind := string(data[loc[2]:loc[3]])
			body, err := dearmor(data[loc[1]:])
			if err != nil {
				continue
			}
			if h, ok := pgpHit(kind, body, lineOf(data, loc[0])); ok {
				hits = append(hits, h)
			}
		}
		return hits
	}
	kind := "MESSAGE"
	if len(data) > 0 {
		switch packetTag(data[0]) {
		case 6:
			kind = "PUBLIC KEY BLOCK"
		case 5:
			kind = "PRIVATE KEY BLOCK"
		}
	}
	if h, ok := pgpHit(kind, data, 1); ok {
		hits = append(hits, h)
	}
	return hits
}

func pgpHit(kind string, body []byte, line int) (Hit, bool) {
	pkts := pgpPackets(body)
	switch kind {
	case "MESSAGE":
		var algos []policy.Algo
		var recips []string
		for _, pk := range pkts {
			if pk.tag != 1 {
				continue
			}
			a, keyID := parsePKESK(pk.body)
			algos = append(algos, a)
			recips = append(recips, strings.TrimSpace(keyID+" "+a.Name))
		}
		if len(algos) == 0 {
			return Hit{}, false
		}
		w := policy.Worst(algos...)
		if !w.Weak() && w.Status != policy.Unknown {
			return Hit{}, false
		}
		return Hit{
			Rule:      "pgp-message-classical",
			Class:     finding.ClassStored,
			Kind:      KindCiphertext,
			Title:     "OpenPGP-encrypted data with a classical recipient (" + w.Name + ")",
			Algorithm: w,
			Line:      line,
			Detail:    "Any one classical recipient is enough to recover the session key.",
			Evidence:  map[string]string{"recipients": strings.Join(recips, "; ")},
		}, true
	case "PUBLIC KEY BLOCK":
		var algos []policy.Algo
		var keys []string
		for _, pk := range pkts {
			if pk.tag != 6 && pk.tag != 14 {
				continue
			}
			a := parsePGPKey(pk.body)
			algos = append(algos, a)
			role := "primary"
			if pk.tag == 14 {
				role = "subkey"
			}
			keys = append(keys, role+": "+a.Name)
		}
		if len(algos) == 0 {
			return Hit{}, false
		}
		w := policy.Worst(algos...)
		return Hit{
			Rule:      "pgp-key-classical",
			Class:     finding.ClassSigning,
			Kind:      KindSigning,
			Title:     "OpenPGP public key uses " + w.Name,
			Algorithm: w,
			Line:      line,
			Evidence:  map[string]string{"keys": strings.Join(keys, "; ")},
		}, true
	case "PRIVATE KEY BLOCK":
		a := policy.Algo{Name: "OpenPGP private key", Status: policy.Unknown}
		for _, pk := range pkts {
			if pk.tag == 5 {
				a = parsePGPKey(pk.body)
				break
			}
		}
		return Hit{
			Rule:      "private-key-committed",
			Class:     finding.ClassCredential,
			Kind:      KindPrivateKey,
			Title:     "OpenPGP private key committed (" + a.Name + ")",
			Algorithm: a,
			Line:      line,
		}, true
	}
	return Hit{}, false
}

// dearmor decodes the first ASCII-armored block body starting after the
// BEGIN line.
func dearmor(rest []byte) ([]byte, error) {
	lines := strings.Split(strings.ReplaceAll(string(rest), "\r\n", "\n"), "\n")
	i := 0
	if i < len(lines) && strings.TrimSpace(lines[i]) == "" {
		i++
	}
	// Optional armor headers end at the first blank line.
	for j := i; j < len(lines) && j < i+20; j++ {
		t := strings.TrimSpace(lines[j])
		if t == "" {
			i = j + 1
			break
		}
		if !strings.Contains(t, ": ") {
			break
		}
	}
	var b strings.Builder
	for ; i < len(lines); i++ {
		t := strings.TrimSpace(lines[i])
		if strings.HasPrefix(t, "-----END") || (strings.HasPrefix(t, "=") && len(t) == 5) {
			break
		}
		b.WriteString(t)
	}
	if b.Len() == 0 {
		return nil, fmt.Errorf("empty armor")
	}
	return base64.StdEncoding.DecodeString(b.String())
}

type pgpPacket struct {
	tag  int
	body []byte
}

func packetTag(b byte) int {
	if b&0x80 == 0 {
		return -1
	}
	if b&0x40 != 0 {
		return int(b & 0x3f)
	}
	return int(b>>2) & 0x0f
}

// pgpPackets parses packets until the first data packet or malformed input.
func pgpPackets(b []byte) []pgpPacket {
	var out []pgpPacket
	for len(b) > 1 && len(out) < 64 {
		h := b[0]
		tag := packetTag(h)
		if tag < 0 {
			break
		}
		var n, hl int
		if h&0x40 != 0 {
			o := int(b[1])
			switch {
			case o < 192:
				n, hl = o, 2
			case o < 224:
				if len(b) < 3 {
					return out
				}
				n, hl = ((o-192)<<8)+int(b[2])+192, 3
			case o == 255:
				if len(b) < 6 {
					return out
				}
				n, hl = int(b[2])<<24|int(b[3])<<16|int(b[4])<<8|int(b[5]), 6
			default:
				return out // partial body: only used by data packets
			}
		} else {
			switch h & 3 {
			case 0:
				n, hl = int(b[1]), 2
			case 1:
				if len(b) < 3 {
					return out
				}
				n, hl = int(b[1])<<8|int(b[2]), 3
			case 2:
				if len(b) < 5 {
					return out
				}
				n, hl = int(b[1])<<24|int(b[2])<<16|int(b[3])<<8|int(b[4]), 5
			default:
				return out
			}
		}
		switch tag {
		case 8, 9, 11, 18, 20:
			return out
		}
		if n < 0 || hl+n > len(b) {
			return out
		}
		out = append(out, pgpPacket{tag, b[hl : hl+n]})
		b = b[hl+n:]
	}
	return out
}

func mpiBits(b []byte) int {
	if len(b) < 2 {
		return 0
	}
	return int(b[0])<<8 | int(b[1])
}

func parsePKESK(body []byte) (policy.Algo, string) {
	if len(body) < 2 {
		return policy.Algo{Name: "malformed PKESK", Status: policy.Unknown}, ""
	}
	var algo byte
	var rest []byte
	keyID := ""
	switch body[0] {
	case 3:
		if len(body) < 10 {
			return policy.Algo{Name: "malformed PKESK", Status: policy.Unknown}, ""
		}
		keyID = strings.ToUpper(hex.EncodeToString(body[1:9]))
		algo, rest = body[9], body[10:]
	case 6:
		n := int(body[1])
		if len(body) < 3+n {
			return policy.Algo{Name: "malformed PKESK", Status: policy.Unknown}, ""
		}
		if n > 1 {
			keyID = strings.ToUpper(hex.EncodeToString(body[3 : 2+n]))
		}
		algo, rest = body[2+n], body[3+n:]
	default:
		return policy.Algo{Name: fmt.Sprintf("PKESK v%d", body[0]), Status: policy.Unknown}, ""
	}
	switch algo {
	case 1, 2:
		return policy.RSA(policy.RoundRSABits(mpiBits(rest))), keyID
	case 16:
		return policy.Lookup("elgamal"), keyID
	case 18:
		return ecdhPointAlgo((mpiBits(rest) + 7) / 8), keyID
	}
	return pgpAlgoID(algo), keyID
}

// ecdhPointAlgo infers the curve from the size of the ephemeral ECDH point.
func ecdhPointAlgo(n int) policy.Algo {
	switch n {
	case 33:
		return withName2(policy.Lookup("curve25519"), "ECDH Curve25519")
	case 65:
		a := policy.Lookup("p-256")
		a.Name = "ECDH 256-bit curve (P-256/brainpoolP256r1/secp256k1)"
		return a
	case 57:
		return withName2(policy.Lookup("x448"), "ECDH X448")
	case 97:
		return withName2(policy.Lookup("p-384"), "ECDH 384-bit curve (P-384/brainpoolP384r1)")
	case 129:
		return withName2(policy.Lookup("brainpoolp512r1"), "ECDH brainpoolP512r1")
	case 133:
		return withName2(policy.Lookup("p-521"), "ECDH P-521")
	}
	return policy.Algo{Name: "ECDH (curve unknown)", Status: policy.Unknown}
}

func withName2(a policy.Algo, n string) policy.Algo { a.Name = n; return a }

// pgpAlgoID classifies algorithm IDs that do not need key material.
func pgpAlgoID(id byte) policy.Algo {
	switch id {
	case 17:
		return policy.Lookup("dsa")
	case 16, 20:
		return policy.Lookup("elgamal")
	case 25:
		return withName2(policy.Lookup("x25519"), "X25519")
	case 26:
		return withName2(policy.Lookup("x448"), "X448")
	case 27:
		return withName2(policy.Lookup("ed25519"), "Ed25519")
	case 28:
		return withName2(policy.Lookup("ed448"), "Ed448")
	case 30, 31, 32, 33, 34, 35, 36:
		return policy.Algo{Name: fmt.Sprintf("OpenPGP PQC algorithm %d", id), Status: policy.PostQuantum}
	}
	return policy.Algo{Name: fmt.Sprintf("OpenPGP algorithm %d", id), Status: policy.Unknown}
}

var pgpCurveOIDs = map[string]string{
	"2b060104019755010501": "curve25519",
	"2b06010401da470f01":   "ed25519",
	"2b6570":               "ed25519",
	"2b656e":               "x25519",
	"2b656f":               "x448",
	"2b6571":               "ed448",
	"2a8648ce3d030107":     "p-256",
	"2b81040022":           "p-384",
	"2b81040023":           "p-521",
	"2b8104000a":           "secp256k1",
	"2b2403030208010107":   "brainpoolp256r1",
	"2b240303020801010b":   "brainpoolp384r1",
	"2b240303020801010d":   "brainpoolp512r1",
}

func parsePGPKey(body []byte) policy.Algo {
	if len(body) < 6 {
		return policy.Algo{Name: "malformed key", Status: policy.Unknown}
	}
	var algo byte
	var rest []byte
	switch body[0] {
	case 2, 3:
		if len(body) < 8 {
			return policy.Algo{Name: "malformed key", Status: policy.Unknown}
		}
		algo, rest = body[7], body[8:]
	case 4:
		algo, rest = body[5], body[6:]
	case 5, 6:
		if len(body) < 10 {
			return policy.Algo{Name: "malformed key", Status: policy.Unknown}
		}
		algo, rest = body[5], body[10:]
	default:
		return policy.Algo{Name: fmt.Sprintf("key v%d", body[0]), Status: policy.Unknown}
	}
	switch algo {
	case 1, 2, 3:
		if len(rest) >= 2 {
			n := (mpiBits(rest) + 7) / 8
			if len(rest) >= 2+n {
				return policy.RSA(new(big.Int).SetBytes(rest[2 : 2+n]).BitLen())
			}
		}
		return policy.RSA(0)
	case 18, 19, 22:
		if len(rest) < 1 || len(rest) < 1+int(rest[0]) {
			return policy.Algo{Name: "ECC (curve unknown)", Status: policy.Unknown}
		}
		oid := hex.EncodeToString(rest[1 : 1+int(rest[0])])
		if c, ok := pgpCurveOIDs[oid]; ok {
			kind := map[byte]string{18: "ECDH", 19: "ECDSA", 22: "EdDSA"}[algo]
			return withName2(policy.Lookup(c), kind+" "+policy.Lookup(c).Name)
		}
		return policy.Algo{Name: "ECC OID " + oid, Status: policy.Unknown}
	}
	return pgpAlgoID(algo)
}
