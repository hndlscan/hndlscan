package detect

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"strings"

	"github.com/shivankur-code/hndlscan/internal/finding"
	"github.com/shivankur-code/hndlscan/internal/policy"
)

const (
	ageHeader     = "age-encryption.org/v1"
	ageArmorBegin = "-----BEGIN AGE ENCRYPTED FILE-----"
	ageArmorEnd   = "-----END AGE ENCRYPTED FILE-----"
)

func matchAge(p string, data []byte) bool {
	t := bytes.TrimLeft(data, " \t\r\n")
	return bytes.HasPrefix(t, []byte(ageHeader)) || bytes.HasPrefix(t, []byte(ageArmorBegin))
}

// ClassifyAgeStanza classifies an age header stanza type. It mirrors the
// classic/post-quantum tables in filippo.io/age/internal/inspect.
func ClassifyAgeStanza(t string) policy.Algo {
	switch t {
	case "X25519":
		return withNote("age X25519", policy.Vulnerable, "x25519")
	case "ssh-ed25519":
		return withNote("age ssh-ed25519 (X25519 key agreement)", policy.Vulnerable, "x25519")
	case "p256tag", "p256tagv2", "piv-p256", "tpm-ecc":
		return withNote("age "+t+" (P-256)", policy.Vulnerable, "p-256")
	case "ledger-k256":
		return withNote("age ledger-k256 (secp256k1)", policy.Vulnerable, "secp256k1")
	case "tlock":
		return policy.Algo{Name: "age tlock (BLS12-381 pairing)", Status: policy.Vulnerable, Note: "pairing-based cryptography is excluded by the NSA 2026-12-02 advisory"}
	case "mlkem768x25519", "mlkem768p256tag", "mlkem768p256tagv2", "sntrup761x25519":
		return policy.Algo{Name: "age " + t, Status: policy.PostQuantum}
	case "scrypt", "age-encryption.org/fido2prf", "fido":
		return policy.Algo{Name: "age " + t + " (symmetric)", Status: policy.Symmetric}
	case "ssh-rsa":
		return policy.Algo{Name: "age ssh-rsa (size unknown)", Status: policy.Unknown, Note: "RSA >= 3072 is interim, below is legacy"}
	case "gpg-v1", "resign-pkesk-v1":
		return policy.Algo{Name: "age " + t + " (OpenPGP, ECC or RSA)", Status: policy.Unknown, Note: "depends on the OpenPGP key"}
	}
	return policy.Algo{Name: "age stanza " + t, Status: policy.Unknown}
}

func withNote(name string, s policy.Status, ref string) policy.Algo {
	return policy.Algo{Name: name, Status: s, Note: policy.Lookup(ref).Note}
}

func detectAge(p string, data []byte) []Hit {
	t := bytes.TrimLeft(data, " \t\r\n")
	if bytes.HasPrefix(t, []byte(ageArmorBegin)) {
		body := t[len(ageArmorBegin):]
		if i := bytes.Index(body, []byte(ageArmorEnd)); i >= 0 {
			body = body[:i]
		}
		dec, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(body)), ""))
		if err != nil {
			return nil
		}
		t = dec
	}
	var weak, rsa []policy.Algo
	var types []string
	sc := bufio.NewScanner(bytes.NewReader(t))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	first := true
	for sc.Scan() {
		line := sc.Text()
		if first {
			first = false
			if line != ageHeader {
				return nil
			}
			continue
		}
		if strings.HasPrefix(line, "---") {
			break
		}
		if !strings.HasPrefix(line, "-> ") {
			continue
		}
		f := strings.Fields(line[3:])
		if len(f) == 0 || strings.HasSuffix(f[0], "-grease") {
			continue
		}
		a := ClassifyAgeStanza(f[0])
		types = append(types, f[0])
		switch {
		case a.Weak():
			weak = append(weak, a)
		case a.Status == policy.Unknown && (f[0] == "ssh-rsa" || f[0] == "gpg-v1" || f[0] == "resign-pkesk-v1"):
			rsa = append(rsa, a)
		}
	}
	var algo policy.Algo
	switch {
	case len(weak) > 0:
		algo = policy.Worst(weak...)
	case len(rsa) > 0:
		algo = rsa[0]
	default:
		return nil
	}
	return []Hit{{
		Rule:      "age-file-classical",
		Class:     finding.ClassStored,
		Kind:      KindCiphertext,
		Title:     "age-encrypted file with a classical recipient (" + algo.Name + ")",
		Algorithm: algo,
		Line:      1,
		Detail:    "Any one classical recipient stanza is enough to decrypt the file.",
		Evidence:  map[string]string{"stanzas": strings.Join(types, ", ")},
	}}
}
