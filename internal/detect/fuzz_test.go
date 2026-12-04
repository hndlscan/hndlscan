package detect

import (
	"encoding/base64"
	"testing"
)

// FuzzDetectors runs every detector directly, without the recover() in Run,
// so any panic is reported as a fuzz failure.
func FuzzDetectors(f *testing.F) {
	seeds := []struct {
		path string
		data string
	}{
		{"s.yaml", sopsMixed},
		{".env", "A=ENC[AES256_GCM,data:a]\nsops_age__list_0__map_recipient=" + x25519Recipient + "\nsops_mac=x\n"},
		{".sops.yaml", "creation_rules:\n  - age: " + x25519Recipient + "\n"},
		{"f.age", "age-encryption.org/v1\n-> X25519 a\nb\n--- c\n"},
		{"m.asc", "-----BEGIN PGP MESSAGE-----\n\n" + base64.StdEncoding.EncodeToString(newPkt(1, pkeskV3(18, ecdhPoint(33, 0x40)))) + "\n-----END PGP MESSAGE-----\n"},
		{"m.gpg", string(newPkt(6, v4Key(22, oidField("2b06010401da470f01"))))},
		{"authorized_keys", "ssh-ed25519 " + sshBlob([]byte("ssh-ed25519"), make([]byte, 32)) + "\n"},
		{"k.pem", "-----BEGIN OPENSSH PRIVATE KEY-----\n" + base64.StdEncoding.EncodeToString(opensshPrivate("none", append(sshStr([]byte("ssh-rsa")), sshStr([]byte{1})...))) + "\n-----END OPENSSH PRIVATE KEY-----\n"},
		{"jwks.json", `{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB"}]}`},
		{"t.txt", jwe(`{"alg":"ECDH-ES","enc":"A256GCM","epk":{"kty":"OKP","crv":"X25519"}}`, 0)},
		{"wg0.conf", "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n[Peer]\n"},
	}
	for _, s := range seeds {
		f.Add(s.path, []byte(s.data))
	}
	f.Fuzz(func(t *testing.T, path string, data []byte) {
		for _, d := range detectors {
			if d.Match(path, data) {
				for _, h := range d.Run(path, data) {
					if h.Rule == "" || h.Algorithm.Name == "" || h.Line < 0 {
						t.Fatalf("%s: malformed hit %+v", d.Name, h)
					}
				}
			}
		}
	})
}

func FuzzPGPPackets(f *testing.F) {
	f.Add(newPkt(1, pkeskV3(18, ecdhPoint(65, 0x04))))
	f.Add(append(oldPkt(1, 1, pkeskV3(1, rsaMPI(2048))), newPkt(18, []byte{1})...))
	f.Add(newPkt(6, append([]byte{6, 0, 0, 0, 0, 27, 0, 0, 0, 32}, make([]byte, 32)...)))
	f.Add([]byte{0xC1, 0xFF, 0x7F, 0xFF, 0xFF, 0xFF})
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, p := range pgpPackets(data) {
			parsePKESK(p.body)
			parsePGPKey(p.body)
		}
		_, _ = dearmor(data)
		_ = pgpRecipientAlgo(string(data))
	})
}

func FuzzSSHBlobs(f *testing.F) {
	f.Add(append(sshStr([]byte("ssh-rsa")), append(sshStr([]byte{1, 0, 1}), sshStr(make([]byte, 256))...)...))
	f.Add(opensshPrivate("none", append(sshStr([]byte("ssh-ed25519")), sshStr(make([]byte, 32))...)))
	f.Add([]byte{0xFF, 0xFF, 0xFF, 0xFF})
	f.Fuzz(func(t *testing.T, data []byte) {
		SSHKeyBlob(data)
		parseOpenSSHPrivate(data)
		parseOpenSSHPrivate(append([]byte("openssh-key-v1\x00"), data...))
	})
}

func FuzzSOPSParsers(f *testing.F) {
	f.Add([]byte(sopsMixed))
	f.Add([]byte("a=ENC[x]\nsops_pgp__list_0__map_enc=-----BEGIN PGP MESSAGE-----\\n\\nAAAA\\n-----END PGP MESSAGE-----\nsops_pgp__list_0__map_fp=AB\n"))
	f.Add([]byte("sops:\n  age: [{recipient: age1}]\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if info, ok := parseSOPSStructured(data); ok {
			sopsHits(info)
		}
		sopsHits(parseSOPSFlat(data))
		for _, r := range []string{string(data), "age1" + string(data)} {
			ClassifyAgeRecipient(r)
		}
	})
}
