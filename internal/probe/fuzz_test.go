package probe

import (
	"bytes"
	"io"
	"testing"
)

type rw struct {
	io.Reader
	io.Writer
}

func FuzzReadKexInit(f *testing.F) {
	f.Add([]byte("SSH-2.0-OpenSSH_9.6\r\n\x00\x00\x00\x2c\x04\x14" + string(make([]byte, 16)) + "\x00\x00\x00\x05curve\x00\x00\x00\x03ed1\x00\x00\x00\x00"))
	f.Add([]byte("banner line\nSSH-2.0-x\n\xff\xff\xff\xff\x00"))
	f.Add([]byte("SSH-2.0-x\n\x00\x00\x00\x02\x05\x14"))
	f.Fuzz(func(t *testing.T, data []byte) {
		kex, hk, banner, err := readKexInit(rw{bytes.NewReader(data), io.Discard})
		if err == nil {
			sshFindings(Target{"ssh", "h", "22"}, kex, hk, banner)
		}
	})
}

func FuzzParseTarget(f *testing.F) {
	for _, s := range []string{"example.com", "https://a:1/x", "ssh://[::1]:22", "host:22", "%%%", "a://"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if tg, err := ParseTarget(s); err == nil && (tg.Host == "" || tg.Port == "" || (tg.Scheme != "tls" && tg.Scheme != "ssh")) {
			t.Fatalf("invalid target accepted: %q -> %+v", s, tg)
		}
	})
}
