package detect

import (
	"bufio"
	"bytes"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/hndlscan/hndlscan/internal/finding"
	"github.com/hndlscan/hndlscan/internal/policy"
)

// ClassifyAgeRecipient classifies an age recipient string by its Bech32
// human-readable part. The data charset never contains '1', so the last '1'
// is always the separator.
func ClassifyAgeRecipient(r string) policy.Algo {
	r = strings.ToLower(strings.TrimSpace(r))
	i := strings.LastIndex(r, "1")
	if i <= 0 || !strings.HasPrefix(r, "age1") && r[:i] != "age" {
		return policy.Algo{Name: "age recipient (unrecognized)", Status: policy.Unknown}
	}
	switch hrp := r[:i]; hrp {
	case "age":
		return policy.Algo{Name: "age X25519", Status: policy.Vulnerable, Note: policy.Lookup("x25519").Note}
	case "age1pq":
		return policy.Algo{Name: "age ML-KEM-768+X25519 (age1pq)", Status: policy.PostQuantum}
	case "age1tagpq":
		return policy.Algo{Name: "age ML-KEM-768+P-256 tag (age1tagpq)", Status: policy.PostQuantum}
	case "age1tag":
		return policy.Algo{Name: "age P-256 tag (hardware)", Status: policy.Vulnerable, Note: policy.Lookup("p-256").Note}
	case "age1yubikey", "age1tpm", "age1se":
		return policy.Algo{Name: "age " + strings.TrimPrefix(hrp, "age1") + " plugin (P-256)", Status: policy.Vulnerable, Note: policy.Lookup("p-256").Note}
	case "age1ledger":
		return policy.Algo{Name: "age ledger plugin (secp256k1)", Status: policy.Vulnerable, Note: policy.Lookup("secp256k1").Note}
	case "age1tlock":
		return policy.Algo{Name: "age tlock plugin (BLS12-381 pairing)", Status: policy.Vulnerable, Note: "pairing-based cryptography is excluded by the NSA 2026-12-02 advisory"}
	case "age1sntrup761x25519":
		return policy.Algo{Name: "age sntrup761x25519 plugin", Status: policy.PostQuantum}
	case "age1fido2prf", "age1fido":
		return policy.Algo{Name: "age " + strings.TrimPrefix(hrp, "age1") + " plugin (symmetric)", Status: policy.Symmetric}
	default:
		return policy.Algo{Name: "age plugin " + strings.TrimPrefix(hrp, "age1"), Status: policy.Unknown, Note: "check which key agreement the plugin uses"}
	}
}

func abbreviate(s string) string {
	if len(s) <= 20 {
		return s
	}
	return s[:12] + "…" + s[len(s)-6:]
}

func matchSOPS(p string, data []byte) bool {
	return bytes.Contains(data, []byte("ENC[")) && bytes.Contains(data, []byte("sops"))
}

type sopsInfo struct {
	age     []recipient
	pgp     []recipient
	others  []string
	secrets []string
	isSOPS  bool
}

type recipient struct {
	value string
	line  int
	enc   string // SOPS "enc" field: the wrapped data key (OpenPGP message for pgp)
}

// pgpRecipientAlgo reads the algorithm from a SOPS pgp entry's wrapped data
// key, which is an armored OpenPGP message. No decryption is involved.
func pgpRecipientAlgo(enc string) policy.Algo {
	enc = strings.ReplaceAll(enc, `\n`, "\n")
	i := strings.Index(enc, "-----BEGIN PGP MESSAGE-----")
	if i < 0 {
		return policy.Algo{Name: "OpenPGP (algorithm unknown)", Status: policy.Unknown}
	}
	body, err := dearmor([]byte(enc[i+len("-----BEGIN PGP MESSAGE-----"):]))
	if err != nil {
		return policy.Algo{Name: "OpenPGP (algorithm unknown)", Status: policy.Unknown}
	}
	var algos []policy.Algo
	for _, pk := range pgpPackets(body) {
		if pk.tag == 1 {
			a, _ := parsePKESK(pk.body)
			algos = append(algos, a)
		}
	}
	if len(algos) == 0 {
		return policy.Algo{Name: "OpenPGP (algorithm unknown)", Status: policy.Unknown}
	}
	a := policy.Worst(algos...)
	a.Name = "OpenPGP " + a.Name
	return a
}

func detectSOPS(p string, data []byte) []Hit {
	info, ok := parseSOPSStructured(data)
	if !ok {
		info = parseSOPSFlat(data)
	}
	if !info.isSOPS {
		return nil
	}
	return sopsHits(info)
}

func sopsHits(info sopsInfo) []Hit {
	type rec struct {
		r     recipient
		a     policy.Algo
		isAge bool
	}
	var all []rec
	for _, r := range info.age {
		all = append(all, rec{r, ClassifyAgeRecipient(r.value), true})
	}
	for _, r := range info.pgp {
		all = append(all, rec{r, pgpRecipientAlgo(r.enc), false})
	}
	var weak, strong, unknownPGP []string
	var algos []policy.Algo
	firstWeakLine, weakAge := 0, false
	for _, x := range all {
		label := fmt.Sprintf("%s (%s)", abbreviate(x.r.value), x.a.Name)
		switch {
		case x.a.Weak():
			weak = append(weak, label)
			algos = append(algos, x.a)
			weakAge = weakAge || x.isAge
			if firstWeakLine == 0 {
				firstWeakLine = x.r.line
			}
		case !x.isAge && x.a.Status == policy.Unknown:
			unknownPGP = append(unknownPGP, x.r.value)
		default:
			strong = append(strong, label)
		}
	}
	others := append(append([]string{}, info.others...), strong...)
	if len(weak) > 0 {
		total := len(info.age) + len(info.pgp) + len(info.others)
		w := policy.Worst(algos...)
		ev := map[string]string{"classical_recipients": strings.Join(weak, ", ")}
		if len(others) > 0 {
			ev["other_recipients"] = strings.Join(others, ", ")
		}
		rule := "sops-pgp-recipient"
		if weakAge {
			rule = "sops-age-x25519"
		}
		kind := "age"
		if !weakAge {
			kind = "PGP"
		}
		return []Hit{{
			Rule:      rule,
			Class:     finding.ClassStored,
			Kind:      KindCiphertext,
			Title:     "SOPS file encrypted to a classical " + kind + " recipient (" + w.Name + ")",
			Algorithm: w,
			Secrets:   info.secrets,
			Line:      firstWeakLine,
			Detail:    fmt.Sprintf("%d of %d recipients are classical; any single recipient can decrypt every value.", len(weak), total),
			Evidence:  ev,
		}}
	}
	if len(unknownPGP) > 0 {
		return []Hit{{
			Rule:      "sops-pgp-recipient",
			Class:     finding.ClassStored,
			Kind:      KindCiphertext,
			Title:     "SOPS file encrypted to PGP recipient(s); key algorithm not verified",
			Algorithm: policy.Algo{Name: "OpenPGP (algorithm unknown)", Status: policy.Unknown, Note: "cv25519/nistp256 subkeys are vulnerable; RSA < 3072 is legacy"},
			Secrets:   info.secrets,
			Line:      info.pgp[0].line,
			Evidence:  map[string]string{"pgp_fingerprints": strings.Join(unknownPGP, ", ")},
		}}
	}
	return nil
}

// parseSOPSStructured reads every document in the file. SOPS encrypts each
// document of a multi-document YAML file and repeats the metadata in each one.
func parseSOPSStructured(data []byte) (sopsInfo, bool) {
	var info sopsInfo
	seen := map[string]bool{}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var root yaml.Node
		// On a syntax error keep what the earlier documents gave us.
		if err := dec.Decode(&root); err != nil {
			break
		}
		if root.Kind != yaml.DocumentNode || len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
			continue
		}
		m := root.Content[0]
		var doc sopsInfo
		for i := 0; i+1 < len(m.Content); i += 2 {
			k, v := m.Content[i], m.Content[i+1]
			if k.Value == "sops" && v.Kind == yaml.MappingNode {
				doc.isSOPS = true
				collectSOPSRecipients(v, &doc)
				continue
			}
			collectENC(v, k.Value, &doc.secrets)
		}
		if !doc.isSOPS {
			continue
		}
		info.isSOPS = true
		info.secrets = append(info.secrets, doc.secrets...)
		for _, r := range doc.age {
			if !seen["age "+r.value] {
				seen["age "+r.value] = true
				info.age = append(info.age, r)
			}
		}
		for _, r := range doc.pgp {
			if !seen["pgp "+r.value] {
				seen["pgp "+r.value] = true
				info.pgp = append(info.pgp, r)
			}
		}
		for _, o := range doc.others {
			if !seen["other "+o] {
				seen["other "+o] = true
				info.others = append(info.others, o)
			}
		}
	}
	return info, info.isSOPS
}

func collectSOPSRecipients(n *yaml.Node, info *sopsInfo) {
	if n.Kind != yaml.MappingNode {
		if n.Kind == yaml.SequenceNode {
			for _, c := range n.Content {
				collectSOPSRecipients(c, info)
			}
		}
		return
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		switch k.Value {
		case "age":
			for _, e := range seqOrNil(v) {
				if r := mapValue(e, "recipient"); r != nil && r.Value != "" {
					info.age = append(info.age, recipient{value: r.Value, line: r.Line})
				}
			}
		case "pgp":
			for _, e := range seqOrNil(v) {
				if r := mapValue(e, "fp"); r != nil && r.Value != "" {
					rc := recipient{value: r.Value, line: r.Line}
					if enc := mapValue(e, "enc"); enc != nil {
						rc.enc = enc.Value
					}
					info.pgp = append(info.pgp, rc)
				}
			}
		case "kms", "gcp_kms", "azure_kv", "hc_vault":
			if v.Kind == yaml.SequenceNode && len(v.Content) > 0 {
				info.others = append(info.others, fmt.Sprintf("%s×%d", k.Value, len(v.Content)))
			}
		case "key_groups":
			collectSOPSRecipients(v, info)
		}
	}
}

func seqOrNil(n *yaml.Node) []*yaml.Node {
	if n != nil && n.Kind == yaml.SequenceNode {
		return n.Content
	}
	return nil
}

func mapValue(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

func collectENC(n *yaml.Node, prefix string, out *[]string) {
	switch n.Kind {
	case yaml.ScalarNode:
		if strings.HasPrefix(n.Value, "ENC[") {
			*out = append(*out, prefix)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			collectENC(n.Content[i+1], prefix+"."+n.Content[i].Value, out)
		}
	case yaml.SequenceNode:
		for i, c := range n.Content {
			collectENC(c, fmt.Sprintf("%s[%d]", prefix, i), out)
		}
	case yaml.AliasNode, yaml.DocumentNode:
		for _, c := range n.Content {
			collectENC(c, prefix, out)
		}
	}
}

// parseSOPSFlat handles dotenv and INI encodings, where SOPS metadata is
// flattened into keys such as sops_age__list_0__map_recipient.
func parseSOPSFlat(data []byte) sopsInfo {
	var info sopsInfo
	pgpEnc := map[string]string{}
	pgpIdx := map[string]int{}
	section := ""
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	line := 0
	for sc.Scan() {
		line++
		t := strings.TrimSpace(sc.Text())
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			section = strings.TrimSpace(t[1 : len(t)-1])
			continue
		}
		k, v, ok := cutKV(t)
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		lk := strings.ToLower(k)
		isMeta := strings.HasPrefix(lk, "sops_") || section == "sops"
		switch {
		case isMeta && strings.Contains(lk, "age__list_") && strings.HasSuffix(lk, "__map_recipient"):
			info.isSOPS = true
			info.age = append(info.age, recipient{value: v, line: line})
		case isMeta && strings.Contains(lk, "pgp__list_") && strings.HasSuffix(lk, "__map_fp"):
			info.isSOPS = true
			info.pgp = append(info.pgp, recipient{value: v, line: line})
			if enc, ok := pgpEnc[strings.TrimSuffix(lk, "__map_fp")]; ok {
				info.pgp[len(info.pgp)-1].enc = enc
			}
			pgpIdx[strings.TrimSuffix(lk, "__map_fp")] = len(info.pgp) - 1
		case isMeta && strings.Contains(lk, "pgp__list_") && strings.HasSuffix(lk, "__map_enc"):
			k := strings.TrimSuffix(lk, "__map_enc")
			pgpEnc[k] = v
			if i, ok := pgpIdx[k]; ok {
				info.pgp[i].enc = v
			}
		case isMeta && (strings.HasSuffix(lk, "__map_arn") || strings.HasSuffix(lk, "__map_resource_id") || strings.HasSuffix(lk, "__map_vault_url")):
			info.isSOPS = true
			info.others = append(info.others, "cloud-kms")
		case isMeta && (lk == "sops_mac" || lk == "mac" || lk == "sops_lastmodified" || lk == "lastmodified"):
			info.isSOPS = true
		case !isMeta && strings.HasPrefix(v, "ENC["):
			name := k
			if section != "" {
				name = section + "." + k
			}
			info.secrets = append(info.secrets, name)
		}
	}
	return info
}

func cutKV(t string) (string, string, bool) {
	i := strings.IndexAny(t, "=:")
	if i <= 0 {
		return "", "", false
	}
	k := strings.TrimSpace(t[:i])
	k = strings.TrimPrefix(k, "export ")
	return strings.TrimSpace(k), strings.TrimSpace(t[i+1:]), true
}

func matchSOPSConfig(p string, data []byte) bool {
	b := base(p)
	return (b == ".sops.yaml" || b == ".sops.yml") && bytes.Contains(data, []byte("age"))
}

func detectSOPSConfig(p string, data []byte) []Hit {
	var root yaml.Node
	if yaml.Unmarshal(data, &root) != nil || len(root.Content) == 0 {
		return nil
	}
	rulesNode := mapValue(root.Content[0], "creation_rules")
	var hits []Hit
	for idx, rule := range seqOrNil(rulesNode) {
		var recs []recipient
		collectConfigAge(rule, &recs)
		var weak []string
		var algos []policy.Algo
		line := 0
		for _, r := range recs {
			a := ClassifyAgeRecipient(r.value)
			if a.Weak() {
				weak = append(weak, abbreviate(r.value))
				algos = append(algos, a)
				if line == 0 {
					line = r.line
				}
			}
		}
		if len(weak) == 0 {
			continue
		}
		ev := map[string]string{"classical_recipients": strings.Join(weak, ", "), "rule_index": fmt.Sprint(idx)}
		if pr := mapValue(rule, "path_regex"); pr != nil {
			ev["path_regex"] = pr.Value
		}
		hits = append(hits, Hit{
			Rule:      "sops-config-classical",
			Class:     finding.ClassStored,
			Kind:      KindConfig,
			Title:     ".sops.yaml creation rule encrypts new files to classical age recipients",
			Algorithm: policy.Worst(algos...),
			Line:      line,
			Evidence:  ev,
		})
	}
	return hits
}

func collectConfigAge(n *yaml.Node, out *[]recipient) {
	if n == nil {
		return
	}
	switch n.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if k.Value == "age" {
				switch v.Kind {
				case yaml.ScalarNode:
					for _, s := range strings.Split(v.Value, ",") {
						if s = strings.TrimSpace(s); s != "" {
							*out = append(*out, recipient{value: s, line: v.Line})
						}
					}
				case yaml.SequenceNode:
					for _, c := range v.Content {
						if c.Kind == yaml.ScalarNode {
							*out = append(*out, recipient{value: strings.TrimSpace(c.Value), line: c.Line})
						}
					}
				}
				continue
			}
			collectConfigAge(v, out)
		}
	case yaml.SequenceNode:
		for _, c := range n.Content {
			collectConfigAge(c, out)
		}
	}
}
