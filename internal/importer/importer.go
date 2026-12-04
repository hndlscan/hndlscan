// Package importer converts third-party inventories into findings.
//
// Supported inputs:
//   - TruffleHog JSON lines (trufflehog ... --json)
//   - Gitleaks / Betterleaks JSON reports
//   - AWS IAM credential report CSV (aws iam get-credential-report)
//   - Azure app registrations JSON (az ad app list --all)
//   - GCP service account keys JSON (gcloud iam service-accounts keys list --format=json)
//   - hndlscan credential inventory CSV/JSON (any SaaS; see docs/inventory.md)
//
// Secret values present in scanner output are reduced to a truncated SHA-256
// fingerprint and then discarded.
package importer

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/shivankur-code/hndlscan/internal/finding"
	"github.com/shivankur-code/hndlscan/internal/policy"
)

// Types lists accepted --type values.
var Types = []string{"auto", "trufflehog", "gitleaks", "aws-credential-report", "azure-apps", "gcp-sa-keys", "inventory"}

// Options control credential scoring.
type Options struct {
	Now time.Time
	// Cutoff is the date from which the endpoints these credentials are sent
	// to are known to use post-quantum key exchange. Credentials last rotated
	// before it are presumed exposed. Defaults to Now (no verified cutover).
	Cutoff     time.Time
	MaxAgeDays int
}

func (o Options) norm() Options {
	if o.Now.IsZero() {
		o.Now = time.Now().UTC()
	}
	if o.Cutoff.IsZero() {
		o.Cutoff = o.Now
	}
	if o.MaxAgeDays <= 0 {
		o.MaxAgeDays = 90
	}
	return o
}

// LoadFile reads and imports a file.
func LoadFile(path, typ string, opts Options) ([]finding.Finding, string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	return Load(data, path, typ, opts)
}

// Load imports data. typ "" or "auto" auto-detects the format.
func Load(data []byte, name, typ string, opts Options) ([]finding.Finding, string, error) {
	opts = opts.norm()
	if typ == "" || typ == "auto" {
		typ = Detect(data)
		if typ == "" {
			return nil, "", fmt.Errorf("%s: could not detect format; pass --type (%s)", name, strings.Join(Types[1:], ", "))
		}
	}
	var fs []finding.Finding
	var err error
	switch typ {
	case "trufflehog":
		fs, err = trufflehog(data, name)
	case "gitleaks", "betterleaks":
		fs, err = gitleaks(data, name)
	case "aws-credential-report":
		fs, err = awsCredentialReport(data, opts)
	case "azure-apps":
		fs, err = azureApps(data, opts)
	case "gcp-sa-keys":
		fs, err = gcpKeys(data, opts)
	case "inventory":
		fs, err = inventory(data, opts)
	default:
		return nil, typ, fmt.Errorf("unknown type %q (%s)", typ, strings.Join(Types, ", "))
	}
	if err != nil {
		return nil, typ, fmt.Errorf("%s (%s): %w", name, typ, err)
	}
	for i := range fs {
		fs[i].Finalize()
	}
	finding.Sort(fs)
	return fs, typ, nil
}

// Detect guesses the input format.
func Detect(data []byte) string {
	t := bytes.TrimSpace(data)
	if len(t) == 0 {
		return ""
	}
	first := t
	if i := bytes.IndexByte(t, '\n'); i >= 0 {
		first = t[:i]
	}
	lf := strings.ToLower(string(first))
	switch {
	case strings.HasPrefix(lf, "user,arn,user_creation_time"):
		return "aws-credential-report"
	case strings.Contains(lf, "name") && strings.Contains(lf, "system") && !strings.HasPrefix(lf, "[") && !strings.HasPrefix(lf, "{"):
		return "inventory"
	case t[0] == '{' && bytes.Contains(first, []byte(`"DetectorName"`)):
		return "trufflehog"
	case t[0] == '[':
		var arr []map[string]any
		if json.Unmarshal(t, &arr) != nil || len(arr) == 0 {
			return ""
		}
		e := arr[0]
		switch {
		case has(e, "RuleID") || has(e, "ruleId"):
			return "gitleaks"
		case has(e, "appId") && (has(e, "passwordCredentials") || has(e, "keyCredentials")):
			return "azure-apps"
		case has(e, "keyType") && has(e, "validAfterTime"):
			return "gcp-sa-keys"
		case has(e, "name") && has(e, "system"):
			return "inventory"
		}
	}
	return ""
}

func has(m map[string]any, k string) bool { _, ok := m[k]; return ok }

func str(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			switch t := v.(type) {
			case string:
				return t
			case float64:
				return fmt.Sprint(int64(t))
			case bool:
				return fmt.Sprint(t)
			}
		}
	}
	return ""
}

func trufflehog(data []byte, name string) ([]finding.Finding, error) {
	var out []finding.Finding
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	n := 0
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var r map[string]any
		if err := json.Unmarshal(line, &r); err != nil {
			continue // TruffleHog also prints log lines
		}
		det := str(r, "DetectorName")
		if det == "" {
			continue
		}
		n++
		verified, _ := r["Verified"].(bool)
		fp := finding.Fingerprint(str(r, "RawV2", "Raw"))
		loc := finding.Location{System: "trufflehog:" + str(r, "SourceName")}
		if sm, ok := r["SourceMetadata"].(map[string]any); ok {
			if d, ok := sm["Data"].(map[string]any); ok {
				for _, v := range d {
					if m, ok := v.(map[string]any); ok {
						loc.Path = str(m, "file", "path", "key", "link")
						loc.Repo = str(m, "repository")
						loc.Commit = str(m, "commit")
						if l := str(m, "line"); l != "" {
							fmt.Sscan(l, &loc.Line)
						}
					}
				}
			}
		}
		p := finding.P1
		state := "unverified"
		if verified {
			p, state = finding.P0, "verified live"
		}
		out = append(out, finding.Finding{
			Rule: "credential-plaintext", Class: finding.ClassCredential, Priority: p,
			Title:     fmt.Sprintf("%s credential exposed in plaintext (%s)", det, state),
			Algorithm: policy.Algo{Name: "plaintext", Status: policy.Legacy, Note: "readable without any cryptographic attack"},
			Location:  loc, Secrets: []string{det}, Fingerprint: fp, Source: "import:trufflehog",
			Evidence: map[string]string{"detector": det, "verified": fmt.Sprint(verified)},
		})
	}
	if n == 0 {
		return nil, fmt.Errorf("no TruffleHog findings found")
	}
	return out, sc.Err()
}

func gitleaks(data []byte, name string) ([]finding.Finding, error) {
	var arr []map[string]any
	if err := json.Unmarshal(data, &arr); err != nil {
		return nil, err
	}
	if err := requireKeys(arr, "a Gitleaks/Betterleaks finding", "RuleID", "ruleId"); err != nil {
		return nil, err
	}
	var out []finding.Finding
	for _, r := range arr {
		rule := str(r, "RuleID", "ruleId")
		loc := finding.Location{Path: str(r, "File", "file"), Commit: str(r, "Commit", "commit"), System: "gitleaks"}
		if l := str(r, "StartLine", "startLine"); l != "" {
			fmt.Sscan(l, &loc.Line)
		}
		out = append(out, finding.Finding{
			Rule: "credential-plaintext", Class: finding.ClassCredential, Priority: finding.P1,
			Title:     fmt.Sprintf("%s credential exposed in plaintext (unverified)", rule),
			Algorithm: policy.Algo{Name: "plaintext", Status: policy.Legacy, Note: "readable without any cryptographic attack"},
			Location:  loc, Secrets: []string{rule}, Fingerprint: finding.Fingerprint(str(r, "Secret", "secret")),
			Source: "import:gitleaks", Evidence: map[string]string{"rule": rule, "description": str(r, "Description", "description")},
		})
	}
	return out, nil
}

var dateLayouts = []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05Z0700", "2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02"}

func parseTime(s string) time.Time {
	s = strings.TrimSpace(s)
	switch strings.ToLower(s) {
	case "", "n/a", "no_information", "not_supported", "none", "null", "never":
		return time.Time{}
	}
	for _, l := range dateLayouts {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// score decides whether a credential is presumed exposed and how urgent it is.
func score(rotated time.Time, high bool, o Options) (finding.Priority, string, bool) {
	if rotated.IsZero() {
		return finding.P2, "issue/rotation date unknown", true
	}
	if !rotated.Before(o.Cutoff) {
		return 0, "", false
	}
	age := int(o.Now.Sub(rotated).Hours() / 24)
	why := fmt.Sprintf("last rotated %s (%d days ago), before the post-quantum cutover %s", rotated.Format("2006-01-02"), age, o.Cutoff.Format("2006-01-02"))
	if high || age > o.MaxAgeDays {
		return finding.P1, why, true
	}
	return finding.P2, why, true
}

func credFinding(title, system, path, secret string, p finding.Priority, why string, ev map[string]string, src string) finding.Finding {
	return finding.Finding{
		Rule: "credential-long-lived", Class: finding.ClassCredential, Priority: p, Title: title,
		Algorithm: policy.Algo{Name: "transported over classical TLS (presumed)", Status: policy.Vulnerable, Note: "exposure assumed unless every endpoint used post-quantum key exchange since issuance"},
		Location:  finding.Location{System: system, Path: path}, Secrets: []string{secret}, Detail: why, Evidence: ev, Source: src,
	}
}

func readCSV(data []byte) ([]map[string]string, error) {
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = -1
	r.TrimLeadingSpace = true
	hdr, err := r.Read()
	if err != nil {
		return nil, err
	}
	for i := range hdr {
		hdr[i] = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(hdr[i], "\ufeff")))
	}
	var rows []map[string]string
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		m := map[string]string{}
		for i, v := range rec {
			if i < len(hdr) {
				m[hdr[i]] = strings.TrimSpace(v)
			}
		}
		rows = append(rows, m)
	}
	return rows, nil
}

func awsCredentialReport(data []byte, o Options) ([]finding.Finding, error) {
	rows, err := readCSV(data)
	if err != nil {
		return nil, err
	}
	if !csvHasColumns(data, "user", "arn", "access_key_1_active") {
		return nil, fmt.Errorf("not an AWS IAM credential report (expected columns user, arn, access_key_1_active)")
	}
	var out []finding.Finding
	for _, r := range rows {
		user := r["user"]
		for _, k := range []string{"1", "2"} {
			if r["access_key_"+k+"_active"] != "true" {
				continue
			}
			rotated := parseTime(r["access_key_"+k+"_last_rotated"])
			p, why, ok := score(rotated, user == "<root_account>", o)
			if !ok {
				continue
			}
			lastUsed := r["access_key_"+k+"_last_used_date"]
			ev := map[string]string{"last_used": lastUsed, "last_used_service": r["access_key_"+k+"_last_used_service"]}
			if parseTime(lastUsed).IsZero() {
				p = finding.P3
				why += "; never used (still transmitted once when created) — consider deleting it"
			}
			out = append(out, credFinding("Active AWS access key "+k+" for "+user, "aws-iam", r["arn"], "access_key_"+k+" ("+user+")", p, why, ev, "import:aws-credential-report"))
		}
		if r["password_enabled"] == "true" {
			changed := parseTime(r["password_last_changed"])
			if changed.IsZero() {
				changed = parseTime(r["user_creation_time"])
			}
			if p, why, ok := score(changed, false, o); ok {
				out = append(out, credFinding("AWS console password for "+user, "aws-iam", r["arn"], "console password ("+user+")", maxP(p, finding.P2), why, map[string]string{"mfa_active": r["mfa_active"]}, "import:aws-credential-report"))
			}
		}
	}
	return out, nil
}

func csvHasColumns(data []byte, cols ...string) bool {
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = -1
	hdr, err := r.Read()
	if err != nil {
		return false
	}
	set := map[string]bool{}
	for _, h := range hdr {
		set[strings.ToLower(strings.TrimSpace(strings.TrimPrefix(h, "\ufeff")))] = true
	}
	for _, c := range cols {
		if !set[c] {
			return false
		}
	}
	return true
}

// requireKeys fails unless every element has at least one of the keys, so a
// wrong --type is an error instead of a silent "no findings".
func requireKeys(arr []map[string]any, what string, keys ...string) error {
	for i, e := range arr {
		ok := false
		for _, k := range keys {
			if has(e, k) {
				ok = true
			}
		}
		if !ok {
			return fmt.Errorf("element %d is not %s (missing %s)", i, what, strings.Join(keys, "/"))
		}
	}
	return nil
}

func maxP(a, b finding.Priority) finding.Priority {
	if a > b {
		return a
	}
	return b
}

func azureApps(data []byte, o Options) ([]finding.Finding, error) {
	var apps []map[string]any
	if err := json.Unmarshal(data, &apps); err != nil {
		return nil, err
	}
	if err := requireKeys(apps, "an Azure app registration", "appId"); err != nil {
		return nil, err
	}
	var out []finding.Finding
	for _, a := range apps {
		app := str(a, "displayName")
		id := str(a, "appId")
		creds, _ := a["passwordCredentials"].([]any)
		for _, c := range creds {
			m, ok := c.(map[string]any)
			if !ok {
				continue
			}
			if end := parseTime(str(m, "endDateTime")); !end.IsZero() && end.Before(o.Now) {
				continue
			}
			p, why, ok := score(parseTime(str(m, "startDateTime")), false, o)
			if !ok {
				continue
			}
			label := str(m, "displayName")
			if label == "" {
				label = str(m, "keyId")
			}
			out = append(out, credFinding("Azure app client secret: "+app, "azure-entra", id, "client secret "+label, p, why,
				map[string]string{"expires": str(m, "endDateTime"), "key_id": str(m, "keyId")}, "import:azure-apps"))
		}
	}
	return out, nil
}

func gcpKeys(data []byte, o Options) ([]finding.Finding, error) {
	var keys []map[string]any
	if err := json.Unmarshal(data, &keys); err != nil {
		return nil, err
	}
	if err := requireKeys(keys, "a GCP service account key", "keyType"); err != nil {
		return nil, err
	}
	var out []finding.Finding
	for _, k := range keys {
		if str(k, "keyType") != "USER_MANAGED" || str(k, "disabled") == "true" {
			continue
		}
		if end := parseTime(str(k, "validBeforeTime")); !end.IsZero() && end.Before(o.Now) && end.Year() < 9999 {
			continue
		}
		p, why, ok := score(parseTime(str(k, "validAfterTime")), false, o)
		if !ok {
			continue
		}
		name := str(k, "name")
		why += "; the private key crossed the network when it was created/downloaded"
		out = append(out, credFinding("GCP user-managed service account key", "gcp-iam", name, lastSegment(name), maxP(p, finding.P2), why,
			map[string]string{"key_algorithm": str(k, "keyAlgorithm"), "key_origin": str(k, "keyOrigin")}, "import:gcp-sa-keys"))
	}
	return out, nil
}

func lastSegment(s string) string {
	if i := strings.LastIndex(s, "/"); i >= 0 {
		return s[i+1:]
	}
	return s
}

// inventory imports the generic, SaaS-agnostic credential inventory.
func inventory(data []byte, o Options) ([]finding.Finding, error) {
	var rows []map[string]string
	t := bytes.TrimSpace(data)
	if len(t) > 0 && t[0] == '[' {
		var arr []map[string]any
		if err := json.Unmarshal(t, &arr); err != nil {
			return nil, err
		}
		for _, a := range arr {
			m := map[string]string{}
			for k, v := range a {
				m[strings.ToLower(k)] = str(a, k)
				_ = v
			}
			rows = append(rows, m)
		}
	} else {
		var err error
		if rows, err = readCSV(data); err != nil {
			return nil, err
		}
	}
	var out []finding.Finding
	for i, r := range rows {
		name, system := r["name"], r["system"]
		if name == "" || system == "" {
			return nil, fmt.Errorf("row %d: name and system are required", i+1)
		}
		if exp := parseTime(r["expires_at"]); !exp.IsZero() && exp.Before(o.Now) {
			continue
		}
		transport := strings.ToLower(r["transport"])
		rotated := parseTime(r["last_rotated_at"])
		if rotated.IsZero() {
			rotated = parseTime(r["created_at"])
		}
		if transport == "pq" || transport == "post-quantum" {
			continue
		}
		high := strings.EqualFold(r["privilege"], "high") || strings.EqualFold(r["privilege"], "admin")
		p, why, ok := score(rotated, high, o)
		if !ok {
			continue
		}
		ev := map[string]string{}
		for _, k := range []string{"id", "type", "owner", "endpoint", "privilege", "transport", "last_used_at", "notes"} {
			if r[k] != "" {
				ev[k] = r[k]
			}
		}
		title := strings.TrimSpace(system + " " + r["type"] + ": " + name)
		f := credFinding(title, system, r["endpoint"], name, p, why, ev, "import:inventory")
		if r["id"] != "" {
			f.Location.Path = r["id"]
		}
		out = append(out, f)
	}
	return out, nil
}
