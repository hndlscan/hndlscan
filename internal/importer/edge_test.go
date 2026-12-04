package importer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shivankur-code/hndlscan/internal/finding"
)

func day(n int) string { return now.AddDate(0, 0, -n).Format("2006-01-02") }

func TestInventoryCSVQuirks(t *testing.T) {
	csv := "\ufeffName,SYSTEM,Created_At,Privilege\n\"prod, eu\",stripe,2024-01-01,Admin\nshort,slack\n"
	fs, typ := load(t, csv, "auto", Options{})
	if typ != "inventory" || len(fs) != 2 {
		t.Fatalf("BOM/case/quotes/short rows: %s %+v", typ, fs)
	}
	if fs[0].Secrets[0] != "prod, eu" || fs[0].Priority != finding.P1 {
		t.Fatalf("quoted name / admin privilege: %+v", fs[0])
	}
	if fs[1].Priority != finding.P2 || !strings.Contains(fs[1].Detail, "unknown") {
		t.Fatalf("missing dates must be P2 'unknown': %+v", fs[1])
	}
}

func TestInventoryDatesAndBoundaries(t *testing.T) {
	rows := "name,system,created_at,last_rotated_at,expires_at,transport\n" +
		"rotated-recently,s," + day(1000) + "," + day(3) + ",,\n" + // last_rotated overrides created_at
		"age-90,s," + day(90) + ",,,\n" +
		"age-91,s," + day(91) + ",,,\n" +
		"bad-date,s,not-a-date,,,\n" +
		"rfc3339,s," + now.AddDate(0, 0, -200).Format(time.RFC3339) + ",,,\n" +
		"future-expiry,s," + day(200) + ",," + now.AddDate(1, 0, 0).Format("2006-01-02") + ",\n" +
		"pq-upper,s," + day(500) + ",,,PQ\n" +
		"pq-long,s," + day(500) + ",,,post-quantum\n"
	fs, _ := load(t, rows, "inventory", Options{})
	got := map[string]finding.Priority{}
	for _, f := range fs {
		got[f.Secrets[0]] = f.Priority
	}
	want := map[string]finding.Priority{"rotated-recently": finding.P2, "age-90": finding.P2, "age-91": finding.P1, "bad-date": finding.P2, "rfc3339": finding.P1, "future-expiry": finding.P1}
	for k, v := range want {
		if p, ok := got[k]; !ok || p != v {
			t.Errorf("%s: got %v (present=%v) want %v", k, p, ok, v)
		}
	}
	for _, k := range []string{"pq-upper", "pq-long"} {
		if _, ok := got[k]; ok {
			t.Errorf("%s: PQ transport must be skipped", k)
		}
	}
	// Cutoff boundary: rotated exactly on the cutoff is not "before" it.
	cut := now.AddDate(0, 0, -10)
	b := "name,system,created_at\non-cutoff,s," + cut.Format("2006-01-02") + "\nday-before,s," + cut.AddDate(0, 0, -1).Format("2006-01-02") + "\n"
	fs, _ = load(t, b, "inventory", Options{Cutoff: cut})
	if len(fs) != 1 || fs[0].Secrets[0] != "day-before" {
		t.Fatalf("cutoff boundary: %+v", fs)
	}
	// Custom max age.
	fs, _ = load(t, "name,system,created_at\nx,s,"+day(20)+"\n", "inventory", Options{MaxAgeDays: 10})
	if fs[0].Priority != finding.P1 {
		t.Fatal("--max-age")
	}
}

func TestInventoryJSONTypes(t *testing.T) {
	js := `[{"Name":"n","System":"s","id":12345,"created_at":"2024-01-01","privilege":"high","notes":null,"active":true}]`
	fs, _ := load(t, js, "inventory", Options{})
	if len(fs) != 1 || fs[0].Location.Path != "12345" || fs[0].Priority != finding.P1 {
		t.Fatalf("json numbers/case: %+v", fs)
	}
	for _, bad := range []string{`[{"name":1`, `[{"name":"x"}]`} {
		if _, _, err := Load([]byte(bad), "t", "inventory", Options{Now: now}); err == nil {
			t.Errorf("%s: expected error", bad)
		}
	}
	if _, _, err := Load([]byte("name,system\n\"unterminated,x\n"), "t", "inventory", Options{Now: now}); err == nil {
		t.Error("malformed CSV must error")
	}
}

func TestAWSEdgeCases(t *testing.T) {
	hdr := strings.SplitN(awsReport, "\n", 2)[0]
	rows := hdr + "\n" +
		"<root_account>,arn:aws:iam::1:root,2020-01-01T00:00:00+00:00,not_supported,N/A,not_supported,not_supported,false,true," + now.AddDate(0, 0, -2).Format(time.RFC3339) + "," + now.Format(time.RFC3339) + ",us-east-1,iam,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A\n" +
		"svc,arn:aws:iam::1:user/svc,2021-01-01T00:00:00+00:00,true,N/A,N/A,N/A,false,true,N/A,N/A,N/A,N/A,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A\n"
	fs, _ := load(t, rows, "aws-credential-report", Options{})
	var root, unknownKey, pw *finding.Finding
	for i := range fs {
		switch {
		case strings.Contains(fs[i].Title, "<root_account>"):
			root = &fs[i]
		case strings.Contains(fs[i].Title, "access key 1 for svc"):
			unknownKey = &fs[i]
		case strings.Contains(fs[i].Title, "console password for svc"):
			pw = &fs[i]
		}
	}
	if root == nil || root.Priority != finding.P1 {
		t.Fatalf("root keys are always P1: %+v", fs)
	}
	if unknownKey == nil || unknownKey.Priority != finding.P3 {
		t.Fatalf("N/A rotation + never used: %+v", unknownKey)
	}
	if pw == nil || pw.Priority != finding.P2 || pw.Evidence["mfa_active"] != "false" || !strings.Contains(pw.Detail, "2021-01-01") {
		t.Fatalf("password falls back to creation time: %+v", pw)
	}
}

func TestCloudImportEdgeCases(t *testing.T) {
	az := `[{"appId":"1","displayName":"a","passwordCredentials":[{"keyId":"k1","startDateTime":"2024-01-01T00:00:00Z"},{"displayName":"","keyId":"k2"}],"keyCredentials":[{"type":"AsymmetricX509Cert"}]},{"appId":"2","displayName":"b"}]`
	fs, _ := load(t, az, "azure-apps", Options{})
	if len(fs) != 2 || !strings.Contains(fs[0].Secrets[0]+fs[1].Secrets[0], "k1") {
		t.Fatalf("azure: no end date included, label falls back to keyId: %+v", fs)
	}
	gcp := `[{"keyType":"USER_MANAGED","disabled":true,"name":"a/keys/1","validAfterTime":"2024-01-01T00:00:00Z"},
	{"keyType":"USER_MANAGED","name":"a/keys/2","validAfterTime":"2024-01-01T00:00:00Z","validBeforeTime":"2025-01-01T00:00:00Z"},
	{"keyType":"USER_MANAGED","name":"a/keys/3","validAfterTime":"2024-01-01T00:00:00Z","validBeforeTime":"9999-12-31T23:59:59Z"}]`
	fs, _ = load(t, gcp, "gcp-sa-keys", Options{})
	if len(fs) != 1 || fs[0].Secrets[0] != "3" || fs[0].Priority != finding.P2 {
		t.Fatalf("gcp disabled/expired skipped; single-transmission keys capped at P2: %+v", fs)
	}
}

func TestScannerImportEdgeCases(t *testing.T) {
	if _, _, err := Load([]byte("level=info msg=scanning\n"), "t", "trufflehog", Options{Now: now}); err == nil {
		t.Fatal("trufflehog output without findings must error")
	}
	th := `{"DetectorName":"Github","Verified":false,"SourceMetadata":{"Data":{"Github":{"link":"https://github.com/o/r/blob/x/a.go#L3","repository":"https://github.com/o/r","line":"3"}}}}`
	fs, _ := load(t, th, "trufflehog", Options{})
	if fs[0].Location.Path == "" || fs[0].Location.Line != 3 || fs[0].Fingerprint != "" || fs[0].Priority != finding.P1 {
		t.Fatalf("github source / no raw: %+v", fs[0])
	}
	gl := `[{"ruleId":"generic-api-key","file":"a.env","startLine":2,"secret":"s3cr3t-value-123"}]`
	fs, _ = load(t, gl, "gitleaks", Options{})
	if fs[0].Location.Path != "a.env" || fs[0].Location.Line != 2 || strings.Contains(fs[0].Title+fs[0].Detail, "s3cr3t") {
		t.Fatalf("lowercase gitleaks keys: %+v", fs[0])
	}
	if _, _, err := Load([]byte("{"), "t", "gitleaks", Options{Now: now}); err == nil {
		t.Fatal("invalid gitleaks JSON")
	}
}

func TestWrongTypeIsAnErrorNotClean(t *testing.T) {
	inv := "name,system,created_at\nx,y,2020-01-01\n"
	cases := map[string]string{
		"aws-credential-report": inv,
		"azure-apps":            `[{"name":"x"}]`,
		"gcp-sa-keys":           `[{"appId":"1"}]`,
		"gitleaks":              `[{"DetectorName":"x"}]`,
		"trufflehog":            inv,
		"inventory":             awsReport,
	}
	for typ, data := range cases {
		if _, _, err := Load([]byte(data), "t", typ, Options{Now: now}); err == nil {
			t.Errorf("--type %s on the wrong input must error, not report clean", typ)
		}
	}
	// Empty-but-valid inputs are legitimately clean.
	for typ, data := range map[string]string{"azure-apps": "[]", "gcp-sa-keys": "[]", "gitleaks": "[]"} {
		if fs, _, err := Load([]byte(data), "t", typ, Options{Now: now}); err != nil || len(fs) != 0 {
			t.Errorf("%s empty: %v %v", typ, fs, err)
		}
	}
}

func TestDetectAndLoadFile(t *testing.T) {
	for in, want := range map[string]string{"": "", "   ": "", "[]": "", "[1,2]": "", `{"a":1}`: "", `[{"x":1}]`: "", "a,b\n1,2": ""} {
		if got := Detect([]byte(in)); got != want {
			t.Errorf("Detect(%q) = %q", in, got)
		}
	}
	if _, _, err := LoadFile(filepath.Join(t.TempDir(), "missing.csv"), "auto", Options{}); err == nil {
		t.Fatal("missing file")
	}
	p := filepath.Join(t.TempDir(), "inv.csv")
	os.WriteFile(p, []byte("name,system,created_at\nx,y,2020-01-01\n"), 0o644)
	if fs, typ, err := LoadFile(p, "", Options{}); err != nil || typ != "inventory" || len(fs) != 1 {
		t.Fatalf("LoadFile: %v %s %d", err, typ, len(fs))
	}
}
