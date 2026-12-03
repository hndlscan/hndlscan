package importer

import (
	"strings"
	"testing"
	"time"

	"github.com/shivankur-code/hndlscan/internal/finding"
)

var now = time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)

func load(t *testing.T, data, typ string, o Options) ([]finding.Finding, string) {
	t.Helper()
	o.Now = now
	fs, got, err := Load([]byte(data), "test", typ, o)
	if err != nil {
		t.Fatal(err)
	}
	return fs, got
}

const awsReport = `user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,password_next_rotation,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_1_last_used_region,access_key_1_last_used_service,access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,access_key_2_last_used_region,access_key_2_last_used_service,cert_1_active,cert_1_last_rotated,cert_2_active,cert_2_last_rotated
<root_account>,arn:aws:iam::1:root,2020-01-01T00:00:00+00:00,not_supported,2026-01-01T00:00:00+00:00,not_supported,not_supported,true,false,N/A,N/A,N/A,N/A,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A
ci-bot,arn:aws:iam::1:user/ci-bot,2023-01-01T00:00:00+00:00,false,N/A,N/A,N/A,false,true,2023-02-01T00:00:00+00:00,2026-12-01T00:00:00+00:00,us-east-1,s3,true,2026-11-20T00:00:00+00:00,N/A,N/A,N/A,false,N/A,false,N/A
`

func TestAWSCredentialReport(t *testing.T) {
	fs, typ := load(t, awsReport, "auto", Options{})
	if typ != "aws-credential-report" {
		t.Fatalf("detected %s", typ)
	}
	if len(fs) != 2 {
		t.Fatalf("want 2 findings, got %+v", fs)
	}
	var old, unused bool
	for _, f := range fs {
		switch {
		case strings.Contains(f.Title, "key 1") && f.Priority == finding.P1:
			old = true
		case strings.Contains(f.Title, "key 2") && f.Priority == finding.P3:
			unused = true
		}
	}
	if !old || !unused {
		t.Fatalf("priorities wrong: %+v", fs)
	}
	// A cutoff before the newer key's rotation removes it.
	fs, _ = load(t, awsReport, "", Options{Cutoff: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)})
	if len(fs) != 1 {
		t.Fatalf("cutoff not applied: %+v", fs)
	}
}

func TestInventoryCSVAndJSON(t *testing.T) {
	csv := "name,system,type,owner,created_at,last_rotated_at,expires_at,transport,privilege,endpoint\n" +
		"prod-api-key,stripe,api-key,payments,2024-01-01,,,classical,high,https://api.stripe.com\n" +
		"new-token,slack,bot-token,it,2026-11-30,,,unknown,low,\n" +
		"migrated,snowflake,password,data,2023-01-01,,,pq,high,\n" +
		"expired,okta,api-token,iam,2022-01-01,,2025-01-01,classical,high,\n"
	fs, typ := load(t, csv, "auto", Options{})
	if typ != "inventory" {
		t.Fatalf("detected %s", typ)
	}
	if len(fs) != 2 {
		t.Fatalf("want 2 (pq and expired skipped), got %+v", fs)
	}
	if fs[0].Priority != finding.P1 || !strings.Contains(fs[0].Title, "prod-api-key") {
		t.Fatalf("first should be P1 prod-api-key: %+v", fs[0])
	}
	js := `[{"name":"svc","system":"salesforce","created_at":"2025-01-01T00:00:00Z","privilege":"admin"}]`
	fs, typ = load(t, js, "auto", Options{})
	if typ != "inventory" || len(fs) != 1 || fs[0].Priority != finding.P1 {
		t.Fatalf("json inventory: %s %+v", typ, fs)
	}
	if _, _, err := Load([]byte("name,system\n,x\n"), "t", "inventory", Options{Now: now}); err == nil {
		t.Fatal("missing name should error")
	}
}

func TestAzureAndGCP(t *testing.T) {
	az := `[{"appId":"11","displayName":"billing","passwordCredentials":[{"displayName":"ci","startDateTime":"2025-01-01T00:00:00Z","endDateTime":"2027-01-01T00:00:00Z","keyId":"k1"},{"displayName":"old","startDateTime":"2023-01-01T00:00:00Z","endDateTime":"2024-01-01T00:00:00Z","keyId":"k2"}],"keyCredentials":[]}]`
	fs, typ := load(t, az, "auto", Options{})
	if typ != "azure-apps" || len(fs) != 1 {
		t.Fatalf("azure: %s %+v", typ, fs)
	}
	gcp := `[{"keyAlgorithm":"KEY_ALG_RSA_2048","keyOrigin":"GOOGLE_PROVIDED","keyType":"USER_MANAGED","name":"projects/p/serviceAccounts/sa@p.iam.gserviceaccount.com/keys/abc","validAfterTime":"2024-05-01T00:00:00Z","validBeforeTime":"9999-12-31T23:59:59Z"},{"keyType":"SYSTEM_MANAGED","name":"x","validAfterTime":"2024-05-01T00:00:00Z"}]`
	fs, typ = load(t, gcp, "auto", Options{})
	if typ != "gcp-sa-keys" || len(fs) != 1 || fs[0].Secrets[0] != "abc" {
		t.Fatalf("gcp: %s %+v", typ, fs)
	}
}

func TestScannerImportsNeverKeepSecretValues(t *testing.T) {
	th := `{"SourceMetadata":{"Data":{"Git":{"commit":"abc","file":"config/app.env","line":3,"repository":"https://github.com/o/r"}}},"SourceName":"trufflehog - git","DetectorName":"AWS","Verified":true,"Raw":"SUPERSECRETVALUE-123","RawV2":"SUPERSECRETVALUE-123AKIA"}
not json log line
{"SourceMetadata":{"Data":{"Filesystem":{"file":"x.txt"}}},"DetectorName":"Slack","Verified":false,"Raw":"xoxb-SUPERSECRETVALUE-456"}`
	fs, typ := load(t, th, "auto", Options{})
	if typ != "trufflehog" || len(fs) != 2 {
		t.Fatalf("trufflehog: %s %+v", typ, fs)
	}
	if fs[0].Priority != finding.P0 || fs[0].Location.Path != "config/app.env" || fs[0].Location.Line != 3 {
		t.Fatalf("verified finding: %+v", fs[0])
	}
	gl := `[{"Description":"AWS","StartLine":4,"File":"a.py","Commit":"c","RuleID":"aws-access-token","Secret":"SUPERSECRETVALUE-789","Match":"key=SUPERSECRETVALUE-789"}]`
	fs2, typ := load(t, gl, "auto", Options{})
	if typ != "gitleaks" || len(fs2) != 1 {
		t.Fatalf("gitleaks: %s %+v", typ, fs2)
	}
	for _, f := range append(fs, fs2...) {
		if strings.Contains(strings.Join([]string{f.Title, f.Detail, strings.Join(f.Secrets, ","), f.Fingerprint, f.Location.Path}, "|")+mapString(f.Evidence), "SUPERSECRETVALUE") {
			t.Fatalf("secret value leaked: %+v", f)
		}
		if !strings.HasPrefix(f.Fingerprint, "sha256:") {
			t.Fatalf("missing fingerprint: %+v", f)
		}
	}
}

func mapString(m map[string]string) string {
	var b strings.Builder
	for k, v := range m {
		b.WriteString(k + "=" + v + ";")
	}
	return b.String()
}

func TestUnknownFormat(t *testing.T) {
	if _, _, err := Load([]byte("hello"), "t", "auto", Options{}); err == nil {
		t.Fatal("expected detection error")
	}
	if _, _, err := Load([]byte("[]"), "t", "bogus", Options{}); err == nil {
		t.Fatal("expected unknown type error")
	}
}
