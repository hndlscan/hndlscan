package importer

import (
	"testing"
)

func FuzzLoad(f *testing.F) {
	f.Add([]byte(awsReport))
	f.Add([]byte("name,system,created_at\nx,y,2024-01-01\n"))
	f.Add([]byte(`[{"appId":"1","passwordCredentials":[{"startDateTime":"2024-01-01T00:00:00Z"}]}]`))
	f.Add([]byte(`[{"keyType":"USER_MANAGED","validAfterTime":"x","name":"a/b"}]`))
	f.Add([]byte(`{"DetectorName":"AWS","Raw":"s","SourceMetadata":{"Data":{"Git":{"line":"x"}}}}`))
	f.Add([]byte(`[{"RuleID":"r","Secret":"s","StartLine":1.5}]`))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, typ := range Types {
			fs, _, err := Load(data, "fuzz", typ, Options{Now: now})
			if err != nil {
				continue
			}
			for _, fd := range fs {
				if fd.ID == "" || fd.PriorityS == "" {
					t.Fatalf("%s: unfinalized finding %+v", typ, fd)
				}
			}
		}
	})
}
