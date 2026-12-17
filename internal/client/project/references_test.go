package project

import (
	"os"
	"path/filepath"
	"testing"
)

func TestServiceReferencesAgreeForStaticAndTypeScript(t *testing.T) {
	for _, test := range []struct {
		name, configuration string
		valid               bool
	}{
		{"public local alias", `{"environments":{"local":{"services":{"web":{"http":3000,"public":true}}}},"aliases":{"review":{"service":"web"}}}`, true},
		{"missing alias target", `{"aliases":{"review":{"service":"web"}}}`, false},
		{"connector-only local alias", `{"environments":{"local":{"services":{"web":{"http":3000}}}},"aliases":{"review":{"service":"web"}}}`, true},
		{"remote alias", `{"environments":{"cloud":{"via":"office","services":{"web":{"public":true,"http":3000}}}},"aliases":{"review":{"service":"web"}}}`, false},
		{"implicit local workload", `{"environments":{"local":{"services":{"web":{"http":3000}}}},"workloads":{"ci":{"fly":{"app":"web"},"services":["web"]}}}`, false},
		{"explicit local workload", `{"environments":{"local":{"services":{"web":{"http":3000}}}},"workloads":{"ci":{"environment":"local","fly":{"app":"web"},"services":["web"]}}}`, false},
		{"remote workload", `{"environments":{"cloud":{"via":"office","services":{"web":{"http":3000}}}},"workloads":{"ci":{"environment":"cloud","fly":{"app":"web"},"services":["web"]}}}`, true},
		{"same protocol", `{"environments":{"local":{"services":{"db":{"postgres":5432}}},"cloud":{"via":"office","services":{"db":{"postgres":"db.internal:5432"}}}}}`, true},
		{"conflicting protocols", `{"environments":{"local":{"services":{"db":{"postgres":5432}}},"cloud":{"via":"office","services":{"db":{"mysql":"db.internal:3306"}}}}}`, false},
		{"multiple protocols", `{"environments":{"local":{"services":{"db":{"postgres":5432,"mysql":3306}}}}}`, false},
	} {
		for _, file := range []struct{ name, source string }{
			{"tnl.json", `{"version":1,"tnl":` + test.configuration + `}`},
			{"tnl.yaml", `version: 1` + "\n" + `tnl: ` + test.configuration},
			{"tnl.config.ts", `export default () => (` + test.configuration + `);`},
		} {
			t.Run(test.name+"/"+file.name, func(t *testing.T) {
				root := t.TempDir()
				path := filepath.Join(root, file.name)
				if err := os.WriteFile(path, []byte(file.source), 0600); err != nil {
					t.Fatal(err)
				}
				_, err := Resolve(t.Context(), Selection{Path: path}, root, [32]byte{})
				if (err == nil) != test.valid {
					t.Fatalf("valid=%t, load error: %v", test.valid, err)
				}
			})
		}
	}
}
