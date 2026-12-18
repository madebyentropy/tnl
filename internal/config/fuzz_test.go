//go:build !js || !wasm

package config

import (
	"bytes"
	json "encoding/json/v2"
	"os"
	"path/filepath"
	"testing"

	"go.yaml.in/yaml/v3"
)

func FuzzLoadDocument(f *testing.F) {
	for _, seed := range []struct {
		text string
		yaml bool
	}{
		{`{"version":1,"tnl":{"environments":{"local":{"services":{"web":{"http":3000}}}}}}`, false},
		{"version: 1\ntnl:\n  environments:\n    local:\n      services: {web: {http: 3000}}\n", true},
		{"version: 1\ntnl: &loop {environments: *loop}\n", true},
		{"version: 1\ntnl: !include other.yml\n", true},
		{"version: 1\n---\nversion: 1\n", true},
		{`{"version":1,"tnld":{"role":"standalone"}}`, false},
		{`{"version":1,"version":1}`, false},
		{`{"version":1,"tnl":{"environments":{"local":{"services":{"web":{"http":{"app":true,"readiness":{"path":"/ready"},"request_body_idle_timeout":"2s"}}}}},"inspection":{"max_bytes":"64MiB","retention":"1h"}}}`, false},
		{`{"version":1,"tnl":{"environments":{"local":{"services":{"db":{"postgres":{"address":"db.internal:5432","tls":false}}}}}}}`, false},
		{"version: 1\ntnl:\n  environments:\n    local:\n      services:\n        db:\n          postgres:\n            address: db.internal:5432\n            tls:\n              <<: &trust {ca: system}\n              hostname: db.internal\n", true},
	} {
		f.Add([]byte(seed.text), seed.yaml)
	}
	directory := f.TempDir()
	f.Fuzz(func(t *testing.T, data []byte, useYAML bool) {
		if len(data) > MaxDocumentBytes+1 {
			t.Skip()
		}
		extension := ".json"
		if useYAML {
			extension = ".yml"
		}
		path := filepath.Join(directory, "tnl"+extension)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		document, err := LoadDocument(path)
		if err != nil {
			return
		}
		if len(data) > MaxDocumentBytes || ValidateDocument(document) != nil {
			t.Fatal("loader accepted an oversized or invalid document")
		}
		// daemon sections are input-only, with unexported presence-aware state.
		// only project documents have a serialization contract.
		if document.TNLD != nil {
			return
		}
		canonical, err := json.Marshal(document)
		if err != nil {
			t.Fatal("accepted document cannot be serialized", err)
		}
		// compare both formats using canonical JSON, not nil versus empty maps.
		for _, format := range []string{".json", ".yml"} {
			encoded := canonical
			if format == ".yml" {
				encoded, err = yaml.Marshal(document)
				if err != nil {
					t.Fatal(err)
				}
			}
			roundtrip := filepath.Join(directory, "roundtrip"+format)
			if err := os.WriteFile(roundtrip, encoded, 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := LoadDocument(roundtrip)
			if err != nil {
				t.Fatal("serialized document could not be loaded", format, err)
			}
			actual, err := json.Marshal(loaded)
			if err != nil || !bytes.Equal(canonical, actual) {
				t.Fatal("document changed across format roundtrip", format, err)
			}
		}
	})
}
