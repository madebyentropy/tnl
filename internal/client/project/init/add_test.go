package init

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	clientproject "github.com/madebyentropy/tnl/internal/client/project"
	"github.com/madebyentropy/tnl/internal/config"
)

func TestAddServicePreservesProjectSource(t *testing.T) {
	for _, tc := range []struct {
		file, source, keep string
	}{
		{"tnl.yml", "version: 1\ntnl:\n  environments:\n    local:\n      services: {} # local apps\n", "{} # local apps"},
		{"tnl.yaml", "version: 1\r\ntnl:\r\n  environments:\r\n    production:\r\n      via: office # keep\r\n      services: {}\r\n", "via: office # keep\r\n"},
		{"tnl.json", `{"version":1,"tnl":{"environments":{"production":{"via":"office", "description": "keep this"}}}}`, `"description": "keep this"`},
		{"tnl.config.ts", "export default {\n  // my comment\n  environments: {\n    local: { services: {} },\n  },\n} as const;\n", "// my comment"},
		{"tnl.config.ts", "export default {environments: {production: {via: 'office', services: { api: {http: 'http://localhost:8080'} /* keep */ }}}}", "'http://localhost:8080'"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, tc.file)
			if err := os.WriteFile(path, []byte(tc.source), 0600); err != nil {
				t.Fatal(err)
			}
			read := func() clientproject.Project {
				t.Helper()
				p, err := clientproject.ReadDeclarations(t.Context(), clientproject.Selection{Path: path}, root, [32]byte{})
				if err != nil {
					t.Fatal(err)
				}
				return p
			}
			add := ServiceAddition{Environment: "production", Via: "office", Name: "order-history", Binding: config.Binding{
				Postgres: &config.ProtocolTarget{RDSCluster: new("orders"), Endpoint: new("reader"), TLS: &config.TargetTLS{AllowClassical: true}}, Access: new("team"),
			}}
			editor, err := NewServiceEditor(read())
			if err != nil {
				t.Fatal(err)
			}
			if fragment, err := editor.Add(add); err != nil || fragment != "" {
				t.Fatal(err, fragment)
			}
			updated, err := os.ReadFile(path)
			if err != nil || !bytes.Contains(updated, []byte(tc.keep)) {
				t.Fatal("existing source was rewritten", err, string(updated))
			}
			p := read()
			binding := p.Declared.Environments["production"].Services[add.Name]
			if binding.Postgres == nil || *binding.Postgres.RDSCluster != "orders" || *binding.Postgres.Endpoint != "reader" ||
				!binding.Postgres.TLS.AllowClassical || *binding.Access != "team" {
				t.Fatal("did not preserve discovered settings", string(updated))
			}
			editor, err = NewServiceEditor(p)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := editor.Add(add); err == nil {
				t.Fatal("overwrote an existing binding")
			}
			add.Environment, add.Via, add.Binding = "local", "", config.Binding{HTTP: &config.ProtocolTarget{App: new(true)}}
			if _, err := editor.Add(add); err == nil || !strings.Contains(err.Error(), "one protocol") {
				t.Fatal("created a conflicting sibling", err)
			}
			add.Name = "frontend"
			if fragment, err := editor.Add(add); err != nil || fragment != "" {
				t.Fatal(err, fragment)
			}
			if read().Declared.Environments["local"].Services["frontend"].HTTP == nil {
				t.Fatal("missing local binding")
			}
		})
	}
}

func TestAddServiceDeclinesAmbiguousOrChangedSource(t *testing.T) {
	const dynamic = `export default () => ({ environments: { local: { services: {} } } });`
	root := t.TempDir()
	path := filepath.Join(root, "tnl.config.ts")
	add := ServiceAddition{Environment: "production", Via: "cloud", Name: "orders", Binding: config.Binding{MySQL: &config.ProtocolTarget{RDSInstance: new("db")}}}
	for _, source := range []string{dynamic, `export default { environments: { ...{} } };`, `export default {};`} {
		if err := os.WriteFile(path, []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
		editor, err := NewServiceEditor(clientproject.Project{Selection: clientproject.Selection{Path: path}, Declared: &config.Project{}})
		if err != nil {
			t.Fatal(err)
		}
		if source == `export default {};` {
			source += "\n// concurrent change"
			if err := os.WriteFile(path, []byte(source), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := editor.Add(add); err == nil {
				t.Fatal("overwrote concurrent edit")
			}
		} else if fragment, err := editor.Add(add); err != nil || !strings.Contains(fragment, `rdsInstance: "db"`) || !strings.Contains(fragment, `via: "cloud"`) {
			t.Fatal("missing manual entry", fragment, err)
		}
		actual, err := os.ReadFile(path)
		if err != nil || string(actual) != source {
			t.Fatal(err, string(actual))
		}
	}
}
