package config

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestTargetTLSFormsPreservePresenceAndPolicy(t *testing.T) {
	for _, test := range []struct {
		name, fields string
		want         *TargetTLS
		security     TargetSecurity
	}{
		{"omitted", "", nil, TargetSecurity{}},
		{"plaintext", `"tls":false`, &TargetTLS{Disabled: true}, TargetSecurity{AllowPlaintext: true}},
		{"true", `"tls":true`, &TargetTLS{}, TargetSecurity{}},
		{"empty object", `"tls":{}`, &TargetTLS{}, TargetSecurity{}},
		{"classical", `"tls":{"allow_classical":true}`, &TargetTLS{AllowClassical: true}, TargetSecurity{AllowClassicalTLS: true}},
		{"explicit strict", `"tls":{"allow_classical":false}`, &TargetTLS{}, TargetSecurity{}},
		{"trust", `"tls":{"ca":"system","hostname":"db.internal"}`, &TargetTLS{CA: new("system"), Hostname: new("db.internal")}, TargetSecurity{}},
	} {
		for _, codec := range []struct {
			name      string
			marshal   func(any) ([]byte, error)
			unmarshal func([]byte, any) error
		}{
			{"json", json.Marshal, json.Unmarshal},
			{"json-v2", func(v any) ([]byte, error) { return jsonv2.Marshal(v) }, func(b []byte, v any) error { return jsonv2.Unmarshal(b, v) }},
			{"yaml", yaml.Marshal, yaml.Unmarshal},
		} {
			t.Run(codec.name+"/"+test.name, func(t *testing.T) {
				// json is also valid yaml; exercise both decoding and each codec's
				// own serializer so explicit false cannot be lost on round trips.
				var target ServiceTarget
				if err := codec.unmarshal([]byte("{"+test.fields+"}"), &target); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(target.TLS, test.want) {
					t.Fatalf("TLS = %+v, want %+v", target.TLS, test.want)
				}
				service := Service{Target: &target}
				if got := ServiceTargetSecurity(service); got != test.security {
					t.Fatal("configuration weakened an independent policy", got, test.security)
				}
				publish := ServicePublish(service)
				if (publish.TargetTLS != nil) != (test.want != nil) || publish.TargetTLS != nil && *publish.TargetTLS != test.want.Enabled() {
					t.Fatal("publication lost explicit TLS selection", publish.TargetTLS)
				}
				encoded, err := codec.marshal(target)
				if err != nil {
					t.Fatal(err)
				}
				var restored ServiceTarget
				if err := codec.unmarshal(encoded, &restored); err != nil || !reflect.DeepEqual(restored.TLS, test.want) {
					t.Fatalf("round trip %s: %+v %v", encoded, restored.TLS, err)
				}
			})
		}
	}
}

func TestLoadTargetTLSFormsAndRejectInvalidSelections(t *testing.T) {
	for _, extension := range []string{".json", ".yaml"} {
		for _, test := range []struct {
			fields string
			valid  bool
		}{
			{`"tls":true`, true}, {`"tls":false`, true}, {`"tls":{}`, true},
			{`"tls":{"allow_classical":true}`, true},
			{`"tls":{"ca":"system","hostname":"db.internal"}`, true},
			{`"tls":null`, false}, {`"tls":"false"`, false}, {`"tls":0`, false},
			{`"tls":[]`, false}, {`"tls":{"allow_classical":"true"}`, false},
			{`"tls":{"allowClassical":true}`, false},
			{`"tls":{"allow_plaintext":true}`, false},
			{`"tls":{"disabled":true}`, false},
			{`"tls":{"ca":false}`, false},
			{`"target_security":{"allow_plaintext":true}`, false},
			{`"targetSecurity":{}`, false},
		} {
			t.Run(extension+"/"+test.fields, func(t *testing.T) {
				source := `{"version":1,"tnl":{"services":{"db":{"protocol":"postgres"}},"deployments":{"local":{"targets":{"db":{"address":"db.internal:5432",` + test.fields + `}}}}}}`
				path := filepath.Join(t.TempDir(), "tnl"+extension)
				if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
					t.Fatal(err)
				}
				if _, err := LoadDocument(path); (err == nil) != test.valid {
					t.Fatalf("valid=%t: %v", test.valid, err)
				}
			})
		}
	}
}

func TestTargetTLSYAMLKeepsAliasesAndRejectsMergedUnknownFields(t *testing.T) {
	for _, field := range []string{"ca: system", "allow_classical: true", "allow_plaintext: true"} {
		source := "version: 1\ntnl:\n  services: {db: {protocol: postgres}}\n  deployments:\n    local:\n      targets:\n        db:\n          address: db.internal:5432\n          tls:\n            <<: &trust {" + field + "}\n            hostname: db.internal\n"
		path := filepath.Join(t.TempDir(), "tnl.yaml")
		if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadDocument(path); (err == nil) != (field != "allow_plaintext: true") {
			t.Fatal("TLS merge lost supported trust or accepted an unknown field", field, err)
		}
	}
	source := "version: 1\ntnl:\n  services: {first: {protocol: postgres}, second: {protocol: postgres}}\n  deployments:\n    local:\n      targets:\n        first:\n          address: first.internal:5432\n          tls: &trust {ca: system}\n        second:\n          address: second.internal:5432\n          tls: {<<: *trust, hostname: second.internal}\n"
	path := filepath.Join(t.TempDir(), "tnl.yaml")
	if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	document, err := LoadDocument(path)
	if err != nil {
		t.Fatal(err)
	}
	selection := document.TNL.Deployments["local"].Targets["second"].TLS
	if !selection.Enabled() || selection.CA == nil || *selection.CA != "system" || selection.Hostname == nil || *selection.Hostname != "second.internal" {
		t.Fatal("TLS trust lost a shared YAML anchor", selection)
	}
}

func TestHTTPAndDiscoveredTargetsRetainExplicitTLSSelection(t *testing.T) {
	for _, selection := range []*TargetTLS{nil, {Disabled: true}, {}, {AllowClassical: true}} {
		for _, address := range []string{"http://web.internal:3000", "https://web.internal:443", "web.internal:3000", "3000"} {
			service := Service{Target: &ServiceTarget{Type: "address", Address: new(Target(address)), TLS: selection}}
			normalized, err := NormalizeHTTPServiceTarget(service, address)
			if err != nil {
				t.Fatal(err)
			}
			https := strings.HasPrefix(normalized, "https://")
			_, err = ResolveServiceTarget(service, "")
			if valid := https == selection.Enabled(); (err == nil) != valid {
				t.Fatalf("address=%s tls=%+v valid=%t: %v", address, selection, valid, err)
			}
		}
		for _, kind := range []string{"app", "compose", "docker"} {
			target := &ServiceTarget{Type: kind, TLS: selection}
			discovered := "http://127.0.0.1:3000"
			if kind == "compose" {
				target.Service, target.Port = new("web"), new(3000)
			} else if kind == "docker" {
				target.Container, target.Port = new("web"), new(3000)
			}
			want := "http://127.0.0.1:3000"
			if selection.Enabled() {
				want = "https://127.0.0.1:3000"
			}
			if kind != "app" {
				discovered = "127.0.0.1:3000"
			} else {
				discovered = want
			}
			resolved, err := ResolveServiceTarget(Service{Target: target}, discovered)
			if err != nil || resolved.Target == nil || string(*resolved.Target) != want {
				t.Fatalf("kind=%s tls=%+v: %+v %v", kind, selection, resolved, err)
			}
		}
	}
	for _, selection := range []*TargetTLS{nil, {Disabled: true}, {}, {AllowClassical: true}} {
		service := Service{Protocol: new("kubernetes"), Target: &ServiceTarget{Type: "address", Address: new(Target("https://cluster.internal")), TLS: selection}}
		if err := validateTarget(service); (err == nil) != selection.Enabled() {
			t.Fatal("Kubernetes lost mandatory target TLS", selection, err)
		}
	}
}

func TestCloudTargetTLSRetainsDiscoveredTrust(t *testing.T) {
	for _, kind := range []string{"eks", "rds"} {
		protocol := "postgres"
		if kind == "eks" {
			protocol = "kubernetes"
		}
		for _, selection := range []*TargetTLS{nil, {}, {AllowClassical: true}, {Disabled: true}, {CA: new("system")}, {Hostname: new("other.internal")}} {
			target := ServiceTarget{Type: kind, Region: new("us-east-1"), Cluster: new("orders"), TLS: selection}
			want := selection == nil || selection.Enabled() && selection.CA == nil && selection.Hostname == nil
			if err := ValidateCloudTarget(protocol, target); (err == nil) != want {
				t.Fatalf("%s tls=%+v valid=%t: %v", kind, selection, want, err)
			}
		}
	}
}
