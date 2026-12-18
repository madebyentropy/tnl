package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

func targetPointer(value string) *Target { result := Target(value); return &result }

// serviceCase builds one canonical local binding, including malformed fields
// used to check the actual JSON and YAML decoding boundaries.
func serviceCase(service, binding string) string {
	var target any
	if err := json.Unmarshal([]byte(binding), &target); err != nil {
		panic(err)
	}
	data, err := json.Marshal(map[string]any{"environments": map[string]any{"local": map[string]any{"services": map[string]any{service: target}}}})
	if err != nil {
		panic(err)
	}
	return string(data)
}

func TestServiceContractAcrossStaticFormats(t *testing.T) {
	for _, test := range []struct {
		name, value string
		valid       bool
	}{
		{"integer shorthand", serviceCase("web", `{"http":3000}`), true},
		{"string shorthand", serviceCase("web", `{"http":"https://web.internal"}`), true},
		{"no explicit protocol", serviceCase("web", `{}`), false},
		{"multiple protocols", serviceCase("db", `{"mysql":3306,"postgres":5432}`), false},
		{"implicit AWS regions", `{"environments":{"prod":{"via":"cloud","services":{"db":{"postgres":{"rds_cluster":"orders","endpoint":"reader"}},"kube":{"kubernetes":{"eks":"main"}}}}}}`, true},
		{"local AWS region required", serviceCase("db", `{"mysql":{"rds_instance":"orders"}}`), false},
		{"mixed selectors", serviceCase("db", `{"postgres":{"rds_instance":"orders","address":5432,"region":"us-east-1"}}`), false},
		{"mixed cloud selectors", `{"environments":{"prod":{"via":"cloud","services":{"db":{"postgres":{"rds_instance":"orders","eks":"main"}}}}}}`, false},
		{"implicit region cannot replace TLS", `{"environments":{"prod":{"via":"cloud","services":{"db":{"postgres":{"rds_instance":"orders","tls":false}}}}}}`, false},
		{"protocol conflict", `{"environments":{"local":{"services":{"db":{"mysql":3306}}},"prod":{"via":"cloud","services":{"db":{"postgres":{"rds_instance":"orders"}}}}}}`, false},
		{"removed HTTP publisher pool", serviceCase("web", `{"http":{"app":true},"publisher_pool":true}`), false},
		{"removed private publisher pool", serviceCase("db", `{"postgres":{"address":5432},"publisher_pool":true}`), false},
		{"removed disabled pool", serviceCase("web", `{"http":{"app":true},"publisher_pool":false}`), false},
		{"named remote publisher", `{"environments":{"cloud":{"via":"office","description":"production database","services":{"db":{"postgres":{"address":"db.internal:5432"},"access":"team"}}}}}`, true},
		{"reserved local server facts", `{"environments":{"local":{"public":true}}}`, false},
		{"publisher type removed", `{"environments":{"cloud":{"via":"office","type":"self-hosted"}}}`, false},
		{"remote app owned by application", `{"environments":{"cloud":{"via":"office","services":{"web":{"http":{"app":true}}}}}}`, true},
		{"remote readiness unsupported", `{"environments":{"cloud":{"via":"office","services":{"web":{"http":{"address":3000,"readiness":{"path":"/health"}}}}}}}`, false},
		{"remote mounts unsupported", `{"environments":{"cloud":{"via":"office","services":{"web":{"http":{"address":3000,"paths":{"/api":"api"}}},"api":{"http":{"address":4000}}}}}}`, false},
		{"mount to remote unsupported", `{"environments":{"local":{"services":{"web":{"http":{"app":true,"paths":{"/api":"api"}}}}},"cloud":{"via":"office","services":{"api":{"http":{"address":4000}}}}}}`, false},
		{"non-HTTP webhook rejected", `{"environments":{"local":{"services":{"api":{"tcp":3000}}}},"webhooks":{"event":{"service":"api","path":"/event","provider":"custom"}}}`, false},
		{"remote webhook rejected", `{"environments":{"cloud":{"via":"office","services":{"api":{"http":{"address":3000}}}}},"webhooks":{"event":{"service":"api","path":"/event","provider":"custom"}}}`, false},
		{"local address webhook", `{"environments":{"local":{"services":{"api":{"http":{"address":3000}}}}},"webhooks":{"event":{"service":"api","path":"/event","provider":"custom"}}}`, true},
		{"local compose webhook", `{"environments":{"local":{"services":{"api":{"http":{"compose":"api","port":3000}}}}},"webhooks":{"event":{"service":"api","path":"/event","provider":"custom"}}}`, true},
		{"local docker webhook", `{"environments":{"local":{"services":{"api":{"http":{"docker":"api","port":3000}}}}},"webhooks":{"event":{"service":"api","path":"/event","provider":"custom"}}}`, true},
		{"private HTTP team access", serviceCase("web", `{"http":{"app":true},"access":"team"}`), true},
		{"public HTTP team access", serviceCase("web", `{"http":{"app":true},"public":true,"access":"team"}`), true},
		{"no root pool default", `{"publisher_pool":true,"environments":{"local":{"services":{"web":{"http":3000}}}}}`, false},
		{"no public URL pool", serviceCase("web", `{"http":{"app":true},"public_url":{"publisher_pool":true,"access":"anonymous"}}`), false},
		{"pool boolean required", serviceCase("web", `{"http":{"app":true},"publisher_pool":"true"}`), false},
		{"removed directory", serviceCase("web", `{"http":{"app":true},"directory":"apps/web"}`), false},
		{"app", serviceCase("web", `{"http":{"app":true}}`), true},
		{"address", serviceCase("web", `{"http":{"address":3000,"readiness":{"path":"/health"},"open":true}}`), true},
		{"compose", serviceCase("db", `{"postgres":{"project":"shop-feature","file":"dev/compose.yml","compose":"db","port":5432,"tls":{"hostname":"db.internal","ca":"system"}}}`), true},
		{"compose defaults", serviceCase("db", `{"tcp":{"compose":"db","port":5432}}`), true},
		{"docker", serviceCase("cache", `{"tcp":{"docker":"shop-cache_1","port":6379}}`), true},
		{"removed public defaults", `{"public_url":{"access":"anonymous","limits":{"http":{"concurrency":3}}},"environments":{"local":{"services":{"web":{"http":{"app":true}},"db":{"tcp":{"address":5432}}}}}}`, false},
		{"public HTTPS upstream TLS name", serviceCase("web", `{"http":{"address":"https://127.0.0.1:3000","tls":{"hostname":"web.internal","ca":"system"}},"public":true}`), true},
		{"MySQL system TLS", serviceCase("db", `{"mysql":{"address":3306,"tls":{}}}`), true},
		{"MySQL system CA", serviceCase("db", `{"mysql":{"address":"db.internal:3306","tls":{"hostname":"db.internal","ca":"system"}}}`), true},
		{"RDS regional CA", serviceCase("db", `{"postgres":{"address":"db.abc.us-east-1.rds.amazonaws.com:5432","tls":{"ca":"aws-rds"}}}`), true},
		{"RDS CA wrong protocol", serviceCase("db", `{"tcp":{"address":5432,"tls":{"ca":"aws-rds"}}}`), false},
		{"PostgreSQL pass-through", serviceCase("db", `{"postgres":{"address":5432}}`), true},
		{"TCP name defaults to service key", serviceCase("orders", `{"tcp":{"address":5432}}`), true},
		{"removed private override", serviceCase("orders", `{"tcp":{"address":5432},"private":{}}`), false},
		{"explicit private name override", serviceCase("orders", `{"tcp":{"address":5432},"name":"database"}`), true},
		{"conflicting default and override", `{"environments":{"local":{"services":{"orders":{"tcp":{"address":5432}},"database":{"tcp":{"address":3306},"name":"orders"}}}}}`, false},
		{"duplicate mixed saved names", `{"environments":{"local":{"services":{"one":{"http":{"app":true},"name":"db"},"two":{"tcp":{"address":3306},"name":"db"}}}}}`, false},
		{"empty explicit private name", serviceCase("db", `{"tcp":{"address":5432},"name":""}`), false},
		{"invalid private name", serviceCase("db", `{"tcp":{"address":5432},"name":"db-"}`), false},
		{"TCP with public URL", serviceCase("db", `{"tcp":{"address":5432},"public_url":{"hostname":"https://db.example.com"}}`), false},
		{"HTTP name override", serviceCase("web", `{"http":{"app":true,"access":"anonymous"},"name":"website"}`), true},
		{"HTTP exact hostname", serviceCase("web", `{"http":{"app":true},"hostname":"website.example"}`), true},
		{"duplicate exact hostnames", `{"environments":{"local":{"services":{"web":{"http":{"app":true},"hostname":"website.example"},"other":{"http":{"app":true},"hostname":"website.example"}}}}}`, false},
		{"saved name and endpoint hostname", serviceCase("web", `{"http":{"app":true},"name":"website","hostname":"website.example"}`), true},
		{"non HTTP exact hostname", serviceCase("db", `{"postgres":{"address":5432},"hostname":"db.example","domain":"example","ephemeral":true,"require_post_quantum":true,"traffic":{"connections":8}}`), true},
		{"hostname origin rejected", serviceCase("web", `{"http":{"app":true},"hostname":"https://website.example"}`), false},
		{"hostname outside domain", serviceCase("web", `{"http":{"app":true},"hostname":"website.example","domain":"other.example"}`), false},
		{"removed tunnel block", serviceCase("web", `{"http":{"app":true},"tunnel":{}}`), false},
		{"removed nested name", serviceCase("web", `{"http":{"app":true},"public_url":{"name":"website"}}`), false},
		{"existing sshd", serviceCase("shell", `{"tcp":{"address":"localhost:22"}}`), true},
		{"HTTP private", serviceCase("web", `{"http":3000,"private":{"name":"web"}}`), false},
		{"old private target TLS", serviceCase("db", `{"postgres":{"address":5432,"tls":{"mode":"postgres","server_name":"db.internal"}}}`), false},
		{"default system CA", serviceCase("db", `{"postgres":{"address":5432,"tls":{"hostname":"db.internal"}}}`), true},
		{"TCP explicit direct TLS", serviceCase("db", `{"tcp":{"address":5432,"tls":{}}}`), true},
		{"private HTTP target TLS", serviceCase("api", `{"http":{"address":"https://api.internal:8443","tls":{}}}`), true},
		{"private HTTP app target TLS", serviceCase("api", `{"http":{"app":true,"tls":{"hostname":"api.internal"}}}`), true},
		{"removed nested target", serviceCase("api", `{"http":{"app":true,"tls":{"ca":"system"}},"target":{"type":"address","address":3000}}`), false},
		{"private HTTP bare address", serviceCase("api", `{"http":{"address":"api.internal:8443"}}`), true},
		{"private publisher TLS", serviceCase("api", `{"http":{"address":"https://api.internal:8443","tls":{"ca":"system"}}}`), true},
		{"removed TLS name", serviceCase("db", `{"postgres":{"address":5432,"tls":{"server_name":"db.internal"}}}`), false},
		{"removed CA file", serviceCase("db", `{"postgres":{"address":5432,"tls":{"ca_file":"ca.pem"}}}`), false},
		{"CA path", serviceCase("db", `{"postgres":{"address":5432,"tls":{"ca":"ca.pem"}}}`), false},
		{"public HTTP has no visitor target TLS", serviceCase("api", `{"http":{"address":"https://api.internal:8443","tls":{}},"public":true,"visitor_tls":{}}`), false},
		{"public HTTPS uses verified system trust", serviceCase("api", `{"http":{"address":"https://api.internal:8443"},"public":true}`), true},
		{"app system TLS", serviceCase("web", `{"http":{"app":true,"tls":{"ca":"system","hostname":"app.internal"}}}`), true},
		{"insecure CA URL", serviceCase("db", `{"postgres":{"address":5432,"tls":{"ca":"http://certs.example.com/root.pem"}}}`), false},
		{"CA URL credentials", serviceCase("db", `{"postgres":{"address":5432,"tls":{"ca":"https://user:password@certs.example.com/ca.pem"}}}`), false},
		{"CA outside project", serviceCase("db", `{"postgres":{"address":5432,"tls":{"ca_file":"../ca.pem"}}}`), false},
		{"invalid TLS hostname", serviceCase("db", `{"mysql":{"address":3306,"tls":{"hostname":"db/path"}}}`), false},
		{"invalid CA URL port", serviceCase("db", `{"postgres":{"address":5432,"tls":{"ca":"https://certs.example.com:65536/ca.pem"}}}`), false},
		{"invalid TLS A-label", serviceCase("db", `{"postgres":{"address":5432,"tls":{"hostname":"xn--a.example"}}}`), false},
		{"HTTP database TLS mode", serviceCase("web", `{"http":{"address":"https://db.internal","tls":{"mode":"postgres"}}}`), false},
		{"retention", `{"inspection":{"mode":"summary","retention":"720h","max_bytes":"1024MiB"}}`, true},
		{"traffic", serviceCase("web", `{"http":{"app":true,"limits":{"rate":{"count":5,"per":"1m","burst":10}}},"traffic":{"connections":8,"rate":5,"rate_per":"1s","burst":10,"upload_bytes":1048576,"download_bytes":2097152,"total_upload_bytes":4194304}}`), true},
		{"old root publish", `{"publish":{"target":3000}}`, false},
		{"old root readiness", `{"readiness":{"path":"/"}}`, false},
		{"old service publish", serviceCase("web", `{"http":{"app":true},"publish":{"target":3000}}`), false},
		{"old service readiness", serviceCase("web", `{"http":{"app":true},"readiness":{"path":"/"}}`), false},
		{"old mounts", serviceCase("web", `{"http":{"app":true},"paths":{"/api":"api"}}`), false},
		{"old limits", `{"public_url":{"limits":{"concurrency":2}}}`, false},
		{"old browser opening", `{"public_url":{"open":true}}`, false},
		{"visitor TLS", serviceCase("web", `{"http":{"address":3000,"tls":{"passthrough":true}}}`), false},
		{"app discovery fields", serviceCase("web", `{"http":{"app":true,"port":3000}}`), false},
		{"address discovery fields", serviceCase("web", `{"http":{"address":3000,"service":"web"}}`), false},
		{"missing address", serviceCase("web", `{"http":{}}`), false},
		{"compose project optional", serviceCase("web", `{"http":{"file":"compose.yml","compose":"web","port":3000}}`), true},
		{"compose outside project", serviceCase("web", `{"http":{"project":"shop","file":"../compose.yml","compose":"web","port":3000}}`), false},
		{"compose absolute", serviceCase("web", `{"http":{"project":"shop","file":"/compose.yml","compose":"web","port":3000}}`), false},
		{"compose foreign field", serviceCase("web", `{"http":{"project":"shop","file":"compose.yml","compose":"web","port":3000,"container":"web"}}`), false},
		{"docker option", serviceCase("web", `{"http":{"docker":"--all","port":3000}}`), false},
		{"docker filter", serviceCase("web", `{"http":{"docker":"name=web","port":3000}}`), false},
		{"docker slash", serviceCase("web", `{"http":{"docker":"/web","port":3000}}`), false},
		{"docker foreign field", serviceCase("web", `{"http":{"docker":"web","port":3000,"file":"compose.yml"}}`), false},
		{"zero port", serviceCase("db", `{"tcp":{"docker":"db","port":0}}`), false},
		{"large port", serviceCase("db", `{"tcp":{"docker":"db","port":65536}}`), false},
		{"TCP app", serviceCase("db", `{"tcp":{"app":true}}`), false},
		{"TCP HTTP", serviceCase("db", `{"tcp":{"address":5432,"open":false}}`), false},
		{"HTTP TCP limits", serviceCase("web", `{"http":{"app":true,"limits":{"tcp":{"total":1}}}}`), false},
		{"TLS plain HTTP", serviceCase("web", `{"http":{"address":3000,"tls":{}}}`), false},
		{"TLS invalid name", serviceCase("db", `{"postgres":{"address":5432,"tls":{"hostname":"db/path"}}}`), false},
		{"null target", serviceCase("web", `null`), false},
		{"null variant field", serviceCase("web", `{"http":{"app":true,"address":null}}`), false},
		{"numeric Docker identifier", serviceCase("web", `{"http":{"docker":123,"port":3000}}`), false},
		{"short retention", `{"inspection":{"retention":"59s"}}`, false},
		{"long retention", `{"inspection":{"retention":"721h"}}`, false},
		{"small inspection", `{"inspection":{"max_bytes":"1023KiB"}}`, false},
		{"large inspection", `{"inspection":{"max_bytes":"2GiB"}}`, false},
		{"overflow inspection", `{"inspection":{"max_bytes":"9999999999999999999999GiB"}}`, false},
		{"unsafe count", serviceCase("web", `{"http":{"app":true,"limits":{"total":9007199254740992}}}`), false},
		{"unsafe traffic", serviceCase("web", `{"http":{"app":true},"traffic":{"total_upload_bytes":9007199254740992}}`), false},
		{"removed byte total", serviceCase("web", `{"http":{"app":true},"traffic":{"total_bytes":1000}}`), false},
		{"removed byte rate", serviceCase("web", `{"http":{"app":true},"traffic":{"rate":{"bytes":1000,"per":"1s"}}}`), false},
		{"partial HTTP rate", serviceCase("web", `{"http":{"app":true,"limits":{"rate":{"count":1}}}}`), false},
		{"zero traffic period", serviceCase("web", `{"http":{"app":true},"traffic":{"rate_per":"0s"}}`), false},
		{"null traffic", serviceCase("web", `{"http":{"app":true},"traffic":null}`), false},
		{"removed root traffic", `{"traffic":{"connections":8}}`, false},
		{"removed binding limits", serviceCase("web", `{"http":{"app":true},"limits":{"http":{"total":1}}}`), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			var value map[string]any
			if err := json.Unmarshal([]byte(test.value), &value); err != nil {
				t.Fatal(err)
			}
			// preserve integer YAML tags rather than marshaling float64 exponents.
			integerValues(value)
			document := map[string]any{"version": 1, "tnl": value}
			jsonData, err := json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			yamlData, err := yaml.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			for ext, data := range map[string][]byte{"json": jsonData, "yml": yamlData} {
				file := filepath.Join(t.TempDir(), "tnl."+ext)
				if err := os.WriteFile(file, data, 0600); err != nil {
					t.Fatal(err)
				}
				_, err := LoadDocument(file)
				if (err == nil) != test.valid {
					t.Fatalf("%s valid=%v, want %v: %v", ext, err == nil, test.valid, err)
				}
			}
		})
	}
}

func integerValues(value map[string]any) {
	for key, child := range value {
		switch n := child.(type) {
		case float64:
			value[key] = int64(n)
		case map[string]any:
			integerValues(n)
		}
	}
}

func TestInspectionMergeWithoutChangingDefaults(t *testing.T) {
	retention := Duration(24 * time.Hour)
	size := ByteSize(64 << 20)
	mode := InspectionSummary
	none := InspectionNone
	merged := MergeInspection(&Inspection{Mode: &mode, Retention: &retention, MaxBytes: &size}, &Inspection{Mode: &none})
	if *merged.Mode != InspectionNone || merged.Retention != &retention || merged.MaxBytes != &size {
		t.Fatalf("inspection: %#v", merged)
	}
	merged.Mode = nil
	if mode != InspectionSummary {
		t.Fatal("inspection resolution changed project defaults")
	}
}

func TestNativeResolutionHelpersSelectProtocolAndInspection(t *testing.T) {
	count, connections, burst := 5, 2, 10
	per := Duration(time.Second)
	limits := &WorkLimits{Rate: &Rate{Count: &count, Per: &per, Burst: &burst}}
	http, err := ResolveWorkLimits(limits)
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := ResolveWorkLimits(&WorkLimits{Total: &connections})
	if err != nil {
		t.Fatal(err)
	}
	if http.RateRequests != 5 || http.RateBurst != 10 || http.RatePer != time.Second || tcp.Requests != 2 || tcp.RateRequests != 0 {
		t.Fatalf("HTTP=%+v TCP=%+v", http, tcp)
	}
	policy, err := ResolveInspection(nil, "tcp")
	if err != nil || policy.Mode != "none" || policy.Retention != 24*time.Hour || policy.MaxBytes != 64<<20 {
		t.Fatalf("inspection=%+v: %v", policy, err)
	}
	mode := InspectionSummary
	policy, err = ResolveInspection(&Inspection{Mode: &mode}, "postgres")
	if err != nil || policy.Mode != "none" {
		t.Fatalf("TCP inspection=%+v: %v", policy, err)
	}
	policy, err = ResolveInspection(nil, "http")
	if err != nil || policy.Mode != "summary" {
		t.Fatalf("HTTP inspection=%+v: %v", policy, err)
	}
	policy, err = ResolveInspection(nil, "ssh")
	if err == nil {
		t.Fatalf("removed SSH protocol accepted: %+v", policy)
	}
	if MatchesDockerIdentifier("abc123", "abc123456789", "/database") || !MatchesDockerIdentifier("database", "abc123456789", "/database") {
		t.Fatal("Docker exact identity matching failed")
	}
}

func TestServiceNameDefaultsToValidatedServiceKey(t *testing.T) {
	protocol := "tcp"
	service := Service{Protocol: &protocol, Target: &ServiceTarget{Type: "address", Address: targetPointer("5432")}}
	if got := ServiceName("orders", service); got != "orders" {
		t.Fatalf("default private name = %q", got)
	}
	override := "database"
	service.Name = &override
	if got := ServiceName("orders", service); got != override {
		t.Fatalf("explicit private name = %q", got)
	}
	if err := ValidateTNL(TNL{Services: Services{"orders": service}}); err != nil {
		t.Fatal(err)
	}
}

func TestSavedServiceNamesAndExactHostnamesHaveDeterministicCollisions(t *testing.T) {
	name, hostname := "database", "web.example"
	for _, test := range []struct {
		services Services
		want     string
	}{
		{Services{"beta": {Name: &name}, "alpha": {Name: &name}}, `services.beta: saved name "database" is already used by services.alpha`},
		{Services{"beta": {Hostname: &hostname}, "alpha": {Hostname: &hostname}}, "services.beta: hostname is already used by services.alpha"},
	} {
		if err := ValidateTNL(TNL{Services: test.services}); err == nil || err.Error() != test.want {
			t.Fatalf("collision = %v, want %s", err, test.want)
		}
	}
}

func TestTrafficSelectionUsesIndependentControlFields(t *testing.T) {
	connections, rate, burst := 12, 7, 15
	upload, download, totalDownload := int64(1<<20), int64(2<<20), int64(10<<20)
	period := Duration(2 * time.Second)
	service := &TrafficLimits{Connections: &connections, Rate: &rate, RatePer: &period, UploadBytes: &upload, Burst: &burst, DownloadBytes: &download, TotalDownloadBytes: &totalDownload}
	selection, err := ResolveTrafficSelection(service)
	if err != nil || selection.Connections != &connections || selection.Rate != &rate || selection.RatePer == nil || *selection.RatePer != "2s" || selection.Burst != &burst || selection.UploadBytes != &upload || selection.DownloadBytes != &download || selection.TotalDownloadBytes != &totalDownload || selection.TotalUploadBytes != nil {
		t.Fatalf("traffic selection = %+v: %v", selection, err)
	}
	selection.RatePer = nil
	if service.RatePer == nil {
		t.Fatal("resolving traffic changed its configured period")
	}
	if empty, err := ResolveTrafficSelection(nil); err != nil || empty != nil {
		t.Fatalf("empty traffic selection = %+v: %v", empty, err)
	}
}

func TestYAMLRejectsCoercionsInAnchorsAndRecursiveAliases(t *testing.T) {
	for _, contents := range []string{
		"version: 1\ntnl:\n  environments:\n    local:\n      services:\n        web:\n          http: &target {docker: 123, port: 3000}\n        other:\n          http:\n            <<: *target\n",
		"version: 1\ntnl: &root\n  environments: *root\n",
	} {
		file := filepath.Join(t.TempDir(), "tnl.yml")
		if err := os.WriteFile(file, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadDocument(file); err == nil {
			t.Fatal("YAML coercion or recursive alias was accepted")
		}
	}
}
