package main

import (
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/invopop/jsonschema"
	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/region"
)

func TestSchemaInventoryAndCloudSelectorBounds(t *testing.T) {
	ports, ok := tnldSchema().Properties.Get("service_port_ranges")
	if !ok || ports.MinItems != nil || ports.MaxItems != nil || ports.Default != nil {
		t.Fatal("inventory metadata", ports)
	}
	for _, protocol := range []string{"postgres", "mysql", "kubernetes"} {
		for _, variant := range targetSchema(protocol).OneOf {
			if variant.Type != "object" || !slices.Contains([]string{"eks", "rds_instance", "rds_cluster"}, variant.Required[0]) {
				continue
			}
			region, _ := variant.Properties.Get("region")
			if region.Pattern != config.AWSRegionPattern || region.MaxLength == nil || *region.MaxLength != 32 {
				t.Fatal("cloud region metadata", region)
			}
			name, _ := variant.Properties.Get(variant.Required[0])
			if protocol != "kubernetes" && (name.Pattern != config.RDSNamePattern || name.Not == nil) {
				t.Fatal("RDS name metadata", name)
			}
		}
	}
}

func TestServerSchemaExposesOnlyPublisherConnectionStreamLimit(t *testing.T) {
	properties := tnldSchema().Properties
	if _, found := properties.Get("quic_max_incoming_streams"); found {
		t.Fatal("removed QUIC-named stream setting is still exposed")
	}
	streams, found := properties.Get("publisher_connection_stream_limit")
	if !found || streams.Default != int64(-1) {
		t.Fatal("publisher connection stream limit lost its automatic default", streams)
	}
}

func TestIngressBudgetsRequirePositiveExplicitValues(t *testing.T) {
	properties := tnldSchema().Properties
	for name, expected := range map[string]int{"ingress_peer_limit": 128, "ingress_relay_connection_limit": 256} {
		budget, found := properties.Get(name)
		if !found || budget.Minimum != "1" || budget.Default != expected {
			t.Fatalf("%s: %#v", name, budget)
		}
	}
}

func TestAccessSchemaDescribesNormalizedNotRawPrefixLimit(t *testing.T) {
	ip, found := accessSchema("restricted", "anonymous").OneOf[1].Properties.Get("ip")
	if !found || ip.MinItems == nil || *ip.MinItems != 1 || ip.MaxItems != nil || ip.UniqueItems ||
		!strings.Contains(ip.Description, "256 normalized") {
		t.Fatal("schema rejects aliases before normalization or omits the normalized limit", ip)
	}
}

func TestSchemaSourceScopesServerAndTeamToProject(t *testing.T) {
	reflector := &jsonschema.Reflector{
		Anonymous: true, ExpandedStruct: true, RequiredFromJSONSchemaTags: true,
		Mapper: schemaForType,
	}
	schema := reflector.Reflect(config.Document{})
	tnl := schema.Definitions["Project"]
	if tnl == nil {
		t.Fatal("project definition is missing")
	}
	for _, property := range []string{"server", "team", "environments"} {
		if _, found := tnl.Properties.Get(property); !found {
			t.Fatalf("TNL property %q is missing", property)
		}
	}
	services := schemaForType(reflect.TypeOf(map[string]config.Binding{}))
	if services.MaxProperties != nil || services.PropertyNames == nil ||
		services.PropertyNames.Pattern == "" || services.AdditionalProperties == nil {
		t.Fatalf("services schema = %#v", services)
	}
	binding := services.AdditionalProperties.OneOf[0]
	if _, found := binding.Properties.Get("directory"); found {
		t.Fatal("removed service directory is still exposed")
	}
	http := httpSettingsSchema()
	if paths, found := http.Properties.Get("paths"); !found || paths.AdditionalProperties == nil || len(paths.AdditionalProperties.OneOf) != 2 {
		t.Fatalf("service path mount schema = %#v", paths)
	}
	for _, property := range []string{"server", "team"} {
		if _, found := binding.Properties.Get(property); found {
			t.Fatalf("service %s property must be project-wide", property)
		}
	}
	if _, found := binding.Properties.Get("ephemeral"); !found {
		t.Fatal("service ephemeral property is missing")
	}
	if idle, found := http.Properties.Get("request_body_idle_timeout"); !found || idle.Pattern != config.DurationPattern || idle.Default != "30s" {
		t.Fatal("HTTP body idle timeout lost its syntax or default", idle)
	}
	if cache, found := http.Properties.Get("cache"); !found {
		t.Fatal("HTTP response cache schema is missing")
	} else {
		for name, expected := range map[string]int{"max_bytes": 32 << 20, "max_entry_bytes": 1 << 20, "max_entries": 1024} {
			field, found := cache.Properties.Get(name)
			if !found || field.Minimum != "1" || field.Maximum != "9007199254740991" || field.Default != expected {
				t.Fatal("cache limit lost its bounds or default", name, field)
			}
		}
	}
	if limits, found := http.Properties.Get("limits"); !found || limits.Properties == nil {
		t.Fatal("HTTP limits are missing")
	} else if concurrency, found := limits.Properties.Get("concurrency"); !found || concurrency.Minimum != "1" || concurrency.Maximum != "9007199254740991" {
		t.Fatalf("HTTP concurrency schema = %#v", concurrency)
	}
	if _, found := binding.Properties.Get("allow_providers"); found {
		t.Fatal("service-wide provider grants must not be generated")
	}
	webhook := schemaForType(reflect.TypeOf(config.Webhook{}))
	if provider, found := webhook.Properties.Get("provider"); !found || len(provider.Enum) != 23 || provider.Enum[0] != "amazon-sns" {
		t.Fatalf("webhook provider schema = %#v", provider)
	}
	if ips, found := webhook.Properties.Get("source_ips"); !found || ips.MinItems == nil || *ips.MinItems != 1 {
		t.Fatalf("webhook source override schema = %#v", ips)
	}
	if access, found := http.Properties.Get("access"); !found || len(access.OneOf) != 2 {
		t.Fatalf("HTTP visitor access schema = %#v", access)
	}
	keys := map[string]string{}
	collectTypeScriptKeys(reflect.TypeOf(config.Project{}), keys)
	if keys["allow_ip"] != "" || keys["source_ips"] != "sourceIPs" || keys["startup_timeout"] != "" || keys["request_limit"] != "" || keys["strip_prefix"] != "stripPrefix" || keys["require_post_quantum"] != "requirePostQuantum" || keys["request_body_idle_timeout"] != "requestBodyIdleTimeout" {
		t.Fatalf("TypeScript key mappings = %#v", keys)
	}
	duration := schemaForType(reflect.TypeOf(config.Duration(0)))
	if duration.Pattern != config.DurationPattern {
		t.Fatalf("duration pattern = %q", duration.Pattern)
	}
}

func TestEnvironmentSchemaRequiresIntegrationAndOneProtocol(t *testing.T) {
	environments := schemaForType(reflect.TypeOf(map[string]config.Environment{}))
	local, ok := environments.Properties.Get("local")
	if !ok || local.AdditionalProperties != jsonschema.FalseSchema || !slices.Equal(environments.AdditionalProperties.Required, []string{"via"}) {
		t.Fatal("only remote environments must require via")
	}
	if _, found := local.Properties.Get("via"); found {
		t.Fatal("local cannot assign an integration")
	}
	preferences, found := environments.AdditionalProperties.Properties.Get("preferred_regions")
	if !found || preferences.MaxItems == nil || *preferences.MaxItems != region.MaxPreferences || !preferences.UniqueItems || preferences.Items.Type != "string" {
		t.Fatal("saved deployment preferences lost their schema", preferences)
	}
	if public, found := environments.AdditionalProperties.Properties.Get("public"); !found || public != jsonschema.FalseSchema {
		t.Fatal("deployment schema allows reachability outside a service binding")
	}
	protocols := []string{"http", "tcp", "postgres", "mysql", "kubernetes"}
	if len(bindingSchema().OneOf) != len(protocols) {
		t.Fatal("missing protocol variant")
	}
	for i, binding := range bindingSchema().OneOf {
		if !slices.Equal(binding.Required, []string{protocols[i]}) {
			t.Fatal("binding must require exactly one protocol", binding.Required)
		}
		for _, other := range protocols {
			target, found := binding.Properties.Get(other)
			if !found || (target == jsonschema.FalseSchema) != (other != protocols[i]) {
				t.Fatalf("%s binding has wrong %s selection", protocols[i], other)
			}
		}
		if name, found := binding.Properties.Get("name"); !found || name.Pattern == "" {
			t.Fatal("explicit endpoint name must be validated")
		}
		if _, found := binding.Properties.Get("protocol"); found {
			t.Fatal("binding repeats a logical protocol")
		}
		if public, found := binding.Properties.Get("public"); !found || public.Type != "boolean" || len(binding.AllOf) != 0 {
			t.Fatal("binding lost independent explicit exposure")
		}
		if policy, found := binding.Properties.Get("require_post_quantum"); !found || policy.Type != "boolean" || policy.Default != config.VisitorPostQuantumRequired(nil) {
			t.Fatal("binding schema lost the strict visitor TLS default")
		}
		if _, ok := binding.Properties.Get("publisher_addresses"); ok != (protocols[i] == "http") {
			t.Fatal("publisher addresses require HTTP")
		}
		for _, field := range []string{"hostname", "domain", "ephemeral", "require_post_quantum", "traffic"} {
			if _, found := binding.Properties.Get(field); !found {
				t.Fatalf("binding lost direct field %s", field)
			}
		}
		if _, found := binding.Properties.Get("public_url"); found {
			t.Fatal("binding retains another publication family")
		}
	}
}

func TestSchemaHasDisjointTargetsAndNoRetiredPublicFields(t *testing.T) {
	reflector := &jsonschema.Reflector{Anonymous: true, ExpandedStruct: true, RequiredFromJSONSchemaTags: true, Mapper: schemaForType}
	schema := reflector.Reflect(config.Document{})
	for _, key := range []string{"services", "deployments", "publish", "readiness", "public_url", "traffic", "hostname", "domain", "ephemeral", "require_post_quantum"} {
		if _, found := schema.Definitions["Project"].Properties.Get(key); found {
			t.Fatalf("retired root %s is generated", key)
		}
	}
	service := bindingSchema().OneOf[0]
	for _, key := range []string{"publisher_alias_parent", "certificate_scope", "publish", "readiness", "paths", "directory", "public_url", "limits", "open"} {
		if _, found := service.Properties.Get(key); found {
			t.Fatalf("retired service %s is generated", key)
		}
	}
	for _, variant := range targetSchema("http").OneOf {
		if variant.Type != "object" {
			continue
		}
		kind := variant.Required[0]
		if _, found := variant.Properties.Get("target_security"); found {
			t.Fatal("project target policy must live under tls")
		}
		tls, found := variant.Properties.Get("tls")
		if !found || len(tls.OneOf) != 2 || tls.OneOf[0].Type != "boolean" || tls.OneOf[1].AdditionalProperties != jsonschema.FalseSchema {
			t.Fatal("target TLS lost its boolean or closed object forms")
		}
		compatibility, found := tls.OneOf[1].Properties.Get("allow_classical")
		if !found || compatibility.Type != "boolean" {
			t.Fatal("target TLS lost classical compatibility")
		}
		if kind == "compose" && (slices.Contains(variant.Required, "project") || slices.Contains(variant.Required, "file") || !slices.Contains(variant.Required, "port")) {
			t.Fatalf("Compose target required fields = %v", variant.Required)
		}
		if kind == "app" {
			for _, field := range []string{"address", "project", "file", "compose", "port", "docker"} {
				if value, found := variant.Properties.Get(field); !found || value != jsonschema.FalseSchema {
					t.Fatalf("app target permits %s", field)
				}
			}
		}
		if kind == "compose" || kind == "docker" {
			port, found := variant.Properties.Get("port")
			if !found || port.Minimum != "1" || port.Maximum != "65535" {
				t.Fatal("private port bounds missing")
			}
		}
	}
	if _, found := httpSettingsSchema().Properties.Get("open"); !found {
		t.Fatal("browser opening is missing from HTTP settings")
	}
	traffic, _ := service.Properties.Get("traffic")
	for _, key := range []string{"connections", "rate", "rate_per", "burst", "upload_bytes", "download_bytes", "total_connections", "total_upload_bytes", "total_download_bytes"} {
		if _, found := traffic.Properties.Get(key); !found {
			t.Fatalf("traffic field %s is missing", key)
		}
	}
	for _, key := range []string{"total_bytes", "burst_bytes"} {
		if _, found := traffic.Properties.Get(key); found {
			t.Fatalf("combined traffic field %s is exposed", key)
		}
	}
	pattern := regexp.MustCompile(schemaForType(reflect.TypeOf(config.ByteSize(0))).Pattern)
	for _, size := range []string{"1MiB", "1024KiB", "1024MiB", "1048576KiB", "1GiB"} {
		if !pattern.MatchString(size) {
			t.Fatalf("schema rejected %s", size)
		}
	}
	for _, size := range []string{"1023KiB", "1048577KiB", "1025MiB", "2GiB", "1MB", "+1MiB", "1.5MiB"} {
		if pattern.MatchString(size) {
			t.Fatalf("schema accepted %s", size)
		}
	}
}

func TestEnvironmentSchemaRetainsTargetTLSAndDisjointDiscovery(t *testing.T) {
	for protocol, want := range map[string][]string{
		"tcp":        {"address", "compose", "docker"},
		"http":       {"app", "address", "compose", "docker"},
		"kubernetes": {"address", "eks"},
		"postgres":   {"address", "compose", "docker", "rds_instance", "rds_cluster"},
		"mysql":      {"address", "compose", "docker", "rds_instance", "rds_cluster"},
	} {
		var got []string
		for _, variant := range targetSchema(protocol).OneOf {
			if variant.Type != "object" {
				continue
			}
			kind := variant.Required[0]
			got = append(got, kind)
			tls, _ := variant.Properties.Get("tls")
			if tls == nil || len(tls.OneOf) != 2 || tls.OneOf[0].Type != "boolean" || tls.OneOf[1].AdditionalProperties != jsonschema.FalseSchema {
				t.Fatal("target TLS must accept booleans and a closed object for every supported target")
			}
			if kind == "eks" || strings.HasPrefix(kind, "rds_") {
				ca, _ := tls.OneOf[1].Properties.Get("ca")
				hostname, _ := tls.OneOf[1].Properties.Get("hostname")
				if tls.OneOf[0].Const != true || ca != jsonschema.FalseSchema || hostname != jsonschema.FalseSchema {
					t.Fatal("cloud target must discover its own trust")
				}
				if slices.Contains(variant.Required, "region") {
					t.Fatal("remote discovery can use the integration's region")
				}
			}
			if _, found := tls.OneOf[1].Properties.Get("mode"); found {
				t.Fatal("protocol must select negotiation without a second mode")
			}
			for _, field := range []string{"address", "app", "compose", "docker", "rds_instance", "rds_cluster", "eks"} {
				value, found := variant.Properties.Get(field)
				if !found || (value == jsonschema.FalseSchema) != (field != kind) {
					t.Fatalf("%s target has wrong %s selector", kind, field)
				}
			}
		}
		if !slices.Equal(got, want) {
			t.Fatalf("%s targets = %v, want %v", protocol, got, want)
		}
	}
}
