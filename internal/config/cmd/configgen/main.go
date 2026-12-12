package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/invopop/jsonschema"
	clientproject "github.com/madebyentropy/tnl/internal/client/project"
	"github.com/madebyentropy/tnl/internal/config"
	daemonconfig "github.com/madebyentropy/tnl/internal/daemon/config"
	"github.com/madebyentropy/tnl/internal/naming"
	ingresspool "github.com/madebyentropy/tnl/internal/naming/ingresspool"
	"github.com/madebyentropy/tnl/internal/policy/applicationlimits"
	"github.com/madebyentropy/tnl/internal/policy/trafficlimits"
	"github.com/madebyentropy/tnl/internal/region"
)

func main() {
	root, err := repositoryRoot()
	if err != nil {
		fatal(err)
	}
	reflector := &jsonschema.Reflector{
		Anonymous: true, ExpandedStruct: true, RequiredFromJSONSchemaTags: true,
		Mapper: schemaForType,
	}
	schema := reflector.Reflect(config.Document{})
	schema.Version = "https://json-schema.org/draft/2020-12/schema"
	schema.ID = "https://tnl.dev/schema/v1.json"
	if property, ok := schema.Properties.Get("version"); ok {
		property.Const = config.DocumentVersion
		property.Description = "Configuration format version."
	}
	data, err := json.MarshalIndent(schema, "", "  ")
	if err != nil {
		fatal(err)
	}
	if err := writeFile(filepath.Join(root, "schema", "v1.json"), append(data, '\n')); err != nil {
		fatal(err)
	}
	keys := make(map[string]string)
	collectTypeScriptKeys(reflect.TypeOf(config.Project{}), keys)
	// keep the retired field forbidden for inferred TypeScript objects too.
	keys["publisher_pool"] = "publisherPool"
	data, err = json.MarshalIndent(keys, "", "  ")
	if err != nil {
		fatal(err)
	}
	if err := writeFile(filepath.Join(root, "internal", "client", "project", "keys.gen.json"), append(data, '\n')); err != nil {
		fatal(err)
	}
}

func repositoryRoot() (string, error) {
	directory, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(directory, "go.mod")); err == nil {
			return directory, nil
		}
		parent := filepath.Dir(directory)
		if parent == directory {
			return "", errors.New("repository root not found")
		}
		directory = parent
	}
}

func schemaForType(valueType reflect.Type) *jsonschema.Schema {
	switch valueType {
	case reflect.TypeOf(config.DeploymentWorkload{}):
		result := schemaForType(reflect.TypeOf(config.Workload{}))
		for _, variant := range result.OneOf {
			variant.Properties.Set("deployment", &jsonschema.Schema{Type: "string", Pattern: `^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$`, Not: &jsonschema.Schema{Const: "local"}})
			variant.Required = append(variant.Required, "deployment")
		}
		return result
	case reflect.TypeOf(config.Target("")):
		return &jsonschema.Schema{OneOf: []*jsonschema.Schema{
			{Type: "string", MinLength: integerPointer(1)},
			{Type: "integer", Minimum: "1", Maximum: "65535"},
		}}
	case reflect.TypeOf(config.Duration(0)):
		return &jsonschema.Schema{Type: "string", Pattern: config.DurationPattern}
	case reflect.TypeOf(config.ByteSize(0)):
		return &jsonschema.Schema{Type: "string", Pattern: `^(102[4-9]|10[3-9][0-9]|1[1-9][0-9]{2}|[2-9][0-9]{3}|[1-9][0-9]{4,5}|10[0-3][0-9]{4}|104[0-7][0-9]{3}|1048[0-4][0-9]{2}|10485[0-6][0-9]|104857[0-6])KiB$|^([1-9]|[1-9][0-9]|[1-9][0-9]{2}|10[01][0-9]|102[0-4])MiB$|^1GiB$`}
	case reflect.TypeOf(map[string]config.ServiceDeclaration{}):
		return servicesSchema()
	case reflect.TypeOf(config.DeploymentBinding{}):
		return deploymentBindingSchema()
	case reflect.TypeOf(map[string]config.DeploymentBinding{}):
		return &jsonschema.Schema{Type: "object", PropertyNames: serviceNameSchema(), AdditionalProperties: deploymentBindingSchema()}
	case reflect.TypeOf(config.Workload{}):
		type declaration config.Workload
		base := (&jsonschema.Reflector{Anonymous: true, ExpandedStruct: true, DoNotReference: true, RequiredFromJSONSchemaTags: true, Mapper: schemaForType}).Reflect(declaration{})
		result := &jsonschema.Schema{}
		providers := []string{"github", "vercel", "fly", "oidc", "google", "kubernetes", "gitlab"}
		for _, provider := range providers {
			props := jsonschema.NewProperties()
			for _, other := range providers {
				if other != provider {
					props.Set(other, jsonschema.FalseSchema)
				}
			}
			for _, key := range []string{"services", "max_duration", "token", provider} {
				if property, ok := base.Properties.Get(key); ok {
					props.Set(key, property)
				}
			}
			result.OneOf = append(result.OneOf, &jsonschema.Schema{Type: "object", Properties: props, Required: []string{provider, "services"}, AdditionalProperties: jsonschema.FalseSchema})
		}
		return result
	case reflect.TypeOf(config.WorkloadGitLab{}):
		type declaration config.WorkloadGitLab
		base := (&jsonschema.Reflector{Anonymous: true, ExpandedStruct: true, DoNotReference: true, RequiredFromJSONSchemaTags: true, Mapper: schemaForType}).Reflect(declaration{})
		properties := jsonschema.NewProperties()
		for pair := base.Properties.Oldest(); pair != nil; pair = pair.Next() {
			if pair.Key != "branch" && pair.Key != "tag" {
				properties.Set(pair.Key, pair.Value)
			}
		}
		sources := []any{}
		for _, source := range config.GitLabPipelineSources {
			sources = append(sources, source)
		}
		properties.Set("pipeline_source", &jsonschema.Schema{Type: "string", Enum: sources, Default: "push"})
		return workloadRefSchema(&jsonschema.Schema{Properties: properties})
	case reflect.TypeOf(config.WorkloadGitHub{}):
		properties := jsonschema.NewProperties()
		properties.Set("repository", &jsonschema.Schema{Type: "string", Pattern: `^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`})
		properties.Set("workflow", &jsonschema.Schema{Type: "string", Pattern: `^\.github/workflows/[^/*?\[\]]+\.ya?ml$`})
		properties.Set("environment", &jsonschema.Schema{Type: "string", MinLength: integerPointer(1)})
		properties.Set("reusable_workflow", &jsonschema.Schema{Type: "string", MinLength: integerPointer(1)})
		events := []any{}
		for _, event := range config.WorkloadEvents {
			events = append(events, event)
		}
		properties.Set("events", &jsonschema.Schema{Type: "array", MinItems: integerPointer(1), UniqueItems: true, Items: &jsonschema.Schema{Type: "string", Enum: events}, Default: []string{"push"}})
		return workloadRefSchema(&jsonschema.Schema{Properties: properties, Required: []string{"workflow"}})
	case reflect.TypeOf(config.WorkloadToken{}):
		result := &jsonschema.Schema{}
		for _, key := range []string{"file", "env"} {
			props := jsonschema.NewProperties()
			for _, other := range []string{"file", "env"} {
				props.Set(other, jsonschema.FalseSchema)
			}
			property := &jsonschema.Schema{Type: "string", MinLength: integerPointer(1), MaxLength: integerPointer(4096)}
			if key == "env" {
				property.Pattern = `^[A-Za-z_][A-Za-z0-9_]{0,127}$`
			}
			props.Set(key, property)
			result.OneOf = append(result.OneOf, &jsonschema.Schema{Type: "object", Properties: props, Required: []string{key}, AdditionalProperties: jsonschema.FalseSchema})
		}
		return result
	case reflect.TypeOf(map[string]config.Deployment{}):
		properties := jsonschema.NewProperties()
		properties.Set("description", &jsonschema.Schema{Type: "string", MaxLength: integerPointer(1024)})
		properties.Set("domain", &jsonschema.Schema{Type: "string", MinLength: integerPointer(1), MaxLength: integerPointer(253)})
		properties.Set("preferred_regions", &jsonschema.Schema{
			Type: "array", MaxItems: integerPointer(region.MaxPreferences), UniqueItems: true,
			Items:       &jsonschema.Schema{Type: "string"},
			Description: "Explicit relay region ordering for this saved deployment; overrides automatic publisher measurements.",
		})
		properties.Set("public", jsonschema.FalseSchema)
		properties.Set("targets", schemaForType(reflect.TypeOf(map[string]config.DeploymentBinding{})))
		// preserve rejection through TypeScript's structural assignment of inferred objects.
		properties.Set("aws", jsonschema.FalseSchema)
		return &jsonschema.Schema{Type: "object",
			PropertyNames:        serviceNameSchema(),
			AdditionalProperties: &jsonschema.Schema{Type: "object", Properties: properties, AdditionalProperties: jsonschema.FalseSchema}}
	case reflect.TypeOf(config.Webhook{}):
		return webhookSchema()
	case reflect.TypeOf(config.Alias{}):
		return aliasSchema()
	case reflect.TypeOf(map[string]config.Alias{}):
		return &jsonschema.Schema{Type: "object",
			PropertyNames: &jsonschema.Schema{Pattern: `^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$`}, AdditionalProperties: aliasSchema()}
	case reflect.TypeOf(map[string]config.Webhook{}):
		return &jsonschema.Schema{
			Type:                 "object",
			PropertyNames:        &jsonschema.Schema{Pattern: `^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$`},
			AdditionalProperties: webhookSchema(),
		}
	case reflect.TypeOf(config.TNLDSection{}):
		return tnldSchema()
	default:
		return nil
	}
}

func workloadRefSchema(base *jsonschema.Schema) *jsonschema.Schema {
	result := &jsonschema.Schema{}
	for _, selector := range []string{"", "branch", "tag"} {
		props := jsonschema.NewProperties()
		for pair := base.Properties.Oldest(); pair != nil; pair = pair.Next() {
			props.Set(pair.Key, pair.Value)
		}
		for _, key := range []string{"branch", "tag"} {
			property := jsonschema.FalseSchema
			if key == selector {
				property = &jsonschema.Schema{Type: "string", MinLength: integerPointer(1)}
			}
			props.Set(key, property)
		}
		fields := append([]string{}, base.Required...)
		if selector != "" {
			fields = append(fields, selector)
		}
		result.OneOf = append(result.OneOf, &jsonschema.Schema{Type: "object", Properties: props, Required: fields, AdditionalProperties: jsonschema.FalseSchema})
	}
	return result
}

func servicesSchema() *jsonschema.Schema {
	properties := jsonschema.NewProperties()
	properties.Set("protocol", &jsonschema.Schema{Type: "string", Enum: []any{"http", "tcp", "mysql", "postgres", "kubernetes"}, Default: "http"})
	return &jsonschema.Schema{
		Type: "object", PropertyNames: serviceNameSchema(),
		AdditionalProperties: &jsonschema.Schema{Type: "object", Properties: properties, AdditionalProperties: jsonschema.FalseSchema},
	}
}

func serviceNameSchema() *jsonschema.Schema {
	return &jsonschema.Schema{Type: "string", Pattern: `^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$`}
}

// bindings have disjoint discovery variants; their protocol comes only from the
// logical declaration and is checked with the selected deployment at runtime.
func deploymentBindingSchema() *jsonschema.Schema {
	properties := jsonschema.NewProperties()
	properties.Set("name", serviceNameSchema())
	properties.Set("auth", jsonschema.FalseSchema)
	access := jsonschema.NewProperties()
	access.Set("team", &jsonschema.Schema{Type: "boolean", Const: true})
	properties.Set("access", &jsonschema.Schema{Type: "object", Properties: access, Required: []string{"team"}, AdditionalProperties: jsonschema.FalseSchema})
	properties.Set("public", &jsonschema.Schema{Type: "boolean", Description: "Public endpoint access for this service binding, independent of visitor authorization. False keeps connector access only."})
	properties.Set("inspection", &jsonschema.Schema{Ref: "#/$defs/Inspection"})
	properties.Set("hostname", &jsonschema.Schema{Type: "string", MinLength: integerPointer(1), MaxLength: integerPointer(253), Description: "Exact canonical DNS hostname for the service endpoint; never an HTTPS origin."})
	properties.Set("publisher_alias_parent", &jsonschema.Schema{Type: "string", MaxLength: integerPointer(naming.MaxGeneratedHostnameParentBytes), Description: "Give each publisher a stable HTTP hostname for this service beneath this authorized DNS parent. Empty disables aliases; public reachability remains separate."})
	properties.Set("certificate_scope", &jsonschema.Schema{Type: "string", MinLength: integerPointer(1), MaxLength: integerPointer(naming.MaxGeneratedHostnameParentBytes), Description: "Authorize a managed wildcard for enrolled publishers of this public HTTP deployment binding. Match the publisher alias parent and directly contain the service hostname in a dedicated custom-domain subtree."})
	properties.Set("domain", &jsonschema.Schema{Type: "string", MinLength: integerPointer(1), MaxLength: integerPointer(253), Description: "Ready team domain used for the service endpoint."})
	properties.Set("ephemeral", &jsonschema.Schema{Type: "boolean", Description: "Remove the service after its publication stops."})
	properties.Set("require_post_quantum", &jsonschema.Schema{Type: "boolean", Default: config.VisitorPostQuantumRequired(nil), Description: "Require hybrid post-quantum key agreement for visitor TLS. Defaults to true; false explicitly permits classical visitor TLS. Independent of target TLS."})
	properties.Set("traffic", trafficLimitsSchema())
	httpProperties := jsonschema.NewProperties()
	httpProperties.Set("routing", &jsonschema.Schema{Type: "string", Enum: []any{"round-robin", "regional"}, Default: "regional",
		Description: "Public HTTP publisher selection for new visitor connections. Defaults to regional: prefer ready connections in the accepting ingress region, with remote fallback. round-robin spreads connections across all eligible runs. Exact publisher hostnames still select one run."})
	httpProperties.Set("expose_path", &jsonschema.Schema{Type: "boolean", Default: false,
		Description: "Expose full tnl response-path headers to every allowed HTTP visitor, including anonymous visitors. Off by default. Does not bypass visitor access or IP policy."})
	httpProperties.Set("request_body_idle_timeout", &jsonschema.Schema{Type: "string", Pattern: config.DurationPattern,
		Default:     applicationlimits.DefaultRequestBodyIdleTimeout.String(),
		Description: "Positive Go duration while awaiting incoming request body bytes; defaults to 30s. Body progress resets the timer. Target backpressure, completed uploads, responses, and WebSockets do not spend this timeout."})
	httpProperties.Set("access", accessSchema("restricted", "anonymous"))
	httpProperties.Set("limits", workLimitsSchema())
	cache := jsonschema.NewProperties()
	cache.Set("enabled", &jsonschema.Schema{Type: "boolean", Default: false,
		Description: "Turn response caching on for this service. Omit this field or set it to false to keep caching off."})
	for _, field := range []struct {
		name        string
		value       int
		description string
	}{
		{"max_bytes", 32 << 20, "Maximum cache storage in bytes for one service run, including responses still being captured or sent. The publisher-wide limit also applies. When full, tnl removes old entries or forwards without saving the response."},
		{"max_entry_bytes", 1 << 20, "Maximum storage in bytes for one cached response, including its headers, key, and body storage. Must not exceed the per-run byte limit. Larger responses still reach the visitor but are not saved."},
		{"max_entries", 1024, "Maximum saved responses per service run. Each Vary variant counts separately; for example, gzip and uncompressed responses can use two entries."},
	} {
		value := positiveInteger()
		value.Default = field.value
		value.Description = field.description
		cache.Set(field.name, value)
	}
	httpProperties.Set("cache", &jsonschema.Schema{Type: "object", Properties: cache, AdditionalProperties: jsonschema.FalseSchema,
		Description: "Save app responses in publisher memory so later requests can avoid calling the app again. Off by default. For example, Cache-Control: public, max-age=60 allows reuse for up to 60 seconds. Private, no-store, and expired responses are never reused. Visitor access and HTTP request limits still apply."})
	readiness := jsonschema.NewProperties()
	readiness.Set("path", &jsonschema.Schema{Type: "string", MinLength: integerPointer(1)})
	httpProperties.Set("readiness", &jsonschema.Schema{Type: "object", Properties: readiness, Required: []string{"path"}, AdditionalProperties: jsonschema.FalseSchema, Description: "Readiness probe for a local HTTP service. Remote publisher assignments do not support HTTP settings."})
	httpProperties.Set("open", &jsonschema.Schema{Type: "boolean"})
	mountProperties := jsonschema.NewProperties()
	mountProperties.Set("service", &jsonschema.Schema{Type: "string", Pattern: `^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$`})
	mountProperties.Set("strip_prefix", &jsonschema.Schema{Type: "boolean"})
	httpProperties.Set("paths", &jsonschema.Schema{
		Type: "object",
		AdditionalProperties: &jsonschema.Schema{OneOf: []*jsonschema.Schema{
			{Type: "string", Pattern: `^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$`},
			{Type: "object", Required: []string{"service"}, Properties: mountProperties, AdditionalProperties: jsonschema.FalseSchema},
		}},
		Description: "Mount another local HTTP service at a path on this HTTP service. Remote publisher assignments do not support path mounts.",
	})
	properties.Set("http", &jsonschema.Schema{Type: "object", Properties: httpProperties, AdditionalProperties: jsonschema.FalseSchema})
	result := targetSchema("*")
	for _, variant := range result.OneOf {
		for pair := properties.Oldest(); pair != nil; pair = pair.Next() {
			variant.Properties.Set(pair.Key, pair.Value)
		}
		kind, _ := variant.Properties.Get("type")
		if kind.Const == "address" || kind.Const == "app" {
			variant.Required = slices.DeleteFunc(variant.Required, func(name string) bool { return name == "type" })
		}
	}
	return result
}

func workLimitsSchema() *jsonschema.Schema {
	properties := jsonschema.NewProperties()
	properties.Set("total", positiveInteger())
	properties.Set("concurrency", positiveInteger())
	properties.Set("rate", rateSchema("count", "burst"))
	return &jsonschema.Schema{Type: "object", Properties: properties, AdditionalProperties: jsonschema.FalseSchema}
}

func trafficLimitsSchema() *jsonschema.Schema {
	traffic := jsonschema.NewProperties()
	for _, field := range []string{"connections", "rate", "burst", "upload_bytes", "download_bytes", "total_connections", "total_upload_bytes", "total_download_bytes"} {
		traffic.Set(field, positiveInteger())
	}
	traffic.Set("rate_per", &jsonschema.Schema{Type: "string", Pattern: config.DurationPattern})
	return &jsonschema.Schema{Type: "object", Properties: traffic, AdditionalProperties: jsonschema.FalseSchema}
}

func accessSchema(modes ...any) *jsonschema.Schema {
	properties := jsonschema.NewProperties()
	properties.Set("mode", &jsonschema.Schema{Type: "string", Enum: modes})
	properties.Set("ip", &jsonschema.Schema{Type: "array", MinItems: integerPointer(1), Items: &jsonschema.Schema{Type: "string", MaxLength: integerPointer(64)},
		Description: "At most 256 normalized IP prefixes. Addresses become host prefixes; prefixes are masked, IPv4-mapped aliases are unmapped, and equivalent entries are deduplicated and sorted. Overlapping but unequal prefixes remain distinct. IP matches only narrow the visitor access mode; they never grant access by themselves."})
	return &jsonschema.Schema{OneOf: []*jsonschema.Schema{
		{Type: "string", Enum: modes},
		{Type: "object", Properties: properties, AdditionalProperties: jsonschema.FalseSchema},
	}}
}

func webhookSchema() *jsonschema.Schema {
	properties := jsonschema.NewProperties()
	properties.Set("service", &jsonschema.Schema{Type: "string", MinLength: integerPointer(1), Description: "Configured local HTTP service. App, address, Compose and Docker targets are supported."})
	properties.Set("path", &jsonschema.Schema{Type: "string", Pattern: `^/[a-zA-Z0-9._~-]+(/[a-zA-Z0-9._~-]+)*$`})
	properties.Set("delivery", &jsonschema.Schema{Type: "string", Enum: []any{"fanout", "selected"}})
	properties.Set("methods", &jsonschema.Schema{Type: "array", MinItems: integerPointer(1), Items: &jsonschema.Schema{Type: "string", Enum: []any{"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}}, UniqueItems: true})
	// the static declaration owns its schema; runtime catalog fetching is unrelated.
	type declaration config.Webhook
	declared := (&jsonschema.Reflector{Anonymous: true, ExpandedStruct: true}).Reflect(declaration{})
	provider, _ := declared.Properties.Get("provider")
	properties.Set("provider", provider)
	properties.Set("source_ips", &jsonschema.Schema{Type: "array", MinItems: integerPointer(1), Items: &jsonschema.Schema{Type: "string"}, UniqueItems: true,
		Description: "Replace this endpoint's provider-managed sender ranges with these exact prefixes; do not union or fetch provider ranges. Other endpoints keep their own source checks. Apps still verify webhook signatures."})
	return &jsonschema.Schema{Type: "object", Required: []string{"path", "service", "provider"}, Properties: properties, AdditionalProperties: jsonschema.FalseSchema}
}

func positiveInteger() *jsonschema.Schema {
	return &jsonschema.Schema{Type: "integer", Minimum: "1", Maximum: "9007199254740991"}
}

func rateSchema(count, burst string) *jsonschema.Schema {
	properties := jsonschema.NewProperties()
	properties.Set(count, positiveInteger())
	properties.Set("per", &jsonschema.Schema{Type: "string", Pattern: config.DurationPattern})
	properties.Set(burst, positiveInteger())
	return &jsonschema.Schema{Type: "object", Properties: properties, AdditionalProperties: jsonschema.FalseSchema}
}

func targetSchema(protocol string) *jsonschema.Schema {
	variants := []*jsonschema.Schema{}
	for _, kind := range []string{"app", "address", "compose", "docker", "eks", "rds"} {
		if protocol != "*" && (kind == "app" && protocol != "http" || kind == "eks" && protocol != "kubernetes" || kind == "rds" && protocol != "postgres" && protocol != "mysql") {
			continue
		}
		properties := jsonschema.NewProperties()
		properties.Set("type", &jsonschema.Schema{Type: "string", Const: kind})
		required := []string{"type"}
		switch kind {
		case "address":
			properties.Set("address", schemaForType(reflect.TypeOf(config.Target(""))))
			required = append(required, "address")
		case "compose":
			properties.Set("project", &jsonschema.Schema{Type: "string", Pattern: `^[a-z0-9][a-z0-9_-]{0,62}$`})
			properties.Set("file", &jsonschema.Schema{Type: "string", MinLength: integerPointer(1), Pattern: `^(?!/)(?!.*(?:^|[/\\])\.\.(?:[/\\]|$))[^\\\u0000]+$`})
			properties.Set("service", &jsonschema.Schema{Type: "string", Pattern: `^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`})
			required = append(required, "service", "port")
		case "docker":
			properties.Set("container", &jsonschema.Schema{Type: "string", Pattern: `^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`})
			required = append(required, "container", "port")
		case "eks", "rds":
			properties.Set("region", &jsonschema.Schema{Type: "string", Pattern: config.AWSRegionPattern, MaxLength: integerPointer(32)})
			properties.Set("cluster", &jsonschema.Schema{Type: "string", Pattern: config.EKSNamePattern})
			required = append(required, "region")
			if kind == "eks" {
				required = append(required, "cluster")
			} else {
				nameSchema := &jsonschema.Schema{Type: "string", Pattern: config.RDSNamePattern, Not: &jsonschema.Schema{Pattern: `--|-$`}}
				properties.Set("cluster", nameSchema)
				properties.Set("instance", nameSchema)
				properties.Set("endpoint", &jsonschema.Schema{Type: "string", Enum: []any{string(config.RDSWriter), string(config.RDSReader)}, Default: string(config.RDSWriter)})
			}
		}
		if kind == "compose" || kind == "docker" {
			properties.Set("port", &jsonschema.Schema{Type: "integer", Minimum: "1", Maximum: "65535"})
		}
		tls := jsonschema.NewProperties()
		tls.Set("hostname", &jsonschema.Schema{Type: "string", MinLength: integerPointer(1), MaxLength: integerPointer(253), Description: "Verified target certificate hostname or IP; defaults to the resolved target host. Required when applying an app target before its listener is known."})
		tls.Set("ca", &jsonschema.Schema{Type: "string", MinLength: integerPointer(1), MaxLength: integerPointer(1 << 20), Description: "system (the default), aws-rds, or CA-only PEM certificates. Never a path or URL. aws-rds selects pinned regional roots offline and verifies the exact database hostname."})
		tls.Set("allow_classical", &jsonschema.Schema{Type: "boolean", Description: "Allow classical key agreement while preferring hybrid. Still requires verified TLS 1.3; never permits plaintext."})
		enabled := &jsonschema.Schema{Type: "boolean"}
		if kind == "eks" || kind == "rds" {
			// cloud discovery owns certificate trust; only key-agreement policy
			// can be selected here, never plaintext or replacement trust.
			tls.Delete("hostname")
			tls.Delete("ca")
			enabled.Const = true
		}
		properties.Set("tls", &jsonschema.Schema{OneOf: []*jsonschema.Schema{
			enabled,
			{Type: "object", Properties: tls, AdditionalProperties: jsonschema.FalseSchema},
		}, Description: "true and {} require verified hybrid TLS 1.3 with default trust. An object selects certificate trust and optional classical compatibility. false explicitly selects and approves plaintext; omission never approves remote plaintext. Cloud targets discover their own trust and cannot use plaintext. Independent of visitor TLS; never downgrades after a failed handshake."})
		// explicit forbidden fields also reject structurally inferred mixed targets
		// in defineConfig, rather than relying on fresh-object excess checks.
		for _, field := range []string{"address", "project", "file", "service", "port", "container", "tls", "region", "cluster", "instance", "endpoint"} {
			if _, found := properties.Get(field); !found {
				properties.Set(field, jsonschema.FalseSchema)
			}
		}
		if kind == "rds" {
			for _, selector := range []string{"instance", "cluster"} {
				copyProperties := jsonschema.NewProperties()
				for pair := properties.Oldest(); pair != nil; pair = pair.Next() {
					copyProperties.Set(pair.Key, pair.Value)
				}
				other := "instance"
				if selector == "instance" {
					other = "cluster"
					copyProperties.Set("endpoint", &jsonschema.Schema{Type: "string", Const: string(config.RDSWriter)})
				}
				copyProperties.Set(other, jsonschema.FalseSchema)
				variants = append(variants, &jsonschema.Schema{Type: "object", Properties: copyProperties, Required: append(append([]string{}, required...), selector), AdditionalProperties: jsonschema.FalseSchema})
			}
		} else {
			variant := &jsonschema.Schema{Type: "object", Properties: properties, Required: required, AdditionalProperties: jsonschema.FalseSchema}
			variants = append(variants, variant)
		}
	}
	return &jsonschema.Schema{OneOf: variants}
}

func aliasSchema() *jsonschema.Schema {
	properties := jsonschema.NewProperties()
	properties.Set("service", &jsonschema.Schema{Type: "string", Pattern: `^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$`, Description: "configured local HTTP entry service."})
	properties.Set("name", &jsonschema.Schema{Type: "string", Pattern: `^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`, MinLength: integerPointer(1), MaxLength: integerPointer(253), Description: "Relative DNS name beneath the member namespace; defaults to the alias key. Nested names require server permission."})
	properties.Set("domain", &jsonschema.Schema{Type: "string", Description: "Ready team domain; otherwise inherit the entry service's domain."})
	properties.Set("hostname", &jsonschema.Schema{Type: "string", MinLength: integerPointer(1), MaxLength: integerPointer(253), Description: "Exact canonical DNS hostname; mutually exclusive with name and domain."})
	properties.Set("access", accessSchema("restricted", "anonymous"))
	return &jsonschema.Schema{Type: "object", Required: []string{"service"}, Properties: properties, AdditionalProperties: jsonschema.FalseSchema,
		AllOf: []*jsonschema.Schema{
			{Not: &jsonschema.Schema{Required: []string{"name", "hostname"}}},
			{Not: &jsonschema.Schema{Required: []string{"domain", "hostname"}}},
		}}
}

func tnldSchema() *jsonschema.Schema {
	properties := jsonschema.NewProperties()
	typeOfConfig := reflect.TypeOf(daemonconfig.Config{})
	durationType := reflect.TypeOf(time.Duration(0))
	for index := 0; index < typeOfConfig.NumField(); index++ {
		field := typeOfConfig.Field(index)
		name := strings.ReplaceAll(field.Tag.Get("name"), "-", "_")
		if name == "" || name == "database_direct_url" {
			continue
		}
		fieldSchema := primitiveSchema(field.Type, field.Type == durationType)
		fieldSchema.Description = field.Tag.Get("help")
		if values := strings.Split(field.Tag.Get("enum"), ","); len(values) > 1 {
			fieldSchema.Enum = make([]any, len(values))
			for index, value := range values {
				fieldSchema.Enum[index] = value
			}
		}
		if value := field.Tag.Get("default"); value != "" {
			fieldSchema.Default = defaultValue(value, field.Type, field.Type == durationType)
		}
		if name == "service_port_ranges" {
			fieldSchema.Items.MinLength = integerPointer(1)
		}
		switch name {
		case "ingress_peer_limit":
			fieldSchema.Default, fieldSchema.Minimum = trafficlimits.DefaultIngressPeerLimit, "1"
		case "ingress_relay_connection_limit":
			fieldSchema.Default, fieldSchema.Minimum = trafficlimits.DefaultIngressRelayConnectionLimit, "1"
		}
		if name == "ingress_ipv4_address" || name == "ingress_ipv6_address" {
			fieldSchema.MaxItems = integerPointer(ingresspool.MaxAddressesPerFamily)
			fieldSchema.UniqueItems = true
			fieldSchema.Items.Format = "ipv4"
			if name == "ingress_ipv6_address" {
				fieldSchema.Items.Format = "ipv6"
			}
		}
		properties.Set(name, fieldSchema)
	}
	return &jsonschema.Schema{Type: "object", Properties: properties, AdditionalProperties: jsonschema.FalseSchema}
}

func primitiveSchema(valueType reflect.Type, duration bool) *jsonschema.Schema {
	if duration {
		return &jsonschema.Schema{Type: "string"}
	}
	switch valueType.Kind() {
	case reflect.String:
		return &jsonschema.Schema{Type: "string"}
	case reflect.Bool:
		return &jsonschema.Schema{Type: "boolean"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return &jsonschema.Schema{Type: "integer"}
	case reflect.Float64:
		return &jsonschema.Schema{Type: "number"}
	case reflect.Slice:
		return &jsonschema.Schema{Type: "array", Items: primitiveSchema(valueType.Elem(), false)}
	case reflect.Map:
		return &jsonschema.Schema{Type: "object", AdditionalProperties: primitiveSchema(valueType.Elem(), false)}
	default:
		panic(fmt.Sprintf("unsupported tnld config field type %s", valueType))
	}
}

func defaultValue(value string, valueType reflect.Type, duration bool) any {
	if duration {
		return value
	}
	switch valueType.Kind() {
	case reflect.Bool:
		parsed, _ := strconv.ParseBool(value)
		return parsed
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		parsed, _ := strconv.ParseInt(value, 10, 64)
		return parsed
	case reflect.Float64:
		parsed, _ := strconv.ParseFloat(value, 64)
		return parsed
	default:
		return value
	}
}

func collectTypeScriptKeys(valueType reflect.Type, result map[string]string) {
	mappings := clientproject.TypeScriptKeyMappings()
	for _, field := range reflect.VisibleFields(valueType) {
		staticName, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if staticName == "" || staticName == "-" {
			continue
		}
		typeScriptName := mappings[staticName]
		if typeScriptName == "" {
			typeScriptName = staticName
		}
		if typeScriptName != staticName {
			result[staticName] = typeScriptName
		}
		fieldType := field.Type
		if fieldType.Kind() == reflect.Pointer {
			fieldType = fieldType.Elem()
		}
		if fieldType.Kind() == reflect.Struct && fieldType != reflect.TypeOf(config.Target("")) && fieldType != reflect.TypeOf(config.Duration(0)) {
			collectTypeScriptKeys(fieldType, result)
		} else if fieldType.Kind() == reflect.Map {
			elementType := fieldType.Elem()
			if elementType.Kind() == reflect.Pointer {
				elementType = elementType.Elem()
			}
			if elementType.Kind() == reflect.Struct {
				collectTypeScriptKeys(elementType, result)
			}
		}
	}
}

func integerPointer(value uint64) *uint64 { return &value }

func writeFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
