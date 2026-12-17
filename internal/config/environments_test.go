package config

import (
	"encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestDeploymentRegionsRemainSeparateFromLocalDefaults(t *testing.T) {
	project := deploymentProjectFixture()
	project.PreferredRegions = []string{"aws:us-west-1"}
	production := project.Environments["production"]
	production.PreferredRegions = []string{"aws:us-east-1"}
	project.Environments["production"] = production
	local, err := ResolveDeployment(project, "local")
	if err != nil || !slices.Equal(local.PreferredRegions, project.PreferredRegions) {
		t.Fatal("local preferences changed", local.PreferredRegions, err)
	}
	saved, err := ResolveDeployment(project, "production")
	if err != nil || !slices.Equal(saved.PreferredRegions, production.PreferredRegions) ||
		!slices.Equal(saved.DeploymentSettings.PreferredRegions, production.PreferredRegions) {
		t.Fatal("saved deployment lost its explicit preferences", saved.PreferredRegions, err)
	}
	saved.PreferredRegions[0] = "changed"
	if production.PreferredRegions[0] != "aws:us-east-1" {
		t.Fatal("deployment selection mutated source preferences")
	}
}

func TestProjectConfigurationAcceptsLargeCollections(t *testing.T) {
	project := Project{
		Environments: map[string]Environment{},
		Workloads:    map[string]DeploymentWorkload{}, Aliases: map[string]Alias{}, Webhooks: map[string]Webhook{},
	}
	targets := map[string]Binding{}
	names := make([]string, 129)
	for i := range names {
		name := fmt.Sprintf("app-%03d", i)
		names[i] = name
		targets[name] = Binding{HTTP: &ProtocolTarget{Address: new(Target("localhost:3000"))}, Public: new(true)}
	}
	project.Environments["production"] = Environment{Via: new("office"), Services: targets}
	localTargets := map[string]Binding{}
	for name, binding := range targets {
		localTargets[name] = binding
	}
	paths := map[string]PathMount{}
	for i, name := range names[1:34] {
		project.Environments[fmt.Sprintf("region-%02d", i)] = Environment{Via: new("office"), Services: map[string]Binding{name: targets[name]}}
		project.Workloads[name] = DeploymentWorkload{Deployment: "production", Workload: Workload{
			Fly: &WorkloadFly{App: name}, Services: names,
		}}
		project.Aliases[name] = Alias{Service: names[0]}
		project.Webhooks[name] = Webhook{Service: names[0], Path: "/hooks/" + name, Provider: "github"}
		paths["/mount/"+name] = PathMount{Service: name}
	}
	entry := localTargets[names[0]]
	entry.HTTP = &ProtocolTarget{Address: entry.HTTP.Address, HTTPService: &HTTPService{Paths: paths}}
	localTargets[names[0]] = entry
	project.Environments["local"] = Environment{Services: localTargets}
	for _, deployment := range []string{"local", "production"} {
		resolved, err := ResolveDeployment(project, deployment)
		if err != nil || len(resolved.Services) != len(names) {
			t.Fatalf("%s: got %d services, %v", deployment, len(resolved.Services), err)
		}
	}
}

func deploymentProjectFixture() Project {
	return Project{
		Environments: map[string]Environment{
			"local": {Services: map[string]Binding{
				"web": {Public: new(true), HTTP: &ProtocolTarget{App: new(true)}},
				"db":  {Postgres: &ProtocolTarget{Compose: new("database"), Port: new(5432)}},
			}},
			"production": {Via: new("office"), Services: map[string]Binding{"db": {Postgres: &ProtocolTarget{Address: new(Target("orders.internal:5432"))}}}},
		},
	}
}

func TestDeploymentConfigurationSeparatesDeclarationsAndBindings(t *testing.T) {
	project := deploymentProjectFixture()
	local, err := ResolveDeployment(project, "local")
	if err != nil {
		t.Fatal(err)
	}
	production, err := ResolveDeployment(project, "production")
	if err != nil {
		t.Fatal(err)
	}
	if Protocol(local.Services["web"]) != "http" || TargetType(local.Services["web"]) != "app" || TargetType(local.Services["db"]) != "compose" || len(production.Services) != 1 || Protocol(production.Services["db"]) != "postgres" || TargetType(production.Services["db"]) != "address" || SelectedDeployment(production) != "production" {
		t.Fatal("selected configuration mixed service declarations or deployment targets")
	}
	production.Services["db"].Target.Type = "changed"
	if TargetType(local.Services["db"]) != "compose" || *project.Environments["production"].Services["db"].Postgres.Address != "orders.internal:5432" {
		t.Fatal("materializing a deployment changed its source or sibling")
	}
	if _, err := ResolveDeployment(project, "missing"); err == nil {
		t.Fatal("missing deployment silently selected local")
	}
}

func TestDeploymentConfigurationStaticFormatsAndUnknownFields(t *testing.T) {
	for _, fixture := range []struct{ name, source string }{
		{"tnl.json", `{"version":1,"tnl":{"environments":{"local":{"services":{"db":{"postgres":{"address":"127.0.0.1:5432"}}}}}}}`},
		{"tnl.yml", "version: 1\ntnl:\n  environments:\n    local:\n      services:\n        db:\n          postgres:\n            address: 127.0.0.1:5432\n"},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), fixture.name)
			if err := os.WriteFile(path, []byte(fixture.source), 0600); err != nil {
				t.Fatal(err)
			}
			document, err := LoadDocument(path)
			if err != nil {
				t.Fatal(err)
			}
			resolved, err := ResolveDeployment(*document.TNL, "local")
			if err != nil || string(*resolved.Services["db"].Target.Address) != "127.0.0.1:5432" {
				t.Fatal("static configuration lost its selected target", err)
			}
		})
	}
	for _, invalid := range []string{
		`{"services":{"db":{"protocol":"postgres","target":{"type":"address","address":"localhost:5432"}}}}`,
		`{"environments":{"production":{"via":"office","services":{"db":{"postgres":{"address":"localhost:3306"},"protocol":"mysql"}}}}}`,
	} {
		var project Project
		if err := json.Unmarshal([]byte(invalid), &project, json.RejectUnknownMembers(true)); err == nil {
			t.Fatal("configuration accepted fields outside their declaration or binding")
		}
	}
}

func TestEnvironmentTargetRoundTrip(t *testing.T) {
	const source = `{"version":1,"tnl":{"environments":{
		"local":{"services":{"web":{"http":3000},"db":{"postgres":{"address":5432,"tls":false}}}},
		"production":{"via":"cloud","services":{"web":{"http":{"address":"https://web.internal","access":"anonymous"}},"db":{"postgres":{"rds_cluster":"orders","endpoint":"reader"},"access":"team"}}}
	}}}`
	var original Document
	if err := json.Unmarshal([]byte(source), &original, json.RejectUnknownMembers(true)); err != nil {
		t.Fatal(err)
	}
	for _, ext := range []string{"json", "yaml"} {
		var data []byte
		var err error
		if ext == "json" {
			data, err = json.Marshal(original)
		} else {
			data, err = yaml.Marshal(original)
		}
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "tnl."+ext)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		restored, err := LoadDocument(path)
		if err != nil || !reflect.DeepEqual(original.TNL, restored.TNL) {
			t.Fatalf("lost %s target settings: %v\n%s", ext, err, data)
		}
	}
}

func TestDeploymentWideExposureIsRejected(t *testing.T) {
	for _, value := range []string{"true", "false"} {
		for _, extension := range []string{"json", "yml"} {
			source := `{"version":1,"tnl":{"environments":{"production":{"via":"office","public":` + value + `}}}}`
			if extension == "yml" {
				source = "version: 1\ntnl:\n  environments:\n    production:\n      via: office\n      public: " + value + "\n"
			}
			path := filepath.Join(t.TempDir(), "tnl."+extension)
			if err := os.WriteFile(path, []byte(source), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadDocument(path); err == nil {
				t.Fatalf("%s accepted deployment-wide public: %s", extension, value)
			}
		}
	}
}

func TestDeploymentConfigurationRejectsUnknownBindingsAndLocalServerFacts(t *testing.T) {
	for _, mutate := range []func(*Project){
		func(p *Project) { p.Environments["production"].Services["unknown"] = Binding{} },
		func(p *Project) {
			d := p.Environments["local"]
			d.Domain = new("example.test")
			p.Environments["local"] = d
		},
		func(p *Project) {
			p.Environments["production"].Services["db"] = Binding{MySQL: &ProtocolTarget{Address: new(Target("db:3306"))}}
		},
		func(p *Project) { p.Environments["production"] = Environment{} },
		func(p *Project) { p.Environments["local"] = Environment{Via: new("office")} },
		func(p *Project) { p.Workloads = map[string]DeploymentWorkload{"app": {Deployment: "local"}} },
	} {
		project := deploymentProjectFixture()
		mutate(&project)
		if err := ValidateProject(project); err == nil {
			t.Fatal("invalid declaration or deployment boundary was accepted")
		}
	}
}

func TestDeploymentConfigurationCapturesWorkloadSelection(t *testing.T) {
	project := deploymentProjectFixture()
	project.Workloads = map[string]DeploymentWorkload{"app": {Deployment: "production", Workload: Workload{GitHub: &WorkloadGitHub{Workflow: ".github/workflows/test.yml"}, Services: []string{"db"}}}}
	local, err := ResolveDeployment(project, "local")
	if err != nil {
		t.Fatal(err)
	}
	production, err := ResolveDeployment(project, "production")
	if err != nil {
		t.Fatal(err)
	}
	if len(local.Workloads) != 0 || len(production.Workloads) != 1 || production.Workloads["app"].Services[0] != "db" {
		t.Fatal("provider policy borrowed another deployment's binding")
	}
	policy := project.Workloads["app"]
	policy.Services = []string{"web"}
	project.Workloads["app"] = policy
	if err := ValidateProject(project); err == nil {
		t.Fatal("provider policy selected an unbound logical service")
	}
}

func TestDeploymentConfigurationAppDoesNotRepeatItsListener(t *testing.T) {
	p := deploymentProjectFixture()
	p.Environments["production"].Services["web"] = Binding{Public: new(true), HTTP: &ProtocolTarget{App: new(true), HTTPService: &HTTPService{Access: &Access{Mode: "restricted"}}}}
	selected, err := ResolveDeployment(p, "production")
	if err != nil {
		t.Fatal(err)
	}
	web := selected.Services["web"]
	if TargetType(web) != "app" || web.Target.Address != nil || web.Public == nil || !*web.Public || SelectedDeployment(selected) != "production" {
		t.Fatal("deployment public app invented a listener or selected a developer namespace")
	}
	p.Environments["production"].Services["web"] = Binding{Ephemeral: new(true), HTTP: &ProtocolTarget{App: new(true)}}
	selected, err = ResolveDeployment(p, "production")
	if err != nil || selected.Services["web"].Ephemeral == nil || !*selected.Services["web"].Ephemeral {
		t.Fatal("application-owned binding lost its ephemeral lifetime", err)
	}
	p.Environments["production"].Services["web"] = Binding{HTTP: &ProtocolTarget{App: new(true)}}
	if err := ValidateProject(p); err != nil {
		t.Fatal("connector-only app binding depended on public exposure", err)
	}
}

func TestResolvedDeploymentOwnsSettings(t *testing.T) {
	project := deploymentProjectFixture()
	description, domain := "production database", "example.test"
	settings := project.Environments["production"]
	settings.Description, settings.Domain = &description, &domain
	project.Environments["production"] = settings
	production, err := ResolveDeployment(project, "production")
	if err != nil {
		t.Fatal(err)
	}
	local, err := ResolveDeployment(project, "local")
	if err != nil {
		t.Fatal(err)
	}
	if SelectedDeployment(production) != "production" || production.DeploymentSettings.Description == nil || *production.DeploymentSettings.Description != description || production.DeploymentSettings.Domain == nil || *production.DeploymentSettings.Domain != domain {
		t.Fatal("selection lost its deployment settings")
	}
	if local.DeploymentSettings.Description != nil || local.DeploymentSettings.Domain != nil {
		t.Fatal("local selection inherited saved deployment settings")
	}
}

func TestSavedDeploymentKeepsPerServiceExposure(t *testing.T) {
	project := deploymentProjectFixture()
	deployment := project.Environments["production"]
	deployment.Services["web"] = Binding{HTTP: &ProtocolTarget{Address: new(Target("http://web.internal:3000"))}, Public: new(true)}
	db := deployment.Services["db"]
	db.Public = new(false)
	deployment.Services["db"] = db
	project.Environments["production"] = deployment
	selected, err := ResolveDeployment(project, "production")
	if err != nil {
		t.Fatal(err)
	}
	if selected.Services["web"].Public == nil || !*selected.Services["web"].Public || selected.Services["db"].Public == nil || *selected.Services["db"].Public {
		t.Fatal("service exposure changed another binding or the deployment default")
	}
}

func TestLocalDeploymentKeepsPerServiceExposure(t *testing.T) {
	project := deploymentProjectFixture()
	local := project.Environments["local"]
	web := local.Services["web"]
	web.Public = new(true)
	local.Services["web"] = web
	db := local.Services["db"]
	db.Public = new(false)
	local.Services["db"] = db
	project.Environments["local"] = local
	selected, err := ResolveDeployment(project, "local")
	if err != nil {
		t.Fatal(err)
	}
	if selected.Services["web"].Public == nil || !*selected.Services["web"].Public || selected.Services["db"].Public == nil || *selected.Services["db"].Public {
		t.Fatal("local exposure changed a sibling binding")
	}
	web.Hostname, web.Domain, web.RequirePostQuantum = new("web.example.test"), new("example.test"), new(true)
	web.Ephemeral, web.Traffic = new(true), &TrafficLimits{Connections: new(8)}
	local.Services["web"] = web
	selected, err = ResolveDeployment(project, "local")
	if err != nil {
		t.Fatal(err)
	}
	resolved := selected.Services["web"]
	if resolved.Hostname != web.Hostname || resolved.Domain != web.Domain || resolved.Ephemeral != web.Ephemeral || resolved.RequirePostQuantum != web.RequirePostQuantum || resolved.Traffic != web.Traffic {
		t.Fatal("materializing the binding lost direct endpoint and run settings")
	}
}

func TestWorkloadSelectionIsCheckedAtTheDeploymentBoundary(t *testing.T) {
	selected := TNL{
		Services: Services{"db": {Protocol: new("postgres"), Target: &ServiceTarget{Type: "address", Address: new(Target("localhost:5432"))}}},
		Workloads: map[string]Workload{"worker": {
			GitHub: &WorkloadGitHub{Workflow: ".github/workflows/test.yml"}, Services: []string{"db"},
		}},
	}
	if err := ValidateWorkloads(selected.Services, selected.Workloads); err != nil {
		t.Fatal("provider validation required unrelated deployment state", err)
	}
	if err := ValidateTNL(selected); err == nil {
		t.Fatal("local selection accepted a workload policy")
	}
	selected.Deployment = "production"
	if err := ValidateTNL(selected); err != nil {
		t.Fatal("remote selection rejected a valid workload policy", err)
	}
}
