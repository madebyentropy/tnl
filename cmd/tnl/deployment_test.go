package main

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/madebyentropy/tnl/internal/failure"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestDeploymentCommandsCaptureExplicitProjectAndTeam(t *testing.T) {
	for _, args := range [][]string{
		{"environment", "list", "--after", "dpl_aaaaaaaaaaaaaaaaaaaaaa", "--limit", "1"},
		{"environment", "show", "production"},
		{"environment", "remove", "production"},
	} {
		var flags cli
		parser := commandForTest(&flags, io.Discard)
		args = append(args, "--project-key", "shop", "--team", "acme", "--output", "json")
		parsed, err := parser(args)
		if err != nil {
			t.Fatal(err)
		}
		selected := selectedDeploymentFlags(commandID(parsed), &flags)
		if selected == nil || selected.ProjectKey != "shop" || selected.Team != "acme" || selected.Output != statusOutputJSON {
			t.Fatal("deployment selection was lost")
		}
		configured := "project-team"
		project := projectConfiguration{}
		project.Config.Team = &configured
		if err = applyProjectCommandContext(commandID(parsed), project, &flags); err != nil {
			t.Fatal(err)
		}
		if selection := selected.selection(); selection.SelectedTeam != "acme" || selection.ProjectTeam != configured {
			t.Fatal("explicit team did not override the configured team")
		}
	}
}

func TestEnvironmentTargetsAreEditedInProjectConfiguration(t *testing.T) {
	for _, args := range [][]string{
		{"environment", "create", "staging", "--target", "db=one:5432"},
		{"environment", "update", "staging", "--target-tls", "db=aws-rds"},
		{"push", "staging", "--target", "db=replacement:5432"},
	} {
		if _, err := commandForTest(&cli{}, io.Discard)(args); err == nil {
			t.Fatalf("accepted a target override: %v", args)
		}
	}
}

func TestDeploymentReadRejectsCrossScopeAndRendersDeterministically(t *testing.T) {
	deployment := controlv1.Deployment{Id: "dpl_aaaaaaaaaaaaaaaaaaaaaa", TeamId: "team-selected", ProjectKey: "shop", Name: "production", Revision: 7,
		Services: map[string]controlv1.DeploymentService{
			"web": {Id: "svc_bbbbbbbbbbbbbbbbbbbbbb", Protocol: "http", TrustRevision: 1, Endpoint: &controlv1.ServiceEndpoint{Hostname: "web.example.test", Port: 443, Public: true}},
			"db":  {Id: "svc_cccccccccccccccccccccc", Protocol: "postgres", TrustRevision: 1, Endpoint: &controlv1.ServiceEndpoint{Hostname: "db.example.test", Port: 5432}},
		}}
	if err := validateDeploymentResult(deployment, deployment.TeamId, deployment.ProjectKey); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*controlv1.Deployment){
		func(d *controlv1.Deployment) { d.TeamId = "another-team" }, func(d *controlv1.Deployment) { d.ProjectKey = "other" },
		func(d *controlv1.Deployment) { d.Id = "invalid" }, func(d *controlv1.Deployment) { d.Revision = 0 },
	} {
		changed := deployment
		mutate(&changed)
		if reason, ok := failure.ReasonOf(validateDeploymentResult(changed, deployment.TeamId, deployment.ProjectKey)); !ok || reason != failure.ServerResponseInvalid {
			t.Fatal("invalid deployment response escaped its boundary")
		}
	}
	var output bytes.Buffer
	if err := writeResult(&output, deploymentBlock(deployment)); err != nil {
		t.Fatal(err)
	}
	text := output.String()
	if !strings.Contains(text, "db") || !strings.Contains(text, "web") || strings.Index(text, "db") > strings.Index(text, "web") {
		t.Fatal("service presentation depends on map order")
	}
	if !strings.Contains(text, "https://web.example.test") || !strings.Contains(text, "db.example.test") ||
		!strings.Contains(text, "connector-only") || strings.Contains(text, ":5432") {
		t.Fatal("show must distinguish a public URL from a private hostname", text)
	}
	for _, line := range strings.Split(text, "\n") {
		if len(line) > 72 {
			t.Fatal("deployment output exceeded the shared renderer's width")
		}
	}
}

func TestDeploymentReadValidatesServiceBindingShapes(t *testing.T) {
	saved := controlv1.DeploymentService{Id: "svc_bbbbbbbbbbbbbbbbbbbbbb", Protocol: "http", TrustRevision: 1, Endpoint: &controlv1.ServiceEndpoint{Hostname: "web.example.test", Port: 443, Public: true}}
	private := controlv1.DeploymentService{Id: "svc_cccccccccccccccccccccc", Protocol: "postgres", TrustRevision: 1}
	for _, service := range []controlv1.DeploymentService{
		saved, private,
		{Id: private.Id, Protocol: "http", TrustRevision: 2},
		{Id: private.Id, Protocol: "tcp", TrustRevision: 2, Endpoint: &controlv1.ServiceEndpoint{Hostname: "tcp.example.test", Port: 0}},
		{Id: private.Id, Protocol: "mysql", TrustRevision: 2, Endpoint: &controlv1.ServiceEndpoint{Hostname: "mysql.example.test", Port: 65535, Public: true}},
	} {
		deployment := controlv1.Deployment{Id: "dpl_aaaaaaaaaaaaaaaaaaaaaa", TeamId: "team-selected", ProjectKey: "shop", Name: "production", Revision: 1, Services: map[string]controlv1.DeploymentService{"selected": service}}
		if err := validateDeploymentResult(deployment, deployment.TeamId, deployment.ProjectKey); err != nil {
			t.Fatal("canonical binding was rejected", err)
		}
	}
	for name, mutate := range map[string]func(*controlv1.DeploymentService){
		"invalid service ID": func(s *controlv1.DeploymentService) { s.Id = "url_invalid" },
		"http port": func(s *controlv1.DeploymentService) {
			s.Endpoint = &controlv1.ServiceEndpoint{Hostname: "web.example.test", Port: 5432, Public: true}
		},
		"revision":         func(s *controlv1.DeploymentService) { s.TrustRevision = 0 },
		"service protocol": func(s *controlv1.DeploymentService) { *s = private; s.Protocol = "invalid" },
		"public without port": func(s *controlv1.DeploymentService) {
			*s = private
			s.Endpoint = &controlv1.ServiceEndpoint{Hostname: "db.example.test", Port: 0, Public: true}
		},
		"endpoint empty": func(s *controlv1.DeploymentService) {
			*s = private
			s.Endpoint = &controlv1.ServiceEndpoint{Port: 5432}
		},
		"endpoint case": func(s *controlv1.DeploymentService) {
			*s = private
			s.Endpoint = &controlv1.ServiceEndpoint{Hostname: "DB.example.test", Port: 5432}
		},
		"endpoint IP": func(s *controlv1.DeploymentService) {
			*s = private
			s.Endpoint = &controlv1.ServiceEndpoint{Hostname: "127.0.0.1", Port: 5432}
		},
		"endpoint port": func(s *controlv1.DeploymentService) {
			*s = private
			s.Endpoint = &controlv1.ServiceEndpoint{Hostname: "db.example.test", Port: 1023}
		},
		"endpoint bounds": func(s *controlv1.DeploymentService) {
			*s = private
			s.Endpoint = &controlv1.ServiceEndpoint{Hostname: "db.example.test", Port: 65536}
		},
	} {
		t.Run(name, func(t *testing.T) {
			service := saved
			mutate(&service)
			deployment := controlv1.Deployment{Id: "dpl_aaaaaaaaaaaaaaaaaaaaaa", TeamId: "team-selected", ProjectKey: "shop", Name: "production", Revision: 1, Services: map[string]controlv1.DeploymentService{"selected": service}}
			if reason, ok := failure.ReasonOf(validateDeploymentResult(deployment, deployment.TeamId, deployment.ProjectKey)); !ok || reason != failure.ServerResponseInvalid {
				t.Fatal("invalid binding escaped its response boundary")
			}
		})
	}
	for _, value := range []string{"", "http://web.example.test", "WEB.example.test", "web.example.test.", "web.example.test:443", "web.example.test/", "web.example.test/path", "web.example.test?query", "web.example.test#fragment", "user@web.example.test", "127.0.0.1", "*.example.test", "web.example.test\nsecret"} {
		t.Run(value, func(t *testing.T) {
			service := saved
			endpoint := *saved.Endpoint
			endpoint.Hostname = value
			service.Endpoint = &endpoint
			if validDeploymentService(service) {
				t.Fatal("noncanonical service hostname was accepted")
			}
		})
	}
}
