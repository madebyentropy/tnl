package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/madebyentropy/tnl/internal/client/awsdiscovery"
	"github.com/madebyentropy/tnl/internal/publisher/target/discovery"
	authorityv1 "github.com/madebyentropy/tnl/pkg/api/control/authority/v1"
	api "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestDiffTargetRequirements(t *testing.T) {
	account := awsdiscovery.Account{Region: "eu-west-1", ID: "123456789012"}
	desired := api.ProjectConfiguration{Services: map[string]api.ProjectServiceConfiguration{
		"orders":  {Protocol: new(api.Postgres), TargetDiscovery: &api.ProjectTargetDiscovery{Type: api.Rds, Instance: new("orders")}},
		"cluster": {Protocol: new(api.Kubernetes), TargetDiscovery: &api.ProjectTargetDiscovery{Type: api.Eks, Cluster: new("shop")}},
		"web":     {Protocol: new(api.ServiceProtocolHTTP), Target: "https://shop.internal/path?key=redact"},
	}}
	review := infrastructureReview{Integration: "shop", Approval: "approved", CanUse: true, Region: account.Region}
	lookup := func(_ context.Context, req discovery.Request) (discovery.ResolvedTarget, error) {
		if req.Account != account.ID || req.Region != account.Region {
			t.Fatal("wrong lookup scope", req)
		}
		if req.Type == "eks" {
			return discovery.ResolvedTarget{}, &discovery.Error{Kind: discovery.Permission}
		}
		return discovery.ResolvedTarget{ARN: "arn:aws:rds:eu-west-1:123456789012:db:orders", Address: "private.db:5433", CA: "redact"}, nil
	}
	if err := review.requirements(t.Context(), account, desired, awsdiscovery.Stack{}, lookup); err != nil {
		t.Fatal(err)
	}
	if len(review.Targets) != 3 || review.Targets[0].Metadata != "permission" || review.Targets[0].Port != "443" ||
		review.Targets[1].Stack != "unknown" || review.Targets[1].Metadata != "verified" || review.Targets[1].Port != "5433" ||
		review.Targets[2].Target != "shop.internal" || review.Targets[2].Port != "443" || review.Targets[2].Action != "" {
		t.Fatal(review.Targets)
	}
	if desired.Services["orders"].TargetDiscovery.Region != "" {
		t.Fatal("diff modified the declaration")
	}
	for _, mode := range []statusOutputMode{statusOutputHuman, statusOutputJSON} {
		var out bytes.Buffer
		diff := applyDiff{Environment: "production", Infrastructure: &review}
		if err := diff.write(&out, mode, "shop"); err != nil || strings.Contains(out.String(), "redact") ||
			strings.Contains(out.String(), "private.db") || !strings.Contains(out.String(), "5433") {
			t.Fatal("unexpected report", err, out.String())
		}
	}
}

func TestApplyDiffReviewsPublicAccessAndWorkloadRemoval(t *testing.T) {
	old := api.AppliedProjectConfiguration{Revision: 12, Configuration: api.ProjectConfiguration{
		Services:  map[string]api.ProjectServiceConfiguration{"orders": {Target: "db:5432"}},
		Workloads: &map[string]api.ProjectWorkload{"migration": {Services: []string{"orders"}}},
	}}
	next := api.ProjectConfiguration{Services: map[string]api.ProjectServiceConfiguration{"orders": {Target: "db:5432", Public: new(true)}}}
	d, err := compareApply(authorityv1.Team{Id: "team"}, "production", old, next, nil, nil)
	if err != nil || d.Base != 12 {
		t.Fatal(d, err)
	}
	var out bytes.Buffer
	if err := d.write(&out, statusOutputHuman, "studio"); err != nil {
		t.Fatal(err)
	}
	text := strings.Join(strings.Fields(out.String()), " ")
	if !strings.HasPrefix(text, "Proposed changes to production (team studio): RESOURCE FIELD BEFORE AFTER") || !strings.Contains(text, "binding orders reachability connector-only public endpoint requested") ||
		!strings.Contains(text, `workload migration allowed services ["orders"] (absent)`) {
		t.Fatal(out.String())
	}
	var removal bool
	for _, c := range d.Changes {
		if c.Resource == "workload" && c.Field == "services" && c.After == nil && string(c.Before) == `["orders"]` {
			removal = true
		}
	}
	if !removal {
		t.Fatal(d)
	}
}

func TestApplyDiffUsesCapturedDomainForInheritedBindings(t *testing.T) {
	const name = "production"
	team := authorityv1.Team{Id: "team", DefaultDomainId: "new-default"}
	old := api.AppliedProjectConfiguration{
		Revision: 2, Deployments: &[]api.AppliedDeployment{{Name: name, DomainId: "captured"}},
		Configuration: api.ProjectConfiguration{
			Settings: &api.DeploymentSettings{DomainId: new("captured")},
			Services: map[string]api.ProjectServiceConfiguration{"orders": {Target: "app", DomainId: new("captured")}},
		},
	}
	next := api.ProjectConfiguration{Settings: &api.DeploymentSettings{}, Services: map[string]api.ProjectServiceConfiguration{"orders": {Target: "app"}}}
	diff, err := compareApply(team, name, old, next, nil, nil)
	if err != nil || len(diff.Changes) != 0 {
		t.Fatalf("omitted domain changed the deployment: %+v (%v)", diff, err)
	}
	binding := next.Services["orders"]
	binding.DomainId = new("selected")
	next.Services["orders"] = binding
	diff, err = compareApply(team, name, old, next, nil, nil)
	if err != nil || len(diff.Changes) != 1 || diff.Changes[0].Resource != "binding" || string(diff.Changes[0].After) != `"selected"` {
		t.Fatalf("missing explicit domain change: %+v (%v)", diff, err)
	}
}

func TestDiffComparesIntegrationAndImplicitAWSRegion(t *testing.T) {
	selector := api.ProjectTargetDiscovery{Type: api.Rds, Instance: new("orders"), Region: "us-west-2"}
	old := api.AppliedProjectConfiguration{Revision: 3, Via: new("aws-west"), Configuration: api.ProjectConfiguration{
		Services: map[string]api.ProjectServiceConfiguration{"db": {TargetDiscovery: &selector}},
	}}
	next := api.ProjectConfiguration{Services: map[string]api.ProjectServiceConfiguration{"db": {TargetDiscovery: &api.ProjectTargetDiscovery{Type: api.Rds, Instance: new("orders")}}}}
	diff, err := compareApply(authorityv1.Team{}, "production", old, next, nil, old.Via)
	if err != nil || len(diff.Changes) != 0 || next.Services["db"].TargetDiscovery.Region != "" {
		t.Fatal("an implicit region must compare equal without mutating the declaration", diff, err)
	}
	diff, err = compareApply(authorityv1.Team{}, "production", old, old.Configuration, nil, new("aws-other"))
	if err != nil || len(diff.Changes) != 1 || diff.Changes[0].Field != "via" || string(diff.Changes[0].Before) != `"aws-west"` || string(diff.Changes[0].After) != `"aws-other"` {
		t.Fatal("reassignment alone must appear in the diff", diff, err)
	}
}
