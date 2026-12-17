package control_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	clientcontrol "github.com/madebyentropy/tnl/internal/client/control"
	controlpublic "github.com/madebyentropy/tnl/internal/control/api/public"
	"github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/security/integrationproof"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/testutil/controltest"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestIntegrationDeploymentPublisherClient(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	ctx := t.Context()
	url := testutil.NewDisposablePostgresDatabaseURL(t, "publisher_inventory")
	if err := state.Migrate(ctx, url); err != nil {
		t.Fatal(err)
	}
	d, err := state.Open(ctx, url, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "", naming.ManagedURLModeSimple)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	now := time.Now().UTC().Truncate(time.Second)
	session, err := controltest.Session(ctx, d, "example.test", time.Hour, 24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	team := session.Identity.Memberships[0].TeamID
	mux := http.NewServeMux()
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	handler, err := controlpublic.NewHandler(controlpublic.Config{ControlURL: server.URL, ManagedURLMode: naming.ManagedURLModeSimple}, controlpublic.DatabaseStores(d), d, nil)
	if err != nil {
		t.Fatal(err)
	}
	mux.Handle("/", handler)
	owner, err := clientcontrol.New(server.URL, server.Client(), session.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	client, err := clientcontrol.New(server.URL, server.Client(), "")
	if err != nil {
		t.Fatal(err)
	}
	_, host, err := publisherproof.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	report := controlv1.IntegrationInstallation{Team: team, Spec: controlv1.IntegrationSpec{Name: "office", Provider: "host", Compute: "host"}}
	report.Evidence, err = integrationproof.HostInstallation(server.URL, report, host, now)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := client.ReportIntegrationInstallation(ctx, report)
	if err != nil {
		t.Fatal(err)
	}
	if recovered, err := client.ReportIntegrationInstallation(ctx, report); err != nil || recovered != ref {
		t.Fatal("retry created a second installation", err)
	}
	office, err := owner.ApproveIntegration(ctx, team, ref.Reference)
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := publisherproof.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	request, err := integrationproof.Registration(server.URL, ref.Reference, "", nil, key, now)
	if err != nil {
		t.Fatal(err)
	}
	request.Evidence, err = integrationproof.HostPublisher(server.URL, request, host, now)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := client.RegisterIntegrationPublisher(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	if err := owner.RenameIntegration(ctx, team, office.IntegrationId, "shared"); err != nil {
		t.Fatal(err)
	}
	other, err := owner.CreateIntegration(ctx, team, report.Spec)
	if err != nil {
		t.Fatal(err)
	}
	if page, err := owner.IntegrationPublishers(ctx, team, other.IntegrationId); err != nil || len(page) != 0 {
		t.Fatal("reused name inherited a live publisher", err)
	}
	page, err := owner.IntegrationPublishers(ctx, team, office.IntegrationId)
	if err != nil || len(page) != 1 || page[0].Publisher != lease.DisplayId || page[0].State != "idle" {
		t.Fatal("rename lost a live publisher or reported false readiness", err)
	}
	if err := owner.RemoveIntegration(ctx, team, office.IntegrationId); err != nil {
		t.Fatal(err)
	}
	if _, err := client.RegisterIntegrationPublisher(ctx, request); err == nil {
		t.Fatal("removed installation recovered its lease")
	}
	if _, err := owner.IntegrationPublishers(ctx, team, office.IntegrationId); err == nil {
		t.Fatal("removed installation retained inventory access")
	}
	if current, err := owner.IntegrationByName(ctx, team, "office"); err != nil || current.IntegrationId != other.IntegrationId || current.Paired {
		t.Fatal("removal affected another installation", err)
	}
}
