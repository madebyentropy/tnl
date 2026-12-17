package customerlab_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"flag"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/madebyentropy/tnl/internal/control/activation"
	"github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/testutil/controltest"
)

var launcherARN = flag.String("tnl-launcher-arn", "", "customer-lab launcher Lambda ARN")

// this exercise starts one real probe. the project, installation approval
// and relay placement are local fixtures; launch and observation use AWS.
func TestIntegrationMicroVMDispatch(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierCustomerLab)
	function, err := arn.Parse(*launcherARN)
	if err != nil || function.Service != "lambda" || !strings.HasPrefix(function.Resource, "function:") {
		t.Fatal("supply the lab launcher Lambda ARN")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	url := testutil.NewDisposablePostgresDatabaseURL(t, "customer_lab")
	if err := state.Migrate(ctx, url); err != nil {
		t.Fatal(err)
	}
	db, err := state.Open(ctx, url, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "", naming.ManagedURLModeGenerated)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	now := time.Now().UTC()
	session, err := controltest.Session(ctx, db, "example.test", time.Hour, 24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	member := session.Identity.Memberships[0]
	proof := state.VerifiedInstallation{TeamID: member.TeamID, VerifiedAt: now, ApproveBefore: now.Add(time.Hour),
		IntegrationSpec: state.IntegrationSpec{Name: "lab", Provider: "aws", Compute: "microvm", AccountID: function.AccountID, Region: function.Region},
		ResourceID:      "lab-fixture", RuntimeIdentity: "lab-probe", LauncherARN: *launcherARN}
	ref, err := db.RecordVerifiedInstallation(ctx, proof, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ApproveIntegration(ctx, member.TeamID, member.IdentityID, ref, now); err != nil {
		t.Fatal(err)
	}
	access := &state.ProjectServiceAccess{Team: true}
	project, err := db.ApplyProjectConfiguration(ctx, state.ApplyProjectConfigurationRequest{
		TeamID: member.TeamID, ActorID: member.IdentityID, ProjectKey: "lab", SourceFingerprint: strings.Repeat("a", 64),
		Deployment: "development", Via: proof.Name, Now: now, ServiceDeclarations: map[string]string{"db": "postgres", "web": "http"},
		Configuration: state.ProjectConfiguration{Settings: &state.DeploymentSettings{}, Services: map[string]state.ProjectServiceConfiguration{
			"db":  {Protocol: "postgres", Target: "db.internal:5432", Access: access},
			"web": {Target: "http://app.internal", Access: access},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"lab-a", "lab-b"} {
		host := name + ".example.test"
		if _, err := db.RegisterRelay(ctx, state.RelayRegistration{
			RelayServiceID: name, RelayID: name, RelayRunID: name + "-run", ProtocolVersion: 1,
			RelayAddress: host + ":443", TLSServerName: host, ConnectorAddress: host + ":443", ConnectorTLSServerName: host,
			InternalRelayAddress: name + ".internal:9445", ConnectionCapacity: 100, StreamCapacity: 100,
		}, now, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	device, err := db.EnrollVisitorDevice(ctx, member.IdentityID, public, now)
	if err != nil {
		t.Fatal(err)
	}
	selectRun := func(index int) *state.MicroVMDemand {
		t.Helper()
		_, err := db.SelectServiceRun(ctx, project.Services[index].ServiceID, member.IdentityID, device.ID, time.Now())
		var d *state.MicroVMDemand
		if !errors.As(err, &d) || d.AssignmentID != project.AssignmentID {
			t.Fatal("expected authorized cold demand", err)
		}
		return d
	}
	launcher := activation.New(db)
	first := selectRun(0)
	start := time.Now()
	if err := launcher.Dispatch(ctx, *first); err != nil {
		t.Fatal(err)
	}
	second := selectRun(1)
	if second.ActivationID != first.ActivationID || second.MicroVMID == "" || second.LauncherARN != "" {
		t.Fatal("second service did not reuse the active VM")
	}
	t.Logf("launch confirmed in %s; two services share %s", time.Since(start), second.MicroVMID)
	// repeat the identical request as if the first response were lost.
	// the store rejects any response naming a second instance.
	if err := launcher.Dispatch(ctx, *first); err != nil {
		t.Fatal(err)
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	observations := 0
	for {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-tick.C:
		}
		next := selectRun(0)
		if next.ActivationID != first.ActivationID {
			if observations == 0 || next.MicroVMID != "" || next.LauncherARN == "" {
				t.Fatal("unexpected replacement")
			}
			t.Logf("termination confirmed after %s and %d observations; next launch eligible", time.Since(start), observations)
			return
		}
		if next.MicroVMID != second.MicroVMID {
			t.Fatal("VM identity changed")
		}
		if next.LauncherARN != "" {
			if err := launcher.Dispatch(ctx, *next); err != nil {
				t.Fatal(err)
			}
			observations++
		}
	}
}
