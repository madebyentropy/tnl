package public

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	clientcontrol "github.com/madebyentropy/tnl/internal/client/control"
	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/policy/visitorscope"
	"github.com/madebyentropy/tnl/internal/publisher/adhoc"
	"github.com/madebyentropy/tnl/internal/publisher/identity"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/internal/testutil/controltest"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestIntegrationDeploymentPublicationHTTPAndNativePreparation(t *testing.T) {
	f := newCompanyHTTPFixture(t, "namespace_publication_http")
	testutil.UseClientKeychain(t)
	ctx, origin := t.Context(), f.server.URL
	h, err := NewHandler(Config{ControlURL: origin, OIDCIssuer: f.issuer.URL, ManagedURLMode: naming.ManagedURLModeGenerated,
		ManagedDomain: "example.test", DNSAutomation: true}, DatabaseStores(f.d), f.d, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.mux.Handle("/", h)
	session, err := controltest.Session(ctx, f.d, "example.test", time.Hour, 24*time.Hour, f.now)
	if err != nil {
		t.Fatal(err)
	}
	state, err := clientstate.Open(ctx, filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := state.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := controltest.SaveSession(ctx, state, origin, session); err != nil {
		t.Fatal(err)
	}
	profile, err := state.Server(ctx, origin)
	if err != nil {
		t.Fatal(err)
	}
	open := func() *identity.Native {
		t.Helper()
		native, err := adhoc.PrepareNamespace(ctx, state, profile, adhoc.NamespaceOptions{Server: origin, HTTPClient: f.server.Client()})
		if err != nil {
			t.Fatal(err)
		}
		return native
	}
	temporary := open()
	invocation, err := opaqueid.New(opaqueid.InvocationPrefix)
	if err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().Add(time.Minute).UTC().Truncate(time.Microsecond)
	allocation := controlv1.AllocateServiceRequest{InvocationId: invocation, ExpiresAt: &expiry, Configuration: controlv1.ProjectServiceConfiguration{Target: "http://127.0.0.1:3000"}}
	access, err := temporary.Access(ctx)
	if err != nil {
		t.Fatal(err)
	}
	auth := func(_ context.Context, r *http.Request) error {
		r.Header.Set("Authorization", "Bearer "+access)
		return nil
	}
	api, err := controlv1.NewClientWithResponses(origin, controlv1.WithHTTPClient(f.server.Client()))
	if err != nil {
		t.Fatal(err)
	}
	invalid, err := json.Marshal(map[string]any{"invocation_id": invocation, "configuration": allocation.Configuration, "hostname": "claimed.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	denied, err := api.AllocatePublisherServiceWithBodyWithResponse(ctx, "application/json", bytes.NewReader(invalid), auth)
	if err != nil || denied.StatusCode() != 400 || denied.ApplicationproblemJSONDefault == nil || denied.ApplicationproblemJSONDefault.Code != controlv1.InvalidRequest {
		t.Fatal("allocation accepted a custom hostname claim", err)
	}
	first, err := temporary.AllocateService(ctx, allocation)
	if err != nil || !first.Ephemeral || first.HttpLimits != nil || first.ExpiresAt == nil || !first.ExpiresAt.Equal(expiry) {
		t.Fatal("temporary preparation did not use its own declaration", err)
	}
	read, err := api.GetPublisherServiceWithResponse(ctx, first.Id, auth)
	if err != nil || read.JSON200 == nil || read.HTTPResponse.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("publisher read lost its no-store boundary", err)
	}
	retry, err := open().AllocateService(ctx, allocation)
	if err != nil || retry.Id != first.Id || retry.ExpiresAt == nil || first.ExpiresAt == nil || !retry.ExpiresAt.Equal(*first.ExpiresAt) {
		t.Fatal("native retry lost original allocation", err)
	}
	changed := allocation
	changed.Configuration.Http = &controlv1.ProjectServiceHTTP{Access: &controlv1.ProjectHTTPAccess{Mode: new(controlv1.Anonymous)}}
	if _, err := open().AllocateService(ctx, changed); !errors.Is(err, clientcontrol.ErrStatusConflict) {
		t.Fatal("expected a conflict for changed visitor policy", err)
	}
	checkNativePublicationPolicy(t, f, temporary, first, false)
	if err := temporary.DeleteAllocatedService(ctx, first.Id); err != nil {
		t.Fatal(err)
	}
	if _, err := open().AllocateService(ctx, allocation); !errors.Is(err, clientcontrol.ErrStatusConflict) {
		t.Fatal("expected a conflict for deleted allocation", err)
	}
}

func checkNativePublicationPolicy(t *testing.T, f *companyHTTPFixture, native *identity.Native, service controlv1.Service, anonymous bool) {
	t.Helper()
	ctx, now := t.Context(), time.Now()
	if err := f.d.PrepareVisitorSigningKeys(ctx, f.server.URL, now); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"east", "west"} {
		if _, err := f.d.RegisterRelay(ctx, controlstate.RelayRegistration{RelayServiceID: name, RelayID: name + "-1", RelayRunID: name + "-run", ProtocolVersion: 1, RelayAddress: name + ".example.test:443", TLSServerName: name + ".example.test", ConnectorAddress: name + ".example.test:443", ConnectorTLSServerName: name + ".example.test", InternalRelayAddress: name + ".internal:9445", ConnectionCapacity: 10, StreamCapacity: 64}, now, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	token, err := native.Access(ctx)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := native.PrepareServiceRun(ctx, service.Id, "http-policy", token, identity.ServiceDeclaration(service))
	if err != nil {
		t.Fatal(err)
	}
	run, err := native.StartServiceRun(ctx, service.Id, prepared.ServiceRunId, token, prepared.RunNumber)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := f.d.ReadPublisherVisitorPolicy(ctx, visitorscope.Scope{Kind: visitorscope.Service, ID: service.Id}, run.ServiceRunId, run.RunNumber, run.RunToken, 0, time.Now())
	if err != nil || policy.Policy.Anonymous != anonymous {
		t.Fatal("native publication lost the saved HTTP access policy", err)
	}
}
