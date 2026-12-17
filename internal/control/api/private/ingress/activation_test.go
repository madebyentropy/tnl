package ingress

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	ingressv1 "github.com/madebyentropy/tnl/pkg/api/control/private/ingress/v1"
)

type activationStore struct {
	Store
	request func(controlstate.IngressLeaseIdentity, controlstate.HTTPActivationTarget, netip.Addr) (*controlstate.MicroVMDemand, error)
}

func (s activationStore) RequestHTTPActivation(_ context.Context, lease controlstate.IngressLeaseIdentity, target controlstate.HTTPActivationTarget, source netip.Addr, _ time.Time) (*controlstate.MicroVMDemand, error) {
	return s.request(lease, target, source)
}

func TestHTTPActivationDispatch(t *testing.T) {
	for _, mode := range []string{"cold", "existing demand", "already preparing", "already ready", "previous VM draining", "observe then start", "revoked after observation", "drain during commit", "storage failure", "ambiguous dispatch", "invalid source", "wrong process", "control draining", "no launcher"} {
		t.Run(mode, func(t *testing.T) {
			body := ingressv1.HTTPActivationRequest{
				Lease:            ingressv1.IngressLeaseIdentity{IngressId: "ingress", IngressRunId: "process", IngressLeaseRevision: 2},
				Target:           ingressv1.HTTPActivationTarget{ServiceId: "service", AssignmentId: "assignment", Hostname: "web.example", EndpointRevision: 4},
				ObservedSourceIp: "::ffff:192.0.2.1",
			}
			accepting := mode != "control draining"
			requests, dispatched := 0, 0
			store := activationStore{request: func(lease controlstate.IngressLeaseIdentity, target controlstate.HTTPActivationTarget, source netip.Addr) (*controlstate.MicroVMDemand, error) {
				if lease.IngressID != "ingress" || lease.IngressRunID != "process" || lease.IngressLeaseRevision != 2 ||
					target.ServiceID != "service" || target.AssignmentID != "assignment" || target.Hostname != "web.example" ||
					target.EndpointRevision != 4 || source.String() != "192.0.2.1" {
					t.Fatal("activation changed the authority or source")
				}
				requests++
				demand := &controlstate.MicroVMDemand{AssignmentID: "assignment", LauncherARN: "launcher"}
				switch mode {
				case "existing demand":
					demand.LauncherARN = ""
				case "already preparing":
					return nil, controlstate.ErrPublisherStarting
				case "already ready":
					return nil, controlstate.ErrPublisherUnavailable
				case "previous VM draining":
					demand.Draining, demand.MicroVMID, demand.LauncherARN = true, "previous", ""
				case "observe then start", "revoked after observation":
					if requests == 1 {
						demand.MicroVMID = "previous"
					} else if mode == "revoked after observation" {
						return nil, controlstate.ErrServiceAccess
					}
				case "storage failure":
					return demand, errors.Join(demand, errors.New("commit failed"))
				case "drain during commit":
					accepting = false
				}
				return demand, nil
			}}
			config := DirectConfig{
				Store: store, LeaseDuration: time.Minute, Report: func(error) {}, AcceptingNewWork: func() bool { return accepting },
				DispatchMicroVM: func(_ context.Context, demand controlstate.MicroVMDemand) error {
					dispatched++
					if dispatched != requests || dispatched > 1 && demand.MicroVMID != "" {
						t.Fatal("dispatch without a fresh authorization")
					}
					if mode == "ambiguous dispatch" {
						return errors.New("no confirmation")
					}
					return nil
				},
			}
			if mode == "no launcher" {
				config.DispatchMicroVM = nil
			}
			client, err := NewDirectClient(config)
			if err != nil {
				t.Fatal(err)
			}
			wantRequests, wantDispatch, wantOK := 1, 1, true
			switch mode {
			case "existing demand", "already preparing", "already ready", "previous VM draining":
				wantDispatch = 0
			case "no launcher", "control draining":
				wantRequests, wantDispatch, wantOK = 0, 0, false
			case "observe then start":
				wantRequests, wantDispatch = 2, 2
			case "revoked after observation":
				wantRequests, wantOK = 2, false
			case "storage failure", "drain during commit":
				wantDispatch, wantOK = 0, false
			case "ambiguous dispatch":
				wantOK = false
			case "wrong process":
				body.Lease.IngressId = "other"
				wantRequests, wantDispatch, wantOK = 0, 0, false
			case "invalid source":
				body.ObservedSourceIp = "0.0.0.0"
				wantRequests, wantDispatch, wantOK = 0, 0, false
			}
			draining, err := client.RequestHTTPActivation(t.Context(), "ingress", body)
			if draining != (mode == "previous VM draining") || (err == nil) != wantOK || requests != wantRequests || dispatched != wantDispatch {
				t.Fatal("unexpected activation outcome", requests, dispatched, err)
			}
		})
	}
}

func TestHTTPActivationRequiresIngressAuthenticationAndStrictBody(t *testing.T) {
	const path = "/internal/v1/ingresses/ingress-one/services/activate"
	handler := testIngressHandler(t, activationStore{}, time.Now(), nil)
	for _, test := range []struct {
		body string
		want int
	}{
		{`{}`, http.StatusUnauthorized},
		{`{"unrecognized":true}`, http.StatusBadRequest},
		{`{"lease":{"ingress_id":"ingress-one","ingress_run_id":"process","ingress_lease_revision":2},"observed_source_ip":"192.0.2.1"}`, http.StatusForbidden},
	} {
		r := authenticatedIngressRequest(http.MethodPost, path, strings.NewReader(test.body))
		if test.want == http.StatusUnauthorized {
			r.Header.Del("Authorization")
		}
		r.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, r)
		if response.Code != test.want {
			t.Fatalf("activation returned %d, want %d", response.Code, test.want)
		}
	}
}
