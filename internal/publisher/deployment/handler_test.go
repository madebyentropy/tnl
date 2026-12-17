//go:build !js || !wasm

package deployment

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"

	"github.com/madebyentropy/tnl/internal/publisher/identity"
	"github.com/madebyentropy/tnl/internal/security/targettrust"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestHandlerUsesOnlyAssignedAppAndReleasesItsSlot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, f := runtimeForTest(t, 1)
		f.lease.Team = "acme"
		a := &f.lease.Assignments[0]
		a.Project, a.Name = "checkout", "production"
		env := f.envs[a.GrantId]
		app := &env.Services[0]
		app.Service = "web"
		app.Configuration = controlv1.ProjectServiceConfiguration{Protocol: new(controlv1.ServiceProtocolHTTP), Target: "app"}
		ctx, cancel := context.WithCancel(t.Context())
		started, done := make(chan *AppPublisher, 1), make(chan error, 1)
		go func() {
			done <- r.IntegrationProcess.ServeApps(ctx, "acme/checkout", "production", func(ctx context.Context, owner *AppPublisher) error {
				started <- owner
				<-ctx.Done()
				return nil
			})
		}()
		var owner *AppPublisher
		select {
		case owner = <-started:
		case err := <-done:
			cancel()
			t.Fatal("start app publisher", err)
		}
		defer func() {
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
		}()
		handler := http.NotFoundHandler()
		trust, err := targettrust.CapturePortable(ctx, "http", "upstream.example.test:443", "system", "")
		if err != nil {
			t.Fatal(err)
		}
		for _, boundary := range []string{"missing handler", "missing endpoint", "invalid endpoint", "target trust", "protocol", "public", "private"} {
			f.mu.Lock()
			f.saved = func(service *controlv1.Service) {
				service.Endpoint = &controlv1.ServiceEndpoint{Hostname: "web.example.test", Port: 443, Public: boundary != "private"}
				switch boundary {
				case "missing endpoint":
					service.Endpoint = nil
				case "invalid endpoint":
					service.Endpoint.Port = 0
				case "target trust":
					service.TargetTls = identity.ServiceTargetTLS(&trust)
				case "protocol":
					service.Protocol = controlv1.Postgres
				}
			}
			f.mu.Unlock()
			selected := handler
			if boundary == "missing handler" {
				selected = nil
			}
			prepared, err := owner.PrepareHandler(ctx, "web", selected)
			if boundary != "public" && boundary != "private" {
				if !errors.Is(err, identity.ErrScope) || prepared.Release != nil {
					t.Fatal("invalid handler acquired the app", boundary, err)
				}
				continue
			}
			if err != nil {
				t.Fatal(boundary, err)
			}
			cfg := prepared.Config
			if prepared.Service.Endpoint.Public != (boundary == "public") || cfg.Handler == nil || cfg.Target != "" ||
				cfg.Control != prepared.Native || cfg.ShutdownContext != prepared.Authority || cfg.CertificateStore == nil ||
				cfg.PublisherIdentityID != f.lease.PublisherIdentityId || cfg.PublisherGrantID != a.GrantId || cfg.PublisherKeyID != f.lease.KeyId {
				t.Fatal("handler lost the saved endpoint or run owner")
			}
			prepared.Service.Id, prepared.Service.Protocol = "", controlv1.Postgres
			if cfg.ServiceID != app.ServiceId || cfg.Metadata.Protocol != controlv1.ServiceProtocolHTTP {
				t.Fatal("public snapshot changed serving configuration")
			}
			if _, err := owner.PrepareHandler(ctx, "web", handler); !errors.Is(err, identity.ErrScope) {
				t.Fatal("second handler acquired the same app", err)
			}
			if err := prepared.Release(ctx); err != nil {
				t.Fatal(err)
			}
		}
	})
}
