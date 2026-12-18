package identity

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type publicationAuthority struct {
	client, grant, key string
	private            publisherproof.PrivateKey
	calls              int
}

func (a *publicationAuthority) ExchangePublisherAssertion(_ context.Context, client, grant, key string, private publisherproof.PrivateKey) (string, error) {
	if client != a.client || grant != a.grant || key != a.key || !bytes.Equal(private, a.private) {
		return "", ErrScope
	}
	a.calls++
	return "access", nil
}

func assignedPublicationFixture(t *testing.T) (*Native, *privateScopeControl, *publicationAuthority) {
	t.Helper()
	exact, control := privateScopeFixture(t)
	control.service.Protocol = controlv1.ServiceProtocolHTTP
	team, err := opaqueid.New(opaqueid.TeamPrefix)
	if err != nil {
		t.Fatal(err)
	}
	control.service.TeamId = team
	authority := &publicationAuthority{client: exact.identity.clientID, grant: exact.identity.grantID, key: exact.identity.keyID, private: exact.private}
	native, err := NewAssignedService(control, authority, authority.private, team, authority.client, authority.key, authority.grant, control.service.Id)
	if err != nil {
		t.Fatal(err)
	}
	return native, control, authority
}

func TestAssignedPublicationKeepsActualGrantAndKeyWithExactServiceSelection(t *testing.T) {
	native, control, authority := assignedPublicationFixture(t)
	service, err := native.SavedService(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if native.identity.kind != "assignment" || native.identity.serviceID != service.Id ||
		native.selectedServiceID != service.Id || native.identity.grantID != authority.grant ||
		native.identity.clientID != authority.client || native.identity.keyID != authority.key ||
		!bytes.Equal(native.private, authority.private) || authority.calls != 1 {
		t.Fatal("named selection changed credential facts or manufactured an exact grant")
	}
	service.Id = ""
	approved, err := native.SavedService(t.Context())
	if err != nil || approved.Id != control.service.Id || approved.Id == service.Id {
		t.Fatal("caller mutation changed the selected service", err)
	}
	if _, err := native.PrepareServiceRun(t.Context(), approved.Id, "attempt", "access", ServiceDeclaration(approved)); err != nil {
		t.Fatal(err)
	}
	if len(control.declarations) != 1 || authority.calls != 3 {
		t.Fatal("service preparation did not use the original signed credential")
	}
	other, err := opaqueid.New(opaqueid.ServicePrefix)
	if err != nil {
		t.Fatal(err)
	}
	reads := control.reads
	if _, err := native.GetPublisherService(t.Context(), other, "access"); !errors.Is(err, ErrScope) || control.reads != reads {
		t.Fatal("bound worker read another service", err)
	}
	if _, _, err := native.ForService(t.Context(), other); !errors.Is(err, ErrScope) {
		t.Fatal("bound worker changed its service", err)
	}
	fork, err := native.Fork()
	if err != nil || fork.identity != native.identity || fork.selectedServiceID != native.selectedServiceID {
		t.Fatal("fork changed the assignment or selected service", err)
	}
	if err := native.NamespaceScope(); !errors.Is(err, ErrScope) {
		t.Fatal("assigned publication acquired namespace permission", err)
	}
}

func TestAssignedPublicationRejectsInvalidServiceWithoutFallback(t *testing.T) {
	for _, boundary := range []string{"permission", "team", "disabled", "id", "expired-service"} {
		t.Run(boundary, func(t *testing.T) {
			native, control, authority := assignedPublicationFixture(t)
			switch boundary {
			case "permission":
				authority.grant = "replaced"
			case "team":
				control.service.TeamId = "other"
			case "disabled":
				control.service.Enabled = false
			case "id":
				control.service.Id = "invalid"
			case "expired-service":
				control.service.ExpiresAt = new(time.Now().Add(-time.Second))
			}
			service, err := native.SavedService(t.Context())
			if !errors.Is(err, ErrScope) || service.Id != "" || control.reads > 1 || len(control.declarations) != 0 {
				t.Fatal("invalid selection returned a worker or fell back to another publication")
			}
		})
	}
}
