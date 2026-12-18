package identity

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	authorityv1 "github.com/madebyentropy/tnl/pkg/api/control/authority/v1"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type scopedAuthority struct {
	identity authorityv1.PublisherEnrollmentResult
	calls    int
	accesses int
}

func (a *scopedAuthority) RedeemPublisherEnrollment(context.Context, string, publisherproof.PublicKey) (authorityv1.PublisherEnrollmentResult, error) {
	a.calls++
	return a.identity, nil
}

func (a *scopedAuthority) ExchangePublisherAssertion(context.Context, string, string, string, publisherproof.PrivateKey) (string, error) {
	a.accesses++
	return "scoped-access", nil
}

type serviceOnlySelectionControl struct {
	ServiceControl
	server string
}

func (c serviceOnlySelectionControl) ControlURL() string { return c.server }

func TestNamespaceEnrollmentNeedsOnlyServiceControl(t *testing.T) {
	database, err := clientstate.OpenWithOptions(t.Context(), filepath.Join(t.TempDir(), "state"), clientstate.OpenOptions{Protection: clientstate.ProtectionFile})
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	const server = "https://control.example"
	state, err := database.Server(t.Context(), server)
	if err != nil {
		t.Fatal(err)
	}
	id := func(prefix string) string {
		t.Helper()
		value, err := opaqueid.New(prefix)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	domain, namespace := id(opaqueid.DomainPrefix), "member.example"
	authority := &scopedAuthority{identity: authorityv1.PublisherEnrollmentResult{
		ClientId: id(opaqueid.PublisherIdentityPrefix), KeyId: id(opaqueid.PublisherIdentityKeyPrefix),
		GrantId: id(opaqueid.PublisherGrantPrefix), TeamId: "team", Kind: authorityv1.Namespace,
		DomainId: &domain, Namespace: &namespace,
	}}
	control := NativeControl{Services: serviceOnlySelectionControl{server: server}}
	enrollment := id(opaqueid.PublisherEnrollmentPrefix) + ".secret"
	for range 2 {
		native, identity, err := EnrollNative(t.Context(), state, control, authority, enrollment)
		if err != nil || !reflect.DeepEqual(identity, authority.identity) || native.ControlURL() != server || native.NamespaceScope() != nil {
			t.Fatal("service-only enrollment required the retired URL client", err)
		}
	}
	if authority.calls != 1 {
		t.Fatal("service-only enrollment retry changed its grant", authority.calls)
	}
	native, _, err := LoadNative(t.Context(), state, control, authority, authority.identity.ClientId)
	if err != nil || native.PublisherIdentityID() != authority.identity.ClientId {
		t.Fatal("service-only enrollment did not retain its signing identity", err)
	}
}

func TestExplicitSetupReusesNamespaceKeyWithoutNewEnrollment(t *testing.T) {
	d, err := clientstate.OpenWithOptions(t.Context(), filepath.Join(t.TempDir(), "state"), clientstate.OpenOptions{Protection: clientstate.ProtectionFile})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	state, err := d.Server(t.Context(), "https://control.example")
	if err != nil {
		t.Fatal(err)
	}
	id, _ := opaqueid.New(opaqueid.PublisherIdentityPrefix)
	key, _ := opaqueid.New(opaqueid.PublisherIdentityKeyPrefix)
	grant, _ := opaqueid.New(opaqueid.PublisherGrantPrefix)
	domain, _ := opaqueid.New(opaqueid.DomainPrefix)
	enrollment, _ := opaqueid.New(opaqueid.PublisherEnrollmentPrefix)
	const team, namespace = "team", "member.example"
	c := &ownerEnrollmentControl{enrollment: controlv1.PublisherEnrollment{Id: enrollment, EnrollmentKey: enrollment + ".secret", ExpiresAt: time.Now().Add(time.Minute), TeamId: team, DomainId: &domain, Namespace: ptr(namespace), Kind: "namespace"}}
	a := &scopedAuthority{identity: authorityv1.PublisherEnrollmentResult{ClientId: id, KeyId: key, GrantId: grant, TeamId: team, DomainId: &domain, Namespace: ptr(namespace), Kind: "namespace"}}
	clients := NativeControl{Services: c}
	if _, err := LoadLocalNamespace(t.Context(), state, clients, a, team, domain, namespace); !errors.Is(err, ErrSetupRequired) {
		t.Fatalf("accepted a missing namespace: %v", err)
	}
	lost := &lostEnrollmentResponse{result: a.identity}
	if _, _, err := EnsureNamespace(t.Context(), state, c, lost, team, domain, namespace); err == nil {
		t.Fatal("lost namespace redemption response succeeded")
	}
	for range 2 {
		if _, _, err := EnsureNamespace(t.Context(), state, c, lost, team, domain, namespace); err != nil {
			t.Fatal(err)
		}
	}
	if c.calls != 1 || lost.calls != 2 {
		t.Fatalf("setup re-enrolled: created=%d redeemed=%d", c.calls, lost.calls)
	}
	if _, err := LoadLocalNamespace(t.Context(), state, clients, a, team, domain, namespace); err != nil {
		t.Fatal(err)
	}
	if selected, err := LoadDefaultNamespace(t.Context(), state, clients, a); err != nil || selected.PublisherIdentityID() != id || a.accesses != 2 {
		t.Fatalf("default namespace did not check the saved identity: %v", err)
	}
	if _, err := LoadLocalNamespace(t.Context(), state, clients, a, team, domain, "other.example"); !errors.Is(err, ErrSetupRequired) {
		t.Fatalf("scope widened: %v", err)
	}
}

func ptr(v string) *string { return &v }
