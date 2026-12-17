//go:build !js || !wasm

package identity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"

	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	authorityv1 "github.com/madebyentropy/tnl/pkg/api/control/authority/v1"
)

var ErrSetupRequired = errors.New("run tnl auth login before publishing a temporary URL")
var ErrSelection = errors.New("unset retired publisher credentials before publishing with your sign-in")

// never interpret a stale unattended setup as a request to use a person's session.
func RetiredCredentialVariable() string {
	for _, name := range []string{"TNL_ENROLL_KEY", "TNL_PUBLISHER_IDENTITY_ID", "TNL_PUBLISHER_CREDENTIAL_FILE"} {
		if os.Getenv(name) != "" {
			return name
		}
	}
	return ""
}

func namespaceScope(team, domain, namespace string) string {
	digest := sha256.Sum256([]byte(team + "\x00" + domain + "\x00" + namespace))
	return "owner-namespace:" + hex.EncodeToString(digest[:])
}

func matchesNamespace(i authorityv1.PublisherEnrollmentResult, team, domain, namespace string) bool {
	return i.Kind == authorityv1.Namespace && i.TeamId == team && i.DomainId != nil && *i.DomainId == domain && i.Namespace != nil && *i.Namespace == namespace
}

// LoadLocalNamespace never issues grants. it verifies the saved scope and
// checks the live grant before returning an adapter for an ad-hoc worker.
func LoadLocalNamespace(ctx context.Context, state *clientstate.Store, control NativeControl, authority AssertionExchanger, team, domain, namespace string) (*Native, error) {
	if state == nil || team == "" || domain == "" || namespace == "" {
		return nil, ErrScope
	}
	saved, found, err := state.SelectedPublisherIdentity(ctx, "namespace", namespaceScope(team, domain, namespace))
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, ErrSetupRequired
	}
	var identity authorityv1.PublisherEnrollmentResult
	if json.Unmarshal(saved.PublicDocument, &identity) != nil || !matchesNamespace(identity, team, domain, namespace) || identity.ClientId != saved.ID {
		return nil, ErrScope
	}
	n, _, err := LoadNative(ctx, state, control, authority, identity.ClientId)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(n.private, saved.SigningKey) {
		return nil, ErrScope
	}
	if _, err := n.Access(ctx); err != nil {
		return nil, err
	}
	return n, nil
}

// a team switch must not publish a new URL under the previous team's name.
func LoadDefaultNamespace(ctx context.Context, state *clientstate.Store, control NativeControl, authority AssertionExchanger) (*Native, error) {
	if state == nil {
		return nil, ErrScope
	}
	saved, found, err := state.SelectedPublisherIdentity(ctx, "default_namespace", "")
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, ErrSetupRequired
	}
	var identity authorityv1.PublisherEnrollmentResult
	if json.Unmarshal(saved.PublicDocument, &identity) != nil || identity.ClientId != saved.ID || identity.DomainId == nil || identity.Namespace == nil || !matchesNamespace(identity, identity.TeamId, *identity.DomainId, *identity.Namespace) {
		return nil, ErrScope
	}
	if team, selected, err := state.SelectedTeam(ctx); err != nil {
		return nil, err
	} else if selected && team != identity.TeamId {
		return nil, ErrSetupRequired
	}
	n, _, err := LoadNative(ctx, state, control, authority, identity.ClientId)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(n.private, saved.SigningKey) {
		return nil, ErrScope
	}
	if _, err := n.Access(ctx); err != nil {
		return nil, err
	}
	return n, nil
}

func saveDefaultNamespace(ctx context.Context, state *clientstate.Store, identity authorityv1.PublisherEnrollmentResult) error {
	_, found, err := state.PublisherIdentity(ctx, identity.ClientId)
	if err != nil {
		return err
	}
	if !found {
		return ErrScope
	}
	return state.SelectPublisherIdentity(ctx, "default_namespace", "", identity.ClientId)
}

type NamespaceOwnerControl interface {
	ServiceOwnerControl
	ServiceAllocationControl
}

// EnsureNamespace selects one real namespace and its allocation capability. a
// pending enrollment survives a lost reply, so a retry uses the same signing key.
func EnsureNamespace(ctx context.Context, state *clientstate.Store, control NamespaceOwnerControl, authority EnrollmentAuthority, team, domain, namespace string) (*Native, authorityv1.PublisherEnrollmentResult, error) {
	if state == nil || team == "" || domain == "" || namespace == "" {
		return nil, authorityv1.PublisherEnrollmentResult{}, ErrScope
	}
	return ensureSelectedEnrollment(ctx, state, control, NativeControl{Services: control, Allocations: control}, authority, enrollmentSelection{kind: "namespace", team: team, id: domain, namespace: namespace})
}

// only the initial grant request uses the person's session. the returned
// publisher can outlive that session and the database used to prepare it.
func EnsureSDKNamespace(ctx context.Context, state *clientstate.Store, owner OwnerControl, control NativeControl, authority EnrollmentAuthority, team, domain, namespace string, saveDefault bool) (*Native, error) {
	if team == "" || domain == "" || namespace == "" || control.Allocations == nil {
		return nil, ErrScope
	}
	native, _, err := ensureSelectedEnrollment(ctx, state, owner, control, authority, enrollmentSelection{
		kind: "namespace", team: team, id: domain, namespace: namespace, projectScoped: !saveDefault,
	})
	return native, err
}

// EnsurePreviewPublisher keeps neutral allocations on a separate identity.
// it never sets the default namespace used by SDK publishers.
func EnsurePreviewPublisher(ctx context.Context, state *clientstate.Store, control ServiceOwnerControl, authority EnrollmentAuthority, team, membership, domain, managedDomain string) (*Native, authorityv1.PublisherEnrollmentResult, error) {
	if state == nil || team == "" || membership == "" || domain == "" || managedDomain == "" {
		return nil, authorityv1.PublisherEnrollmentResult{}, ErrScope
	}
	return ensureSelectedEnrollment(ctx, state, control, NativeControl{Services: control}, authority, enrollmentSelection{
		kind: "preview", team: team, id: domain, managedDomain: managedDomain, membership: membership,
	})
}

func LoadPreviewPublisher(ctx context.Context, state *clientstate.Store, control ServiceOwnerControl, authority EnrollmentAuthority, team, membership, domain, managedDomain, parent string) (*Native, bool, error) {
	scope := enrollmentSelection{kind: "preview", team: team, id: domain, managedDomain: managedDomain, membership: membership}
	saved, found, err := state.SelectedPublisherIdentity(ctx, "namespace", namespaceScope(team, domain, "preview/"+membership))
	if err != nil || !found {
		return nil, false, err
	}
	var identity authorityv1.PublisherEnrollmentResult
	if json.Unmarshal(saved.PublicDocument, &identity) != nil || identity.ClientId != saved.ID ||
		!scope.matches(string(identity.Kind), identity.TeamId, identity.ServiceId, identity.DomainId, identity.Namespace) {
		return nil, false, ErrScope
	}
	if *identity.Namespace != parent {
		return nil, false, nil
	}
	native, err := NewNative(NativeControl{Services: control}, authority, identity, saved.SigningKey)
	return native, err == nil, err
}
