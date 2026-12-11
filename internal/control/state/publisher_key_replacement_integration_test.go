package state

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

func TestIntegrationPublisherKeyReplacementPreservesDeploymentAndChecksCurrentOwner(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "publisher_key_replacement")
	ctx := t.Context()
	_, enrollmentRequest := deploymentPublisherRequest(t, d, now)
	enrollment, err := d.CreateDeploymentPublisherEnrollment(ctx, enrollmentRequest)
	if err != nil {
		t.Fatal(err)
	}
	public, _, err := publisherproof.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	member, err := d.RedeemDeploymentPublisherEnrollment(ctx, enrollment.Key, public, now)
	if err != nil {
		t.Fatal(err)
	}
	// populate the old key shape without teaching new enrollment to accept it.
	classical, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.pool.Exec(ctx, `UPDATE control.publisher_identity_keys SET public_key=$2,signing_algorithm='Ed25519' WHERE id=$1`,
		member.KeyID, classical); err != nil {
		t.Fatal(err)
	}
	if _, err := d.pool.Exec(ctx, `UPDATE control.deployment_publisher_members SET public_key=$2,signing_algorithm='Ed25519' WHERE publisher_identity_id=$1`,
		member.PublisherIdentityID, classical); err != nil {
		t.Fatal(err)
	}
	public, private, err := publisherproof.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	request := ReplacePublisherSigningKeyRequest{TeamID: member.TeamID, EditorID: enrollmentRequest.ActorID,
		PublisherIdentityID: member.PublisherIdentityID, ExpectedKeyID: member.KeyID,
		KeyID: mustOpaqueID(t, opaqueid.PublisherIdentityKeyPrefix), PublicKey: public,
		Audience: "https://control.example/v1/publisher-identities/" + member.PublisherIdentityID + "/signing-key", Now: now}
	request.Proof, err = publisherproof.Sign(member.PublisherIdentityID, request.KeyID, member.KeyID, request.Audience, private, now)
	if err != nil {
		t.Fatal(err)
	}
	before := publisherReplacementAuthoritySnapshot(t, d, member.PublisherIdentityID)
	for _, mutate := range []func(*ReplacePublisherSigningKeyRequest){
		func(r *ReplacePublisherSigningKeyRequest) { r.EditorID = mustOpaqueID(t, opaqueid.IdentityPrefix) },
		func(r *ReplacePublisherSigningKeyRequest) { r.TeamID = mustOpaqueID(t, opaqueid.TeamPrefix) },
		func(r *ReplacePublisherSigningKeyRequest) { r.Audience += "/different" },
		func(r *ReplacePublisherSigningKeyRequest) {
			r.ExpectedKeyID = mustOpaqueID(t, opaqueid.PublisherIdentityKeyPrefix)
		},
		func(r *ReplacePublisherSigningKeyRequest) { r.KeyID = r.ExpectedKeyID },
		func(r *ReplacePublisherSigningKeyRequest) { r.PublicKey = publisherproof.PublicKey(classical) },
	} {
		invalid := request
		mutate(&invalid)
		if err := d.ReplacePublisherSigningKey(ctx, invalid); !errors.Is(err, ErrPublisherIdentity) {
			t.Fatal("replacement accepted mismatched authority or proof", err)
		}
	}
	for range 2 {
		if err := d.ReplacePublisherSigningKey(ctx, request); err != nil {
			t.Fatal("replacement or lost-response retry failed", err)
		}
	}
	if publisherReplacementAuthoritySnapshot(t, d, member.PublisherIdentityID) != before {
		t.Fatal("key replacement changed deployment authority or saved services")
	}
	var currentKey, algorithm string
	var enrollmentPublic []byte
	if err := d.pool.QueryRow(ctx, `SELECT key_id,signing_algorithm,public_key FROM control.deployment_publisher_members
		WHERE publisher_identity_id=$1`, member.PublisherIdentityID).Scan(&currentKey, &algorithm, &enrollmentPublic); err != nil ||
		currentKey != request.KeyID || algorithm != "Ed25519" || !bytes.Equal(enrollmentPublic, classical) {
		t.Fatal("replacement changed the enrollment snapshot or failed to advance the member key", err)
	}
	member.KeyID = request.KeyID
	const audience = "https://control.example/v1/publisher/deployments/verify"
	assertion, err := publisherproof.Sign(member.PublisherIdentityID, member.KeyID, member.DeploymentID, audience, private, now)
	if err != nil {
		t.Fatal(err)
	}
	if verified, err := d.VerifyDeploymentIdentity(ctx, member.PublisherIdentityID, member.DeploymentID, assertion, audience, now); err != nil ||
		verified.Member != member {
		t.Fatal("replacement could not prove the original deployment membership", err)
	}
	// a committed receipt is not permanent permission. a former owner cannot
	// recover it after losing the team role, nor revive a revoked publisher.
	if _, err := d.pool.Exec(ctx, `UPDATE control.team_memberships SET role='member' WHERE team_id=$1 AND identity_id=$2`,
		member.TeamID, request.EditorID); err != nil {
		t.Fatal(err)
	}
	if err := d.ReplacePublisherSigningKey(ctx, request); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("receipt bypassed current owner/admin permission", err)
	}
	if _, err := d.pool.Exec(ctx, `UPDATE control.team_memberships SET role='owner' WHERE team_id=$1 AND identity_id=$2`,
		member.TeamID, request.EditorID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.pool.Exec(ctx, `UPDATE control.publisher_identities SET revoked_at=$2 WHERE id=$1`, member.PublisherIdentityID, now); err != nil {
		t.Fatal(err)
	}
	if err := d.ReplacePublisherSigningKey(ctx, request); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("receipt revived a revoked publisher", err)
	}
}

func TestIntegrationPublisherKeyReplacementRejectsSessionRevokedDuringWait(t *testing.T) {
	d, now := newControlStateIntegrationDatabase(t, "replacement_session_wait")
	session := newOIDCSession(t, d, now)
	principal := companyTestPrincipal(t, d, session, now)
	membership := session.Identity.Memberships[0]
	actor := serviceTestAuthority{TeamID: membership.TeamID, ActingIdentityID: principal.IdentityID}
	service, err := d.CreateServiceAt(t.Context(), actor.TeamID, actor.ActingIdentityID, "replacement", "replacement",
		ServicePlacement{}, now, ServiceMetadata{Protocol: "tcp"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	enrollment := publisherEnrollment(t, d, actor, PublisherScope{TeamID: actor.TeamID, Kind: "service", ServiceID: service.ID}, now)
	public, _, err := publisherproof.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	publisher, err := d.RedeemPublisherEnrollment(t.Context(), enrollment.Key, public, now)
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := publisherproof.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	request := ReplacePublisherSigningKeyRequest{TeamID: actor.TeamID, EditorID: actor.ActingIdentityID, PublisherIdentityID: publisher.ID,
		ExpectedKeyID: publisher.KeyID, KeyID: mustOpaqueID(t, opaqueid.PublisherIdentityKeyPrefix),
		PublicKey: public, Audience: "https://control.example/v1/publisher-identities/" + publisher.ID + "/signing-key", Now: now}
	request.Proof, err = publisherproof.Sign(publisher.ID, request.KeyID, request.ExpectedKeyID, request.Audience, private, now)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	gate, err := d.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, gate)
	if _, err := gate.Exec(ctx, `SELECT id FROM control.publisher_identities WHERE id=$1 FOR SHARE`, publisher.ID); err != nil {
		t.Fatal(err)
	}
	workers := newIntegrationWorkers(t, cancel)
	defer workers.stop()
	done := make(chan error, 1)
	workers.Go(func() { done <- d.ReplacePublisherSigningKey(WithControlPrincipal(ctx, principal), request) })
	waitForPostgresBlock(t, ctx, d, int32(gate.Conn().PgConn().PID()), done)
	if err := d.RevokeControlSession(ctx, principal, now); err != nil {
		t.Fatal(err)
	}
	if err := gate.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := awaitIntegrationResult(t, ctx, done); !errors.Is(err, ErrPublisherIdentity) {
		t.Fatal("replacement used the session decision from before its lock wait", err)
	}
	var current string
	if err := d.pool.QueryRow(ctx, `SELECT id FROM control.publisher_identity_keys
		WHERE publisher_identity_id=$1 AND retired_at IS NULL`, publisher.ID).Scan(&current); err != nil || current != publisher.KeyID {
		t.Fatal("failed authorization retired or replaced the key", err)
	}
}
