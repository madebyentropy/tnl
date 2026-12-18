package state

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

// seed only the records needed to check migration, storage rotation and
// rejection of old exact grants. control no longer issues these credentials.
type historicalEnrollment struct {
	id, secret, environment string
	scope                   DeploymentScope
	db                      DeploymentService
}

func seedHistoricalEnrollment(t *testing.T, d *Database, scope DeploymentScope, members int, now time.Time) historicalEnrollment {
	t.Helper()
	ctx := t.Context()
	env, err := d.GetDeployment(ctx, scope, "production")
	if err != nil {
		t.Fatal(err)
	}
	id := mustOpaqueID(t, opaqueid.PublisherEnrollmentPrefix)
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	secret := id + "." + base64.RawURLEncoding.EncodeToString(random[:])
	sealed, err := d.sealSecret(deploymentPublisherEnrollmentContext(id), []byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(secret))
	if _, err := d.pool.Exec(ctx, `INSERT INTO control.deployment_publisher_enrollments
		(id,deployment_id,secret_digest,max_members,created_by_identity_id,expires_at,
		 idempotency_key,request_digest,secret_ciphertext,storage_key_id,create_principal_id)
		VALUES($1,$2,$3,$4,$5,$6,$1,sha256($1::text::bytea),$7,$8,$5)`,
		id, env.ID, digest[:], members, scope.ActorID, now.Add(time.Hour), sealed, d.storageKey.CurrentID()); err != nil {
		t.Fatal(err)
	}
	db := env.Services["db"]
	if _, err := d.pool.Exec(ctx, `INSERT INTO control.deployment_publisher_enrollment_services
		(enrollment_id,service,protocol,service_id) VALUES($1,'db',$2,$3)`, id, db.Protocol, db.ID); err != nil {
		t.Fatal(err)
	}
	return historicalEnrollment{id, secret, env.ID, scope, db}
}

func (e historicalEnrollment) member(t *testing.T, d *Database, now time.Time) (PublisherIdentity, publisherproof.PrivateKey) {
	t.Helper()
	ctx := t.Context()
	public, private, err := publisherproof.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	protocols, err := normalizePublisherProtocols([]string{e.db.Protocol})
	if err != nil {
		t.Fatal(err)
	}
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, tx)
	scope := servicePublisherScope{teamID: e.scope.TeamID, serviceID: e.db.ID, protocols: protocols}
	p, err := insertPublisher(ctx, controlstatedb.New(tx), scope, "production", "installed",
		e.scope.ActorID, "", "team", "", public, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO control.deployment_publisher_members
		(publisher_identity_id,deployment_id,enrollment_id,public_key,key_id,signing_algorithm)
		VALUES($1,$2,$3,$4,$5,'ML-DSA-65')`, p.ID, e.environment, e.id, []byte(public), p.KeyID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO control.deployment_publisher_service_grants
		(publisher_identity_id,team_id,project_key,service,grant_id,deployment_id)
		VALUES($1,$2,$3,'db',$4,$5)`, p.ID, e.scope.TeamID, e.scope.ProjectKey, p.GrantID, e.environment); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return p, private
}

func historicalMemberCount(ctx context.Context, db controlstatedb.DBTX, id string) (int, error) {
	var n int
	err := db.QueryRow(ctx, `SELECT count(*) FROM control.deployment_publisher_members WHERE enrollment_id=$1`, id).Scan(&n)
	return n, err
}
