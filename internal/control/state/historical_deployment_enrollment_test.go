package state

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

// reproduce records written before environment assignments. these fixtures
// cannot acquire a lease, fetch targets or acknowledge a configuration.
var ErrDeploymentPublisher = errors.New("deployment enrollment is unavailable")

type DeploymentPublisherIdentity struct {
	TeamID              string `json:"team_id"`
	ProjectKey          string `json:"project_key"`
	DeploymentID        string `json:"deployment_id"`
	DeploymentName      string `json:"deployment_name"`
	PublisherIdentityID string `json:"publisher_identity_id"`
	KeyID               string `json:"key_id"`
}

type DeploymentPublisherStatus struct {
	DeploymentPublisherIdentity
	Runtime          *PublisherRuntimeStatus `json:"runtime,omitempty"`
	ObservedRevision int64                   `json:"observed_revision,string"`
	CurrentRevision  int64                   `json:"current_revision,string"`
	SnapshotAt       time.Time               `json:"snapshot_at"`
	AcknowledgedAt   *time.Time              `json:"acknowledged_at,omitempty"`
	Healthy          bool                    `json:"healthy"`
	LeaseExpiresAt   *time.Time              `json:"lease_expires_at,omitempty"`
}

func (d *Database) RedeemDeploymentPublisherEnrollment(ctx context.Context, secret string, public publisherproof.PublicKey, now time.Time) (result DeploymentPublisherIdentity, retErr error) {
	ctx, finish := d.observeOperation(ctx, observability.OpRedeemDeploymentPublisherEnrollment)
	defer func() { finish(retErr) }()
	clock := newAuthorizationClock(now)
	parts := strings.Split(secret, ".")
	if len(secret) > 256 || len(parts) != 2 || !opaqueid.Valid(parts[0], opaqueid.PublisherEnrollmentPrefix) || len(public) != publisherproof.PublicKeySize {
		return result, ErrDeploymentPublisher
	}
	release, err := d.admitPublication(ctx, observability.ControlAdmissionEnrollment, "deployment-enrollment", parts[0])
	if err != nil {
		return result, err
	}
	defer release()
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return result, err
	}
	defer rollback(ctx, tx, "redeem deployment enrollment", &retErr)()
	// team -> project -> deployment -> enrollment -> identity is the management order.
	var team, project, gid string
	if err = tx.QueryRow(ctx, `SELECT g.team_id,g.project_key,g.id FROM control.deployment_publisher_enrollments e JOIN control.deployments g ON g.id=e.deployment_id WHERE e.id=$1`, parts[0]).Scan(&team, &project, &gid); err != nil {
		return result, publisherLookupError(err, ErrDeploymentPublisher)
	}
	q := controlstatedb.New(tx)
	if _, err = q.LockLocalTeamForSession(ctx, team); err != nil {
		return result, publisherLookupError(err, ErrDeploymentPublisher)
	}
	// only an explicitly configured project quota needs project-wide admission.
	// enrollment rows coordinate their own max_members budget.
	if d.projectPublisherLimits[team+"/"+project] > 0 {
		if _, err = q.LockAppliedProject(ctx, controlstatedb.LockAppliedProjectParams{TeamID: team, ProjectKey: project}); err != nil {
			return result, publisherLookupError(err, ErrDeploymentPublisher)
		}
	}
	deployment, err := q.ObserveDeploymentByID(ctx, gid)
	if err != nil {
		return result, publisherLookupError(err, ErrDeploymentPublisher)
	}
	enrollment, err := q.LockDeploymentPublisherEnrollment(ctx, parts[0])
	if err != nil {
		return result, publisherLookupError(err, ErrDeploymentPublisher)
	}
	name, actor, until, maxMembers := deployment.Name, enrollment.CreatedByIdentityID, enrollment.ExpiresAt.Time, int(enrollment.MaxMembers)
	actual := sha256.Sum256([]byte(secret))
	if enrollment.DeploymentID != gid || enrollment.RevokedAt.Valid || !until.After(clock.current()) || subtle.ConstantTimeCompare(actual[:], enrollment.SecretDigest) != 1 {
		return result, ErrDeploymentPublisher
	}
	services, err := d.currentPublisherEnrollmentServices(ctx, q, enrollment, deployment)
	if err != nil {
		if errors.Is(err, ErrPublisherEnrollment) {
			return result, ErrDeploymentPublisher
		}
		return result, err
	}
	result = DeploymentPublisherIdentity{TeamID: team, ProjectKey: project, DeploymentID: gid, DeploymentName: name}
	var existingDeployment, existingEnrollment string
	var revoked bool
	err = tx.QueryRow(ctx, `SELECT m.publisher_identity_id,m.key_id,m.deployment_id,m.enrollment_id,p.revoked_at IS NOT NULL FROM control.deployment_publisher_members m JOIN control.publisher_identities p ON p.id=m.publisher_identity_id WHERE m.public_key=$1`, []byte(public)).Scan(&result.PublisherIdentityID, &result.KeyID, &existingDeployment, &existingEnrollment, &revoked)
	if err == nil {
		if revoked || existingDeployment != gid || existingEnrollment != parts[0] || !until.After(clock.current()) {
			return DeploymentPublisherIdentity{}, ErrDeploymentPublisher
		}
		return result, tx.Commit(ctx)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return result, err
	}
	reused, err := q.PublisherPublicKeyExists(ctx, public)
	if err != nil {
		return result, err
	}
	if reused {
		return result, ErrDeploymentPublisher
	}
	count, err := q.CountDeploymentPublisherEnrollmentMembers(ctx, parts[0])
	if err != nil {
		return result, err
	}
	if count >= int64(maxMembers) {
		return result, ErrDeploymentPublisher
	}
	if limit := d.projectPublisherLimits[team+"/"+project]; limit > 0 {
		var total int
		if err = tx.QueryRow(ctx, `SELECT count(*) FROM control.deployment_publisher_members member JOIN control.deployments deployment ON deployment.id=member.deployment_id JOIN control.publisher_identities publisher ON publisher.id=member.publisher_identity_id WHERE deployment.team_id=$1 AND deployment.project_key=$2 AND deployment.deleted_at IS NULL AND publisher.revoked_at IS NULL`, team, project).Scan(&total); err != nil {
			return result, err
		}
		if total >= limit {
			return result, ErrDeploymentPublisher
		}
	}
	id, err := opaqueid.New(opaqueid.PublisherIdentityPrefix)
	if err != nil {
		return result, err
	}
	kid, err := opaqueid.New(opaqueid.PublisherIdentityKeyPrefix)
	if err != nil {
		return result, err
	}
	if _, err = q.InsertPublisherIdentity(ctx, controlstatedb.InsertPublisherIdentityParams{ID: id, TeamID: text(team), Name: name, Kind: "installed", CreatedByIdentityID: text(actor), CreatedAt: timestamptz(now), Ownership: "team"}); err != nil {
		return result, err
	}
	if err = q.InsertPublisherKey(ctx, controlstatedb.InsertPublisherKeyParams{ID: kid, PublisherIdentityID: id, PublicKey: public, Revision: 1, CreatedAt: timestamptz(now)}); err != nil {
		return result, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO control.deployment_publisher_members(publisher_identity_id,deployment_id,enrollment_id,public_key,key_id,signing_algorithm) VALUES($1,$2,$3,$4,$5,'ML-DSA-65')`, id, gid, parts[0], []byte(public), kid)
	if err != nil {
		return result, err
	}
	for _, service := range services {
		s := service.binding
		allowed, err := q.DeploymentPublisherServiceAllowed(ctx, controlstatedb.DeploymentPublisherServiceAllowedParams{PublisherID: id, DeploymentID: gid, Service: s.Service, ServiceID: s.ServiceID.String})
		if err != nil {
			return result, err
		}
		if !allowed {
			continue
		}
		protocols, err := normalizePublisherProtocols([]string{service.protocol})
		if err != nil {
			return result, err
		}
		g, err := insertPublisherGrant(ctx, q, id, actor, publisherScopeForAppliedService(s, protocols), nil, now)
		if err != nil {
			return result, err
		}
		_, err = tx.Exec(ctx, `INSERT INTO control.deployment_publisher_service_grants(publisher_identity_id,team_id,project_key,service,grant_id,deployment_id) VALUES($1,$2,$3,$4,$5,$6)`, id, s.TeamID, s.ProjectKey, s.Service, g.ID, s.DeploymentID)
		if err != nil {
			return result, err
		}
	}
	result.PublisherIdentityID, result.KeyID = id, kid
	if err = recordDeploymentPublisherUpdate(ctx, tx, gid, "", id, "enroll-member/"+id, now); err != nil {
		return result, err
	}
	if err = q.FlushChangePublications(ctx); err != nil {
		return DeploymentPublisherIdentity{}, err
	}
	if !until.After(clock.current()) {
		return DeploymentPublisherIdentity{}, ErrDeploymentPublisher
	}
	return result, tx.Commit(ctx)
}

func publisherScopeForAppliedService(s controlstatedb.ControlAppliedProjectService, protocols publisherProtocols) resolvedPublisherScope {
	return servicePublisherScope{teamID: s.TeamID, serviceID: s.ServiceID.String, protocols: protocols}
}
