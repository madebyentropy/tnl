package public

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/integrationproof"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

type IntegrationRuntimeStore interface {
	ResolveLoginTeam(context.Context, string) (string, error)
	RecordVerifiedInstallation(context.Context, state.VerifiedInstallation, time.Time) (string, error)
	PublisherInstallation(context.Context, string, string, publisherproof.PublicKey) (state.PublisherInstallation, error)
	RegisterIntegrationPublisher(context.Context, state.VerifiedPublisher, time.Time) (state.IntegrationPublisher, error)
	AssignedEnvironment(context.Context, string, time.Time) (state.AssignedEnvironment, error)
	FinishPublisherActivation(context.Context, string, time.Time) error
}

// limit concurrent provider checks on this control process. a slow AWS
// region must not exhaust control's connections or block service heartbeats.
func (h *handler) integrationCheck(w http.ResponseWriter, r *http.Request) (context.Context, func()) {
	w.Header().Set("Cache-Control", "no-store")
	if h.dependencies.IntegrationRuntime == nil || h.config.ControlURL == "" {
		writeProblem(w, 503, controlv1.Unavailable, "integration verification is unavailable")
		return nil, nil
	}
	select {
	case h.integrationChecks <- struct{}{}:
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		return ctx, func() { cancel(); <-h.integrationChecks }
	default:
		writeProblem(w, 503, controlv1.Unavailable, "integration verification is busy")
		return nil, nil
	}
}

func integrationProofProblem(w http.ResponseWriter, err error) {
	if errors.Is(err, integrationproof.ErrUnavailable) {
		writeProblem(w, 503, controlv1.Unavailable, "could not verify the installation with AWS")
		return
	}
	writeProblem(w, 403, controlv1.Forbidden, "check the installation, control URL and infrastructure proof")
}

func (h *handler) ReportIntegrationInstallation(w http.ResponseWriter, r *http.Request) {
	var body controlv1.IntegrationInstallation
	if decodeJSON(w, r, &body) != nil || !naming.ValidAuthorityLabel(body.Team) && !opaqueid.Valid(body.Team, opaqueid.TeamPrefix) ||
		body.IntegrationId != "" && !opaqueid.Valid(body.IntegrationId, opaqueid.IntegrationPrefix) {
		writeProblem(w, 400, controlv1.InvalidRequest, "invalid installation report")
		return
	}
	ctx, finish := h.integrationCheck(w, r)
	if finish == nil {
		return
	}
	defer finish()
	origin := h.config.ControlURL
	var proof integrationproof.Installation
	var err error
	switch body.Spec.Provider {
	case "host":
		proof, err = integrationproof.VerifyHostInstallation(origin, body, time.Now())
	case "aws":
		proof, err = h.config.IntegrationAWS.VerifyInstallation(ctx, origin, body, time.Now())
	default:
		err = integrationproof.ErrProof
	}
	if err != nil {
		integrationProofProblem(w, err)
		return
	}
	store := h.dependencies.IntegrationRuntime
	team, err := store.ResolveLoginTeam(ctx, body.Team)
	if err != nil {
		if errors.Is(err, state.ErrTeamNotFound) {
			integrationProofProblem(w, err)
			return
		}
		integrationProblem(w, r, err)
		return
	}
	installation := state.VerifiedInstallation{
		TeamID: team, RequestedIntegrationID: body.IntegrationId,
		IntegrationSpec: state.IntegrationSpec{Name: body.Spec.Name, Provider: string(body.Spec.Provider), Compute: string(body.Spec.Compute), AccountID: body.Spec.AccountId, Region: body.Spec.Region},
		ResourceID:      proof.ResourceID, RuntimeIdentity: proof.RuntimeIdentity, RuntimeRoleID: proof.RuntimeRoleID,
		ComputeResource: proof.ComputeResource, LauncherARN: proof.LauncherARN, VerifiedAt: proof.VerifiedAt, ApproveBefore: proof.VerifiedAt.Add(24 * time.Hour),
	}
	ctx, stop := context.WithDeadline(ctx, proof.VerifiedAt.Add(time.Minute))
	defer stop()
	ref, err := store.RecordVerifiedInstallation(ctx, installation, time.Now())
	if err != nil {
		integrationProblem(w, r, err)
		return
	}
	writeJSON(w, 200, controlv1.IntegrationReference{Reference: ref, SetupUrl: origin + "/setup/" + installation.Provider + "/" + ref, ApproveBefore: installation.ApproveBefore})
}

func (h *handler) RegisterIntegrationPublisher(w http.ResponseWriter, r *http.Request) {
	var body controlv1.IntegrationPublisherRequest
	if decodeJSON(w, r, &body) != nil {
		writeProblem(w, 400, controlv1.InvalidRequest, "invalid publisher registration")
		return
	}
	ctx, finish := h.integrationCheck(w, r)
	if finish == nil {
		return
	}
	defer finish()
	origin := h.config.ControlURL
	key, until, err := integrationproof.VerifyProcess(origin, body, time.Now())
	if err != nil {
		integrationProofProblem(w, err)
		return
	}
	ctx, stop := context.WithDeadline(ctx, until)
	defer stop()
	store := h.dependencies.IntegrationRuntime
	p, err := store.PublisherInstallation(ctx, body.Reference, body.ActivationId, key)
	if err != nil {
		publisherProblem(ctx, w, "load publisher installation", err)
		return
	}
	proof := state.VerifiedPublisher{IntegrationID: p.IntegrationID, ResourceID: p.ResourceID, RuntimeIdentity: p.RuntimeIdentity,
		Compute: p.Compute, ActivationID: body.ActivationId, PublicKey: key}
	switch p.Provider {
	case "host":
		proof.ComputeID, proof.VerifiedAt, err = integrationproof.VerifyHostPublisher(origin, body, key, p.ResourceID, time.Now())
		if p.RegisteredComputeID != "" && p.RegisteredComputeID != proof.ComputeID {
			err = integrationproof.ErrProof
		}
		proof.App = body.App
	case "aws":
		if body.App != nil {
			integrationProofProblem(w, integrationproof.ErrProof)
			return
		}
		proof.ComputeID, proof.VerifiedAt, err = h.config.IntegrationAWS.VerifyPublisher(ctx, origin, body, integrationproof.AWSRuntime{
			Account: p.AccountID, Region: p.Region, RoleARN: p.RuntimeIdentity, RoleID: p.RuntimeRoleID, Resource: p.ComputeResource,
			MicroVMID: p.MicroVMID, RegisteredComputeID: p.RegisteredComputeID,
		}, time.Now())
	default:
		err = integrationproof.ErrProof
	}
	if err != nil {
		integrationProofProblem(w, err)
		return
	}
	if p.Pending {
		writeProblem(w, http.StatusConflict, controlv1.Conflict, "installation is waiting for team approval")
		return
	}
	// a remote host can countersign in a later second. neither signature
	// may extend the other one's two-minute lease, even on a retry.
	if issued := until.Add(-publisherproof.AssertionLifetime); issued.Before(proof.VerifiedAt) {
		proof.VerifiedAt = issued
	}
	proof.ExpiresAt = proof.VerifiedAt.Add(2 * time.Minute)
	pub, err := store.RegisterIntegrationPublisher(ctx, proof, time.Now())
	if failure.Only(err, state.ErrProjectPublisherLimit) {
		writeProblem(w, http.StatusTooManyRequests, controlv1.RateLimited, "project publisher limit reached")
		return
	}
	if err != nil {
		publisherProblem(ctx, w, "register integration publisher", err)
		return
	}
	lease := controlv1.IntegrationPublisherLease{TeamId: pub.TeamID, Team: pub.Team, PublisherIdentityId: pub.ID, KeyId: pub.KeyID, DisplayId: pub.DisplayID,
		ExpiresAt: pub.ExpiresAt, Assignments: make([]controlv1.IntegrationPublisherAssignment, len(pub.Assignments))}
	for i, a := range pub.Assignments {
		lease.Assignments[i] = controlv1.IntegrationPublisherAssignment{AssignmentId: a.ID, EnvironmentId: a.EnvironmentID, GrantId: a.GrantID, Project: a.Project, Name: a.Name}
	}
	writeJSON(w, 200, lease)
}

func (h *handler) GetAssignedEnvironment(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	token, ok := requestBearerToken(r)
	if !ok {
		writeBearerProblem(w)
		return
	}
	if h.dependencies.IntegrationRuntime == nil {
		writeProblem(w, 503, controlv1.Unavailable, "publisher assignments are unavailable")
		return
	}
	env, err := h.dependencies.IntegrationRuntime.AssignedEnvironment(r.Context(), token, time.Now())
	if err != nil {
		publisherProblem(r.Context(), w, "read assigned environment", err)
		return
	}
	writeJSON(w, 200, env)
}

func (h *handler) FinishPublisherActivation(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	token, ok := requestBearerToken(r)
	if !ok {
		writeBearerProblem(w)
		return
	}
	if h.dependencies.IntegrationRuntime == nil {
		writeProblem(w, 503, controlv1.Unavailable, "publisher assignments are unavailable")
		return
	}
	if err := h.dependencies.IntegrationRuntime.FinishPublisherActivation(r.Context(), token, time.Now()); err != nil {
		publisherProblem(r.Context(), w, "finish publisher activation", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
