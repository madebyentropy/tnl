package state

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
)

func TestIntegrationDeploymentReadersShareParents(t *testing.T) {
	f := newDeploymentPublicationFixture(t)
	d, project := f.d, f.project
	access := f.host.access(t, d, project, true)
	held, err := d.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackTestTransaction(t, held)
	service := f.production.Services["web"].ID
	if err = lockServiceForRun(t.Context(), held, service); err != nil {
		t.Fatal(err)
	}
	if _, err = held.Exec(t.Context(), `SELECT id FROM control.deployments WHERE id=$1 FOR SHARE`, f.production.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = held.Exec(t.Context(), `SELECT project_key FROM control.applied_projects WHERE team_id=$1 AND project_key=$2 FOR SHARE`, project.TeamID, project.ProjectKey); err != nil {
		t.Fatal(err)
	}
	t.Run("assignments", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		got, err := d.AssignedEnvironment(ctx, access.Token, f.now)
		if err != nil || len(got.Services) != 2 {
			t.Fatal("app assignments during sibling work", len(got.Services), err)
		}
	})
	t.Run("publication", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		got, err := d.GetServiceForPublisher(ctx, service, access.PublisherIdentity, f.now)
		if err != nil || got.ID != service {
			t.Fatal("named publication during sibling work", got.ID, err)
		}
	})
	t.Run("project", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		got, err := d.GetProjectConfiguration(ctx, project.TeamID, project.ProjectKey, project.ActorID, f.production.ID)
		if err != nil || got.Deployment != "production" {
			t.Fatal("project configuration during sibling work", got.Deployment, err)
		}
	})
	t.Run("management", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		scope := DeploymentScope{TeamID: project.TeamID, ProjectKey: project.ProjectKey, ActorID: project.ActorID}
		if got, err := d.GetDeployment(ctx, scope, "production"); err != nil || got.ID != f.production.ID {
			t.Fatal("deployment during sibling work", err)
		}
		if got, err := d.ListDeployments(ctx, scope, "", 10); err != nil || len(got) != 2 {
			t.Fatal("deployment list during sibling work", err)
		}
		if got, err := d.ListIntegrationPublishers(ctx, project.TeamID, project.ActorID, f.host.integration.ID, "", f.now); err != nil || len(got.Publishers) != 1 {
			t.Fatal("publisher list during sibling work", err)
		}
	})
}

func TestIntegrationDeploymentReadersWaitForTeamMutation(t *testing.T) {
	f := newDeploymentPublicationFixture(t)
	d, project := f.d, f.project
	access := f.host.access(t, d, project, true)
	for _, op := range []string{"access deadline", "publisher", "configuration"} {
		t.Run(op, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			edit, err := d.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackTestTransaction(t, edit)
			if op == "configuration" {
				_, err = controlstatedb.New(edit).LockLocalTeamForMutation(ctx, project.TeamID)
			} else {
				_, err = edit.Exec(ctx, `SELECT id FROM control.publisher_identities WHERE id=$1 FOR UPDATE`, access.ID)
			}
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			workers := newIntegrationWorkers(t, cancel)
			defer workers.stop()
			workers.Go(func() {
				if op != "configuration" {
					at := f.now
					if op == "access deadline" {
						at = access.Until.Add(-100 * time.Millisecond)
					}
					got, err := d.AssignedEnvironment(ctx, access.Token, at)
					if !errors.Is(err, ErrPublisherIdentity) || got.AssignmentID != "" || len(got.Services) != 0 {
						done <- errors.New("expired or revoked publisher received assignments or wrong denial")
						return
					}
				} else {
					got, err := d.GetProjectConfiguration(ctx, project.TeamID, project.ProjectKey, project.ActorID, f.production.ID)
					if err != nil || got.Revision != 77 {
						done <- errors.New("read missed the committed configuration revision")
						return
					}
				}
				done <- nil
			})
			waitForPostgresBlock(t, ctx, d, int32(edit.Conn().PgConn().PID()), done)
			if op == "access deadline" {
				// the wait graph proves the request has already started its clock.
				select {
				case <-time.After(110 * time.Millisecond):
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			} else if op == "publisher" {
				_, err = edit.Exec(ctx, `UPDATE control.publisher_identities SET revoked_at=$2 WHERE id=$1`, access.ID, f.now)
			} else {
				_, err = edit.Exec(ctx, `UPDATE control.applied_projects SET revision=77 WHERE team_id=$1 AND project_key=$2`, project.TeamID, project.ProjectKey)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := edit.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := awaitIntegrationResult(t, ctx, done); err != nil {
				t.Fatal(err)
			}
		})
	}
}
