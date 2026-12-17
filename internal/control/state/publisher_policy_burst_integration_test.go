package state

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/policy/visitorscope"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

// exercise the entire initial policy dependency before certificates, heartbeats,
// or publisher connections. every offered publisher retains its stage and result.
func TestIntegrationPublisherPolicySharedStartup(t *testing.T) {
	for _, controlCount := range []int{1, 2} {
		t.Run(fmt.Sprintf("controls=%d", controlCount), func(t *testing.T) {
			const publishers = 16
			f := newServicePublicationFixture(t)
			d := f.database
			now := time.Now()
			if err := d.EnsurePrimaryIngressPool(t.Context(), []string{"192.0.2.10"}, nil, now); err != nil {
				t.Fatal(err)
			}
			r := appliedProjectRequest(t, d, now)
			domain := appliedEndpointDomain(t, d, r.TeamID, r.ActorID, "startup.example.test", now)
			canonical := "production." + domain.CanonicalDomain
			parent := "publishers." + canonical
			r.DNSAutomation = true
			r.Configuration = ProjectConfiguration{
				Settings: &DeploymentSettings{DomainID: domain.ID},
				Services: map[string]ProjectServiceConfiguration{"web": {
					Target: "http://localhost:3000", Public: new(true),
					Hostname: canonical, RunAliasParent: parent, CertificateScope: parent,
				}},
			}
			r = selectedProjectRequest(r, "production")
			if _, err := d.ApplyProjectConfiguration(t.Context(), r); err != nil {
				t.Fatal(err)
			}
			enrollment, err := testDeploymentPublisherEnrollment(d, t.Context(), r.TeamID, r.ProjectKey,
				r.Deployment, r.ActorID, publishers, time.Hour, now)
			if err != nil {
				t.Fatal(err)
			}
			if err := d.PrepareVisitorSigningKeys(t.Context(), testVisitorIssuer, now); err != nil {
				t.Fatal(err)
			}
			controls := make([]*Database, controlCount)
			for index := range controls {
				control, err := Open(t.Context(), d.pool.Config().ConnString(), testStorageKey, "", d.managedURLMode)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(control.Close)
				if control.pool.Config().MaxConns != 8 {
					t.Fatal("startup proof requires the eight-connection serving pool")
				}
				controls[index] = control
			}
			keys := make([]publisherproof.PrivateKey, publishers)
			for index := range keys {
				_, keys[index], err = publisherproof.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
			}
			type attempt struct {
				member DeploymentPublisherIdentity
				run    ServiceRunState
				stage  string
				err    error
			}
			results := make([]attempt, publishers)
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			workers := newIntegrationWorkers(t, cancel)
			defer workers.stop()
			start := make(chan struct{})
			var entered sync.WaitGroup
			entered.Add(publishers)
			for index := range results {
				workers.Go(func() {
					entered.Done()
					<-start
					result := &results[index]
					control := controls[index%controlCount]
					other := controls[(index+1)%controlCount]
					result.stage = "enroll"
					result.member, result.err = control.RedeemDeploymentPublisherEnrollment(ctx, enrollment.Key,
						keys[index].Public().(publisherproof.PublicKey), time.Now())
					if result.err != nil {
						return
					}
					result.err = func() error {
						member := result.member
						result.stage = "deployment lease"
						const audience = "https://control.example/v1/deployment-runtime/lease"
						assertion, err := publisherproof.Sign(member.PublisherIdentityID, member.KeyID, member.DeploymentID, audience, keys[index], time.Now())
						if err != nil {
							return err
						}
						lease, err := other.AcquireDeploymentPublisherLease(ctx, member.PublisherIdentityID, member.DeploymentID, assertion, audience, time.Now())
						if err != nil {
							return err
						}
						result.stage = "assignments"
						assignments, err := control.GetDeploymentPublisherAssignments(ctx, lease.AccessToken, time.Now())
						if err != nil {
							return err
						}
						if len(assignments.Services) != 1 || assignments.Services[0].Service != "web" {
							return errors.New("deployment did not select exactly web")
						}
						a := assignments.Services[0]
						result.stage = "publisher access"
						assertion, err = publisherproof.Sign(member.PublisherIdentityID, member.KeyID, a.GrantID, publisherTestAudience, keys[index], time.Now())
						if err != nil {
							return err
						}
						access, err := other.ExchangePublisherAssertion(ctx, member.PublisherIdentityID, a.GrantID, publisherTestAudience, assertion, "", time.Now())
						if err != nil {
							return err
						}
						result.stage = "prepare"
						prepared, err := control.PrepareServiceRun(ctx, a.ServiceID, access.PublisherIdentity, fmt.Sprintf("startup-%d", index), time.Now(),
							ServiceRunRequest{Metadata: ServiceMetadata{Protocol: "http", PublisherPool: true, TrustRevision: a.TrustRevision}})
						if err != nil {
							return err
						}
						result.stage = "start"
						result.run, err = other.StartServiceRun(ctx, a.ServiceID, prepared.RunID, prepared.RunNumber, access.PublisherIdentity, time.Now())
						if err != nil {
							return err
						}
						run := result.run
						if run.RunHostname == "" {
							return errors.New("shared run omitted its alias")
						}
						for _, hostname := range []string{canonical, run.RunHostname} {
							result.stage = "initial policy " + hostname
							call, stop := context.WithTimeout(ctx, 2*time.Second)
							policy, err := control.ReadPublisherVisitorPolicy(call, visitorscope.Scope{Kind: visitorscope.Service, ID: a.ServiceID},
								run.RunID, run.RunNumber, run.Token, 0, time.Now(), hostname)
							stop()
							if err != nil {
								return err
							}
							if !policy.Policy.Enabled || policy.Policy.Hostname != hostname || !policy.Policy.ValidUntil.After(time.Now()) {
								return errors.New("initial policy lost hostname, enabled state, or serving deadline")
							}
						}
						result.stage = "complete"
						return nil
					}()
				})
			}
			entered.Wait()
			close(start)
			workers.Wait()
			complete := 0
			enrolled := 0
			for index, result := range results {
				if result.err != nil {
					t.Errorf("publisher=%d stage=%s: %v", index, result.stage, result.err)
				} else if result.stage == "complete" {
					complete++
				} else {
					t.Errorf("publisher=%d was not completed: stage=%s", index, result.stage)
				}
				if result.member.PublisherIdentityID != "" {
					enrolled++
					call, stop := context.WithTimeout(t.Context(), 5*time.Second)
					err := d.RevokeDeploymentPublisher(call, DeploymentScope{TeamID: r.TeamID, ProjectKey: r.ProjectKey, ActorID: r.ActorID},
						enrollment.DeploymentID, result.member.PublisherIdentityID, time.Now())
					stop()
					if err != nil {
						t.Errorf("publisher=%d cleanup: %v", index, err)
					} else if result.run.RunID != "" {
						call, stop := context.WithTimeout(t.Context(), 2*time.Second)
						_, err := controls[index%controlCount].ReadPublisherVisitorPolicy(call,
							visitorscope.Scope{Kind: visitorscope.Service, ID: result.run.ServiceID},
							result.run.RunID, result.run.RunNumber, result.run.Token, 0, time.Now())
						stop()
						requireRestoredOnlyError(t, err, ErrServiceAccess)
					}
				}
			}
			var retired int
			if err := d.pool.QueryRow(t.Context(), `SELECT count(*) FROM control.deployment_publisher_members member
				JOIN control.publisher_identities publisher ON publisher.id=member.publisher_identity_id
				WHERE member.enrollment_id=$1 AND publisher.revoked_at IS NOT NULL
				AND NOT EXISTS(SELECT 1 FROM control.service_runs run WHERE run.publisher_identity_id=publisher.id AND run.closed_at IS NULL)`,
				enrollment.ID).Scan(&retired); err != nil || retired != enrolled {
				t.Errorf("startup cleanup omitted enrolled publishers: retired=%d enrolled=%d error=%v", retired, enrolled, err)
			}
			t.Logf("offered=%d completed=%d controls=%d pool=8 policy_deadline=2s", publishers, complete, controlCount)
		})
	}
}
