package installed

import (
	"context"
	json "encoding/json/v2"

	publisheridentity "github.com/madebyentropy/tnl/internal/publisher/identity"
	"github.com/madebyentropy/tnl/internal/publisher/identity/credentialfile"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// UpgradePublisherSigningKey requires a stopped, joined job. remote permission
// comes from the supplied human client, never the job's old signing key.
// retries repair retained files before changing the installed member snapshot.
func (r *Registry) UpgradePublisherSigningKey(ctx context.Context, jobID, publisherID, server, team string, control publisheridentity.KeyReplacementControl) (Job, error) {
	var updated Job
	// starts and edits take this same local registry lock. no database
	// transaction is open while the human-authorized request is in flight.
	err := r.update(ctx, func(jobs *[]Job) error {
		for i, job := range *jobs {
			if job.ID != jobID {
				continue
			}
			var err error
			updated, err = r.upgradeStoppedPublisherSigningKey(ctx, job, publisherID, server, team, control)
			if err != nil {
				return err
			}
			(*jobs)[i] = updated
			return nil
		}
		return ErrJobNotFound
	})
	return updated, err
}

func (r *Registry) upgradeStoppedPublisherSigningKey(ctx context.Context, job Job, publisherID, server, team string, control publisheridentity.KeyReplacementControl) (Job, error) {
	if job.Enabled || job.Status.State != JobStopped || job.PublisherIdentityID != publisherID ||
		job.Server != server || job.Kind != KindService && job.Kind != KindDeployment {
		return Job{}, ErrScope
	}
	profile, err := r.deploymentProfile(ctx, job)
	if err != nil {
		return Job{}, err
	}
	var source *credentialfile.KeyUpgradeSource
	if job.Kind == KindDeployment {
		value, err := credentialfile.RetainedKeyUpgradeSource(profile, server, *job.DeploymentMember, job.DeploymentInstance)
		if err != nil {
			return Job{}, err
		}
		source = &value
	}
	var replacementDocument []byte
	var replacementKey publisherproof.PrivateKey
	if source != nil {
		replacement, err := publisheridentity.UpgradeSigningKey(ctx, profile, control, team, publisherID, &source.Identity)
		if err != nil {
			return Job{}, err
		}
		replacementDocument, replacementKey = replacement.PublicDocument, replacement.SigningKey
	} else {
		replacement, err := publisheridentity.UpgradeSigningKey(ctx, profile, control, team, publisherID, nil)
		if err != nil {
			return Job{}, err
		}
		replacementDocument, replacementKey = replacement.PublicDocument, replacement.SigningKey
	}
	defer clear(replacementKey)
	updated := job
	if job.Kind == KindDeployment {
		var member controlv1.DeploymentPublisherIdentity
		if json.Unmarshal(replacementDocument, &member, json.RejectUnknownMembers(true)) != nil {
			return Job{}, ErrScope
		}
		value, err := credentialfile.NewDeployment(server, job.DeploymentInstance, member, replacementKey)
		if err != nil {
			return Job{}, err
		}
		if err := credentialfile.ReplaceRetainedDeploymentKey(ctx, profile, *job.DeploymentMember, value); err != nil {
			return Job{}, err
		}
		updated.DeploymentMember = &member
	}
	updated.Revision++
	return updated, nil
}
