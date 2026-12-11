package credentialfile

import (
	"context"
	json "encoding/json/v2"
	"errors"

	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// RetainedKeyUpgradeSource reads the exact pinned replica, not a friendly-name
// search. current files are accepted only so a protected replacement can resume.
func RetainedKeyUpgradeSource(profile *clientstate.Store, server string, member controlv1.DeploymentPublisherIdentity, instance string) (KeyUpgradeSource, error) {
	directory, err := deploymentStateDirectory(profile, server)
	if err != nil {
		return KeyUpgradeSource{}, err
	}
	ref, found, err := readDeploymentPin(directory, member.ProjectKey, member.DeploymentId, instance)
	if err != nil || !found || !sameMemberExceptKey(ref.Member, member) {
		return KeyUpgradeSource{}, clientstate.ErrPublisherStateConflict
	}
	data, found, err := directory.Read(deploymentStateName(ref), maxDeploymentIdentityBytes)
	defer clear(data)
	if err != nil || !found {
		return KeyUpgradeSource{}, errors.Join(clientstate.ErrPublisherStateConflict, err)
	}
	source, err := ParseKeyUpgradeSource(data)
	if err == nil {
		if source.Member == nil || source.Server != server || source.Instance != instance || !sameMemberExceptKey(*source.Member, member) {
			return KeyUpgradeSource{}, clientstate.ErrPublisherStateConflict
		}
		return source, nil
	}
	value, err := ParseDeployment(data)
	if err != nil || value.ControlURL != server || value.Instance != instance || !sameMemberExceptKey(value.Member, member) {
		return KeyUpgradeSource{}, clientstate.ErrPublisherStateConflict
	}
	document, err := json.Marshal(value.Member)
	if err != nil {
		return KeyUpgradeSource{}, err
	}
	return KeyUpgradeSource{Server: server, Member: &value.Member, Instance: instance, Identity: clientstate.PublisherIdentityMetadata{
		ID: value.Member.PublisherIdentityId, Algorithm: publisherproof.Algorithm, PublicDocument: document,
	}}, nil
}

// ReplaceRetainedDeploymentKey repairs the secret, pin and active catalog after
// control's replacement receipt. an interruption may leave old or new references;
// readers fail closed until this operation finishes. no unrelated pin is changed.
func ReplaceRetainedDeploymentKey(ctx context.Context, profile *clientstate.Store, previous controlv1.DeploymentPublisherIdentity, value DeploymentFile) (result error) {
	if _, err := value.Validate(value.ControlURL, value.Member.ProjectKey, value.Member.DeploymentName, value.Instance); err != nil ||
		!sameMemberExceptKey(previous, value.Member) {
		return ErrInvalid
	}
	directory, err := deploymentStateDirectory(profile, value.ControlURL)
	if err != nil {
		return err
	}
	if _, found, err := readDeploymentPin(directory, previous.ProjectKey, previous.DeploymentId, value.Instance); err != nil {
		return err
	} else if !found {
		// an interrupted provision may never have retained its first file.
		// the normal owner still rejects an orphan secret or missing catalog pin.
		return RetainDeployment(ctx, profile, value)
	}
	lock, err := directory.Lock(ctx, "deployments.lock")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, lock.Close()) }()
	ref, found, err := readDeploymentPin(directory, previous.ProjectKey, previous.DeploymentId, value.Instance)
	if err != nil || !found || !upgradeMemberMatches(ref.Member, previous, value.Member) {
		return errors.Join(clientstate.ErrPublisherStateConflict, err)
	}
	data, found, err := directory.Read(deploymentStateName(ref), maxDeploymentIdentityBytes)
	defer clear(data)
	if err != nil || !found {
		return errors.Join(clientstate.ErrPublisherStateConflict, err)
	}
	if current, err := ParseDeployment(data); err == nil {
		if !sameFileJSON(current, value) {
			return clientstate.ErrPublisherStateConflict
		}
	} else {
		source, err := ParseKeyUpgradeSource(data)
		if err != nil || source.Member == nil || source.Server != value.ControlURL ||
			source.Instance != value.Instance || !SameDeploymentIdentity(*source.Member, previous) {
			return clientstate.ErrPublisherStateConflict
		}
	}
	catalog, catalogFound, err := directory.Read("deployments.json", maxDeploymentCatalogBytes)
	if err != nil {
		return err
	}
	var refs []deploymentReference
	if catalogFound && (json.Unmarshal(catalog, &refs, json.RejectUnknownMembers(true)) != nil || refs == nil) {
		return clientstate.ErrPublisherStateConflict
	}
	replacement := deploymentReference{Member: value.Member, Instance: value.Instance}
	for i, entry := range refs {
		if entry.Member.ProjectKey == previous.ProjectKey && entry.Member.DeploymentId == previous.DeploymentId && entry.Instance == value.Instance {
			if !upgradeMemberMatches(entry.Member, previous, value.Member) {
				return clientstate.ErrPublisherStateConflict
			}
			refs[i] = replacement
		} else {
			pin, found, err := readDeploymentPin(directory, entry.Member.ProjectKey, entry.Member.DeploymentId, entry.Instance)
			if err != nil || !found || !SameDeploymentIdentity(pin.Member, entry.Member) {
				return errors.Join(clientstate.ErrPublisherStateConflict, err)
			}
		}
	}
	encoded, err := json.Marshal(value)
	defer clear(encoded)
	if err != nil {
		return err
	}
	if err := directory.Write(deploymentStateName(replacement), encoded); err != nil {
		return err
	}
	pin, err := json.Marshal(deploymentPin{Version: 1, Reference: replacement})
	if err != nil {
		return err
	}
	if err := directory.Write(deploymentPinName(previous.ProjectKey, previous.DeploymentId, value.Instance), pin); err != nil {
		return err
	}
	if !catalogFound {
		return nil
	}
	catalog, err = json.Marshal(refs)
	if err != nil {
		return err
	}
	return directory.Write("deployments.json", catalog)
}

func sameMemberExceptKey(a, b controlv1.DeploymentPublisherIdentity) bool {
	a.KeyId = b.KeyId
	return SameDeploymentIdentity(a, b)
}

func upgradeMemberMatches(current, previous, next controlv1.DeploymentPublisherIdentity) bool {
	return SameDeploymentIdentity(current, previous) || SameDeploymentIdentity(current, next)
}
