//go:build !js || !wasm

package identity

import (
	"context"
	"encoding/base64"
	json "encoding/json/v2"
	"errors"

	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// UpgradeEnrollmentSigningKey joins the existing exclusive enrollment owner.
// an app must release that slot before its saved signing identity can change.
func UpgradeEnrollmentSigningKey(ctx context.Context, store *clientstate.Store, control KeyReplacementControl, files EnrollmentFiles, server, team, publisher string) (result error) {
	if files == nil {
		return ErrScope
	}
	lock, err := files.Lock(ctx, "enrollment-owner")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, lock.Close()) }()
	data, found, err := files.Read(ctx, "identity.json", 8192)
	defer clear(data)
	if err != nil || !found {
		return errors.Join(ErrScope, err)
	}
	var record enrollmentRecord
	if json.Unmarshal(data, &record, json.RejectUnknownMembers(true)) != nil || record.Member == nil ||
		record.Member.PublisherIdentityId != publisher || record.Member.TeamId != team ||
		record.Selection.ControlURL != server || record.Selection.Instance == "" ||
		record.Bootstrap != "" ||
		!(record.Version == 1 && (record.Algorithm == "" || record.Algorithm == "Ed25519") ||
			record.Version == 2 && record.Algorithm == publisherproof.Algorithm) {
		return ErrScope
	}
	document, err := json.Marshal(record.Member)
	if err != nil {
		return err
	}
	algorithm := "Ed25519"
	if record.Version == 2 {
		algorithm = publisherproof.Algorithm
	}
	replacement, err := UpgradeSigningKey(ctx, store, control, team, publisher, &clientstate.PublisherIdentityMetadata{
		ID: publisher, Algorithm: algorithm, PublicDocument: document,
	})
	defer clear(replacement.SigningKey)
	if err != nil {
		return err
	}
	var member controlv1.DeploymentPublisherIdentity
	if json.Unmarshal(replacement.PublicDocument, &member, json.RejectUnknownMembers(true)) != nil {
		return ErrScope
	}
	record.Version, record.Algorithm = 2, publisherproof.Algorithm
	record.Member, record.PrivateKey = &member, base64.RawURLEncoding.EncodeToString(replacement.SigningKey)
	return writeEnrollmentRecord(ctx, files, record)
}
