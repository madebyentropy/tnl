//go:build !js || !wasm

package identity

import (
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"reflect"

	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
)

type KeyReplacementControl interface {
	ReplacePublisherSigningKey(context.Context, string, string, string, string, publisherproof.PrivateKey) error
}

type signingKeyReplacement struct {
	Algorithm            string
	TeamID, OldID, KeyID string
	Previous             clientstate.PublisherIdentityMetadata
	Source               clientstate.PublisherIdentityMetadata
	Document             jsontext.Value
	Private              publisherproof.PrivateKey
}

func (signingKeyReplacement) String() string   { return "protected publisher key replacement" }
func (signingKeyReplacement) GoString() string { return "protected publisher key replacement" }

// UpgradeSavedSigningKey retains one replacement seed before asking control to
// retire the current key. lost replies retry those exact IDs and seed, even
// after restart. neither the old key nor any control session enters the journal.
func UpgradeSavedSigningKey(ctx context.Context, store *clientstate.Store, control KeyReplacementControl, team, id string) (_ string, result error) {
	replacement, err := UpgradeSigningKey(ctx, store, control, team, id, nil)
	defer clear(replacement.SigningKey)
	if err != nil {
		return "", err
	}
	var document map[string]jsontext.Value
	var keyID string
	if json.Unmarshal(replacement.PublicDocument, &document) != nil || json.Unmarshal(document["key_id"], &keyID) != nil {
		return "", ErrScope
	}
	return keyID, nil
}

// UpgradeSigningKey also accepts public metadata from an explicitly selected
// portable identity. the old secret is neither imported nor used for permission.
// callers own the returned seed and clear it after exporting or retaining it.
func UpgradeSigningKey(ctx context.Context, store *clientstate.Store, control KeyReplacementControl, team, id string, source *clientstate.PublisherIdentityMetadata) (_ clientstate.PublisherIdentity, result error) {
	failed := clientstate.PublisherIdentity{}
	if store == nil || control == nil || team == "" || !opaqueid.Valid(id, opaqueid.PublisherIdentityPrefix) {
		return failed, ErrScope
	}
	lock, err := store.LockPublisherSigningIdentity(ctx, "signing-key-replacement:"+id)
	if err != nil {
		return failed, err
	}
	defer func() { result = errors.Join(result, lock.Close()) }()
	data, revision, err := store.PublisherProvision(ctx, "signing_key", id)
	defer clear(data)
	if err != nil {
		return failed, err
	}
	var operation signingKeyReplacement
	if revision != 0 {
		if err := json.Unmarshal(data, &operation, json.RejectUnknownMembers(true)); err != nil {
			return failed, ErrScope
		}
	} else {
		previous, found, err := store.PublisherIdentityMetadata(ctx, id)
		if err != nil {
			return failed, err
		}
		if found && previous.Algorithm != "Ed25519" || !found && source == nil {
			return failed, ErrScope
		}
		operation.Source = previous
		if source != nil {
			if source.ID != id || source.Algorithm != "Ed25519" ||
				found && !sameReplacementDocument(source.PublicDocument, previous.PublicDocument) {
				return failed, ErrScope
			}
			operation.Source = *source
		}
		if !found {
			previous = clientstate.PublisherIdentityMetadata{ID: id}
		}
		var document map[string]jsontext.Value
		if json.Unmarshal(operation.Source.PublicDocument, &document) != nil ||
			json.Unmarshal(document["key_id"], &operation.OldID) != nil ||
			json.Unmarshal(document["team_id"], &operation.TeamID) != nil {
			return failed, ErrScope
		}
		operation.KeyID, err = opaqueid.New(opaqueid.PublisherIdentityKeyPrefix)
		if err != nil {
			return failed, err
		}
		document["key_id"], err = json.Marshal(operation.KeyID)
		if err != nil {
			return failed, err
		}
		operation.Document, err = json.Marshal(document)
		if err != nil {
			return failed, err
		}
		_, operation.Private, err = publisherproof.GenerateKey()
		if err != nil {
			return failed, err
		}
		operation.Algorithm, operation.Previous = publisherproof.Algorithm, previous
		sealed, err := json.Marshal(operation)
		if err != nil {
			clear(operation.Private)
			return failed, err
		}
		defer clear(sealed)
		if err := store.AppendPublisherProvision(ctx, "signing_key", id, 0, sealed); err != nil {
			clear(operation.Private)
			return failed, err
		}
	}
	defer clear(operation.Private)
	if operation.Algorithm != publisherproof.Algorithm || operation.Previous.ID != id ||
		!opaqueid.Valid(operation.OldID, opaqueid.PublisherIdentityKeyPrefix) ||
		!opaqueid.Valid(operation.KeyID, opaqueid.PublisherIdentityKeyPrefix) || operation.TeamID != team ||
		!validSigningKey(operation.Private) ||
		source != nil && !sameReplacementDocument(source.PublicDocument, operation.Source.PublicDocument) &&
			!(source.Algorithm == publisherproof.Algorithm && sameReplacementDocument(source.PublicDocument, operation.Document)) {
		return failed, ErrScope
	}
	if err := control.ReplacePublisherSigningKey(ctx, operation.TeamID, id, operation.OldID, operation.KeyID, operation.Private); err != nil {
		return failed, err
	}
	if err := store.ReplacePublisherIdentitySigningKey(ctx, operation.Previous, clientstate.PublisherIdentity{
		ID: id, PublicDocument: operation.Document, SigningKey: operation.Private,
	}); err != nil {
		return failed, err
	}
	return clientstate.PublisherIdentity{ID: id, PublicDocument: operation.Document, SigningKey: append([]byte(nil), operation.Private...)}, nil
}

func sameReplacementDocument(a, b []byte) bool {
	var left, right any
	return json.Unmarshal(a, &left) == nil && json.Unmarshal(b, &right) == nil && reflect.DeepEqual(left, right)
}
