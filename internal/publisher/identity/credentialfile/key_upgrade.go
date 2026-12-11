package credentialfile

import (
	"encoding/base64"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"io"
	"strings"

	"github.com/madebyentropy/tnl/internal/client/auth"
	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	authorityv1 "github.com/madebyentropy/tnl/pkg/api/control/authority/v1"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// KeyUpgradeSource exposes only the saved binding, never a classical key.
// reading this metadata grants no remote authority; replacement needs a human.
type KeyUpgradeSource struct {
	Server     string
	Identity   clientstate.PublisherIdentityMetadata
	Grant      *authorityv1.PublisherEnrollmentResult
	Member     *controlv1.DeploymentPublisherIdentity
	Instance   string
	Credential *auth.DeploymentCredential
}

func ReadKeyUpgradeSource(path string) (KeyUpgradeSource, error) {
	f, err := clientstate.OpenPrivateFile(path)
	if err != nil {
		return KeyUpgradeSource{}, ErrInvalid
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, (32<<10)+1))
	defer clear(data)
	if err != nil {
		return KeyUpgradeSource{}, ErrInvalid
	}
	return ParseKeyUpgradeSource(data)
}

func ParseKeyUpgradeSource(data []byte) (KeyUpgradeSource, error) {
	if len(data) == 0 || len(data) > (32<<10)+1 {
		return KeyUpgradeSource{}, ErrInvalid
	}
	if strings.HasPrefix(string(data), "tnc_") {
		credential, err := auth.ClassicalDeploymentCredentialMetadata(strings.TrimSpace(string(data)))
		if err != nil {
			return KeyUpgradeSource{}, ErrInvalid
		}
		document, err := json.Marshal(credential.Approval)
		if err != nil {
			return KeyUpgradeSource{}, ErrInvalid
		}
		return KeyUpgradeSource{Server: credential.ControlURL, Credential: &credential,
			Identity: clientstate.PublisherIdentityMetadata{ID: credential.Approval.ClientId, Algorithm: "Ed25519", PublicDocument: document}}, nil
	}
	var fields map[string]jsontext.Value
	if len(data) == 0 || len(data) > maxDeploymentIdentityBytes || json.Unmarshal(data, &fields) != nil {
		return KeyUpgradeSource{}, ErrInvalid
	}
	// inspect public metadata only. even corrupt or lost old private material
	// cannot prevent an authorized owner from replacing its signing key.
	source := KeyUpgradeSource{}
	var version int
	var algorithm string
	if json.Unmarshal(fields["version"], &version) != nil || version != 1 {
		return source, ErrInvalid
	}
	if value, found := fields["algorithm"]; found && (json.Unmarshal(value, &algorithm) != nil || algorithm != "Ed25519") {
		return source, ErrInvalid
	}
	var document any
	if _, deployment := fields["member"]; deployment {
		var f DeploymentFile
		if json.Unmarshal(data, &f, json.RejectUnknownMembers(true)) != nil ||
			f.validateScope(f.ControlURL, f.Member.ProjectKey, f.Member.DeploymentName, f.Instance) != nil {
			return source, ErrInvalid
		}
		f.PrivateKey = ""
		source.Server, source.Member, source.Instance = f.ControlURL, &f.Member, f.Instance
		source.Identity.ID, document = f.Member.PublisherIdentityId, f.Member
	} else {
		var f File
		if json.Unmarshal(data, &f, json.RejectUnknownMembers(true)) != nil {
			return source, ErrInvalid
		}
		identity, err := f.identity()
		if err != nil {
			return source, err
		}
		f.PrivateKey = ""
		source.Server, source.Grant = f.ControlURL, &identity
		source.Identity.ID, document = identity.ClientId, identity
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		return source, ErrInvalid
	}
	source.Identity.Algorithm, source.Identity.PublicDocument = "Ed25519", encoded
	return source, nil
}

// ExportReplacement writes a new private file. the original is never modified.
// a retry may observe exactly the file it previously published, not another key.
func (s KeyUpgradeSource) ExportReplacement(path string, replacement clientstate.PublisherIdentity) error {
	if replacement.ID != s.Identity.ID {
		return ErrInvalid
	}
	private := publisherproof.PrivateKey(replacement.SigningKey)
	if s.Credential != nil {
		credential := *s.Credential
		var approval controlv1.DeploymentCredential
		if json.Unmarshal(replacement.PublicDocument, &approval, json.RejectUnknownMembers(true)) != nil {
			return ErrInvalid
		}
		credential.Approval = approval
		credential.Version, credential.Algorithm, credential.PrivateKey = 2, publisherproof.Algorithm, base64.RawURLEncoding.EncodeToString(private)
		token, err := credential.Encode()
		if err != nil {
			return err
		}
		if err := writePrivateContent(path, []byte(token+"\n")); err != ErrExists {
			return err
		}
		existing, err := clientstate.OpenPrivateFile(path)
		if err != nil {
			return ErrExists
		}
		defer existing.Close()
		data, err := io.ReadAll(io.LimitReader(existing, (32<<10)+1))
		defer clear(data)
		if err != nil || string(data) != token+"\n" {
			return ErrExists
		}
		return nil
	}
	if s.Grant != nil {
		var identity authorityv1.PublisherEnrollmentResult
		if json.Unmarshal(replacement.PublicDocument, &identity, json.RejectUnknownMembers(true)) != nil {
			return ErrInvalid
		}
		value, err := New(s.Server, identity, private)
		if err != nil {
			return err
		}
		if err := Write(path, value); err != ErrExists {
			return err
		}
		existing, err := Read(path)
		if err != nil || !sameFileJSON(existing, value) {
			return ErrExists
		}
		return nil
	}
	if s.Member == nil {
		return ErrInvalid
	}
	var member controlv1.DeploymentPublisherIdentity
	if json.Unmarshal(replacement.PublicDocument, &member, json.RejectUnknownMembers(true)) != nil {
		return ErrInvalid
	}
	value, err := NewDeployment(s.Server, s.Instance, member, private)
	if err != nil {
		return err
	}
	if err := WriteDeployment(path, value); err != ErrExists {
		return err
	}
	existing, err := ReadDeployment(path)
	if err != nil || !sameFileJSON(existing, value) {
		return ErrExists
	}
	return nil
}

func sameFileJSON(a, b any) bool {
	left, leftErr := json.Marshal(a)
	right, rightErr := json.Marshal(b)
	return leftErr == nil && rightErr == nil && string(left) == string(right)
}
