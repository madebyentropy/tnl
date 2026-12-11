package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	clientauthority "github.com/madebyentropy/tnl/internal/client/authority"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/naming"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

const deploymentTokenPrefix = "tnc_"

var ErrDeploymentCredential = failure.Wrap("read deployment credential", failure.Authentication, errors.New("deployment credential is invalid or expired; create a current credential with tnl auth credential create"))

// the portable value selects a signing key and server, not authority. control
// checks the current key, grant, deployments and service approvals on every use.
type DeploymentCredential struct {
	Version    int                            `json:"version"`
	Algorithm  string                         `json:"algorithm"`
	ControlURL string                         `json:"control_url"`
	Team       string                         `json:"team"`
	Approval   controlv1.DeploymentCredential `json:"approval"`
	PrivateKey string                         `json:"private_key"`
}

func (DeploymentCredential) String() string   { return "private deployment credential" }
func (DeploymentCredential) GoString() string { return "private deployment credential" }

func (c DeploymentCredential) key() (publisherproof.PrivateKey, error) {
	if c.Version != 2 || c.Algorithm != publisherproof.Algorithm || c.validateMetadata() != nil {
		return nil, ErrDeploymentCredential
	}
	key, err := base64.RawURLEncoding.DecodeString(c.PrivateKey)
	if err != nil || len(key) != publisherproof.PrivateKeySize || base64.RawURLEncoding.EncodeToString(key) != c.PrivateKey {
		return nil, ErrDeploymentCredential
	}
	return publisherproof.PrivateKey(key), nil
}

func (c DeploymentCredential) validateMetadata() error {
	server, err := naming.CanonicalControlURL(c.ControlURL)
	a := c.Approval
	if err != nil || server != c.ControlURL || !naming.ValidAuthorityLabel(c.Team) || !naming.ValidProjectKey(a.ProjectKey) ||
		!opaqueid.Valid(a.TeamId, opaqueid.TeamPrefix) || !opaqueid.Valid(a.ClientId, opaqueid.PublisherIdentityPrefix) ||
		!opaqueid.Valid(a.KeyId, opaqueid.PublisherIdentityKeyPrefix) || !opaqueid.Valid(a.GrantId, opaqueid.PublisherGrantPrefix) || !a.ExpiresAt.After(time.Now()) {
		return ErrDeploymentCredential
	}
	return nil
}

// ClassicalDeploymentCredentialMetadata is explicit upgrade input, not a
// usable credential. it discards old private material and grants no permission.
func ClassicalDeploymentCredentialMetadata(token string) (DeploymentCredential, error) {
	c, err := decodeDeploymentCredential(token)
	if err != nil || c.Version != 1 || c.Algorithm != "" && c.Algorithm != "Ed25519" || c.validateMetadata() != nil {
		return DeploymentCredential{}, ErrDeploymentCredential
	}
	c.PrivateKey = ""
	return c, nil
}

func (c DeploymentCredential) Encode() (string, error) {
	if _, err := c.key(); err != nil {
		return "", err
	}
	data, err := json.Marshal(c)
	if err != nil {
		return "", ErrDeploymentCredential
	}
	return deploymentTokenPrefix + base64.RawURLEncoding.EncodeToString(data), nil
}

func ParseDeploymentCredential(token string) (DeploymentCredential, error) {
	c, err := decodeDeploymentCredential(token)
	if err != nil {
		return DeploymentCredential{}, err
	}
	if _, err := c.key(); err != nil {
		return DeploymentCredential{}, err
	}
	return c, nil
}

func decodeDeploymentCredential(token string) (DeploymentCredential, error) {
	var c DeploymentCredential
	if !strings.HasPrefix(token, deploymentTokenPrefix) || len(token) > 32<<10 {
		return c, ErrDeploymentCredential
	}
	encoded := strings.TrimPrefix(token, deploymentTokenPrefix)
	data, err := base64.RawURLEncoding.DecodeString(encoded)
	defer clear(data)
	if err != nil || base64.RawURLEncoding.EncodeToString(data) != encoded || jsonv2.Unmarshal(data, &c, jsonv2.RejectUnknownMembers(true)) != nil {
		return DeploymentCredential{}, ErrDeploymentCredential
	}
	return c, nil
}

// matches friendly project selection without a checkout or a team-list request.
// the exact team ID in approval is used on the wire; a matching name grants nothing.
func (c DeploymentCredential) SelectProject(project string) error {
	team, key, ok := strings.Cut(project, "/")
	if !ok || (team != c.Team && team != c.Approval.TeamId) || key != c.Approval.ProjectKey {
		return ErrDeploymentCredential
	}
	return nil
}

func (c DeploymentCredential) Subject() tunnelv1.VisitorSubject {
	return tunnelv1.VisitorSubject{Kind: tunnelv1.VisitorRegisteredKey, GrantID: c.Approval.GrantId, KeyID: c.Approval.KeyId}
}

func (c DeploymentCredential) PublicKey() (publisherproof.PublicKey, error) {
	key, err := c.key()
	if err != nil {
		return nil, err
	}
	return key.PublicKey()
}

func (c DeploymentCredential) Sign(message []byte) ([]byte, error) {
	key, err := c.key()
	if err != nil {
		return nil, err
	}
	return publisherproof.SignMessage(key, message)
}

// each application owner has a bounded token cache. no signing key or bearer is
// written to connection snapshots, registry records, command arguments or logs.
type DeploymentTokenSource struct {
	Credential DeploymentCredential
	authority  *clientauthority.Client
	mu         sync.Mutex
	token      string
	until      time.Time
}

func (*DeploymentTokenSource) String() string   { return "private deployment token source" }
func (*DeploymentTokenSource) GoString() string { return "private deployment token source" }

func NewDeploymentTokenSource(c DeploymentCredential, httpClient *http.Client) (*DeploymentTokenSource, error) {
	if _, err := c.key(); err != nil {
		return nil, err
	}
	authority, err := clientauthority.New(c.ControlURL, httpClient, "")
	if err != nil {
		return nil, err
	}
	return &DeploymentTokenSource{Credential: c, authority: authority}, nil
}

func (s *DeploymentTokenSource) Token(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key, err := s.Credential.key()
	if err != nil {
		return "", err
	}
	if s.until.After(time.Now().Add(30 * time.Second)) {
		return s.token, nil
	}
	a := s.Credential.Approval
	started := time.Now()
	value, err := s.authority.ExchangePublisherToken(ctx, a.ClientId, a.GrantId, a.KeyId, key)
	if err != nil {
		return "", err
	}
	s.token, s.until = value.AccessToken, minDeadline(started.Add(time.Duration(value.ExpiresIn)*time.Second), a.ExpiresAt)
	return s.token, nil
}

func (s *DeploymentTokenSource) ExpiresAt() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.until
}

func minDeadline(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
