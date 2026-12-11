package credentialfile

import (
	"encoding/base64"
	json "encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/client/auth"
	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func TestDeploymentCredentialKeyUpgradePreservesApprovalAndDeadline(t *testing.T) {
	id := func(prefix string) string {
		t.Helper()
		value, err := opaqueid.New(prefix)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	old := auth.DeploymentCredential{Version: 1, ControlURL: "https://control.example", Team: "acme", PrivateKey: "lost-old-key"}
	old.Approval = controlv1.DeploymentCredential{TeamId: id(opaqueid.TeamPrefix), ClientId: id(opaqueid.PublisherIdentityPrefix),
		KeyId: id(opaqueid.PublisherIdentityKeyPrefix), GrantId: id(opaqueid.PublisherGrantPrefix), ProjectKey: "shop", ExpiresAt: time.Now().Add(time.Hour)}
	old.Approval.Permissions.Connect = new(controlv1.DeploymentCredentialServiceProtocols{"db": "postgres"})
	data, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	token := "tnc_" + base64.RawURLEncoding.EncodeToString(data)
	if _, err := auth.ParseDeploymentCredential(token); err == nil {
		t.Fatal("routine authentication accepted a classical credential")
	}
	source, err := ParseKeyUpgradeSource([]byte(token + "\n"))
	if err != nil || source.Credential == nil || source.Credential.PrivateKey != "" {
		t.Fatal("explicit replacement imported old private material", err)
	}
	next := old.Approval
	next.KeyId = id(opaqueid.PublisherIdentityKeyPrefix)
	document, err := json.Marshal(next)
	if err != nil {
		t.Fatal(err)
	}
	_, private, err := publisherproof.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	replacement := clientstate.PublisherIdentity{ID: old.Approval.ClientId, PublicDocument: document, SigningKey: private}
	output := filepath.Join(t.TempDir(), "credential")
	for range 2 {
		if err := source.ExportReplacement(output, replacement); err != nil {
			t.Fatal("credential export was not retryable", err)
		}
	}
	current, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	upgraded, err := auth.ParseDeploymentCredential(strings.TrimSpace(string(current)))
	if err != nil || upgraded.Version != 2 || upgraded.Algorithm != publisherproof.Algorithm ||
		!sameFileJSON(upgraded.Approval, next) || upgraded.Team != old.Team || upgraded.ControlURL != old.ControlURL {
		t.Fatal("credential upgrade changed approval, scope, or deadline", err)
	}
}
