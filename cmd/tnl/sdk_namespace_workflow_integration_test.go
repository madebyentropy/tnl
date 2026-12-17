package main

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/publisher/adhoc"
	authorityv1 "github.com/madebyentropy/tnl/pkg/api/control/authority/v1"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
	"github.com/madebyentropy/tnl/pkg/tnl"
)

func TestIntegrationCLISignInPreparesTemporarySDKPublication(t *testing.T) {
	if !cliWorkflowInChild(t) {
		return
	}
	ctx := t.Context()
	f := newCLIWorkflow(t)
	person := f.state(t, "person")
	f.loginPerson(t, person)
	session, err := openTeamSession(ctx, remoteFlags{ServerURL: f.url, StateDir: person}, "temporary SDK publication", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	t.Setenv("TNL_PUBLISHER_CREDENTIAL_FILE", filepath.Join(t.TempDir(), "missing"))
	prepare := func(team string) (string, error) {
		publisher, err := adhoc.PrepareNamespace(ctx, session.Database(), session.Store(), adhoc.NamespaceOptions{Server: f.url, ProjectTeam: team})
		if err != nil {
			return "", err
		}
		return publisher.PublisherIdentityID(), nil
	}
	if _, err := prepare(""); err == nil {
		t.Fatal("missing explicit file fell back to the developer session")
	}
	if err := os.Unsetenv("TNL_PUBLISHER_CREDENTIAL_FILE"); err != nil {
		t.Fatal(err)
	}
	if _, found, err := session.Store().SelectedPublisherIdentity(ctx, "default_namespace", ""); err != nil || found {
		t.Fatal("failed explicit selection changed the default", err)
	}
	// the Go SDK closes its preparation database before the first allocation.
	// the prepared publisher must be able to sign, serve and clean up on its own.
	options := tnl.Options{ServerURL: f.url, StateDir: person, NoTelemetry: true, AccessMode: controlv1.Anonymous}
	options.PublisherIdentity, err = tnl.PreparePublisherIdentity(ctx, options)
	if err != nil {
		t.Fatal("first use with a saved login", err)
	}
	tunnel, err := tnl.Open(ctx, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "sdk preview")
	}), options)
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	visitor := &http.Client{Timeout: 2 * time.Second}
	workflowWait(t, 10*time.Second, func() bool {
		response, err := visitor.Get(tunnel.URL())
		if err != nil {
			return false
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		return err == nil && response.StatusCode == 200 && string(body) == "sdk preview"
	})
	if err := tunnel.Close(); err != nil {
		t.Fatal(err)
	}
	first, err := prepare("")
	if err != nil || first == "" {
		t.Fatal("saved namespace missing after SDK publication", err)
	}
	key, err := randomIdempotencyKey()
	if err != nil {
		t.Fatal(err)
	}
	other, err := session.Authenticated().Authority.CreateTeam(ctx, authorityv1.CreateTeamRequest{DisplayName: "studio"}, key)
	if err != nil {
		t.Fatal(err)
	}
	project, err := prepare(other.DisplayName)
	if err != nil || project == first {
		t.Fatal("project used a different team's default", err)
	}
	if repeated, err := prepare(other.Id); err != nil || repeated != project {
		t.Fatal("project name and ID selected different namespaces", err)
	}
	if repeated, err := prepare(""); err != nil || repeated != first {
		t.Fatal("project changed the developer's default namespace", err)
	}
	for _, selection := range []struct{ team, publisher string }{
		{other.Id, project}, {session.Identity().PersonalTeamId, first},
	} {
		if err := session.Store().SaveSelectedTeam(ctx, selection.team); err != nil {
			t.Fatal(err)
		}
		if repeated, err := prepare(""); err != nil || repeated != selection.publisher {
			t.Fatal("team switch ignored the selected namespace", err)
		}
	}
	if err := session.Authenticated().Control.RevokePublisherIdentity(ctx, session.Identity().PersonalTeamId, first); err != nil {
		t.Fatal(err)
	}
	if _, err := prepare(""); err == nil {
		t.Fatal("rejected saved publisher was replaced automatically")
	}
}
