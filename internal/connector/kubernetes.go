package connector

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/connector/kubeconfig"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// a foreground child gets one private current-context for its entire lifetime,
// including connector reconnects. cleanup runs after the child has joined.
type childKubeContext struct {
	plan   kubeconfig.Plan
	result kubeconfig.Result
}

func (c *childKubeContext) close() error {
	if c.result.File == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return c.plan.CleanupSession(ctx, c.result)
}

// this hidden exec entry point writes only the Kubernetes wire credential on
// stdout. the selected kubeconfig pins this installation's absolute executable.
func WriteKubeCredential(ctx context.Context, path string, output io.Writer) error {
	profile, err := kubeconfig.ReadProfile(path)
	if err != nil {
		return err
	}
	credential, err := kubeconfig.Credential(ctx, profile, nil)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(credential)
}

func prepareKubernetesConnection(ctx context.Context, session *Session, flags StartOptions, service controlv1.ServiceSummary, profile *Profile, listen string) error {
	if child := flags.childKube; child != nil && child.result.File != "" {
		setKubeProfile(profile, child.result)
		return nil
	}
	key, err := ConfiguredService(flags.project.Project, flags.Name)
	if err != nil {
		return err
	}
	sourceID, projectLabel, serviceLabel := service.Id, "services", service.Name
	if key != "" {
		if config.SelectedDeployment(flags.project.Config) == "local" {
			sourceID = flags.project.LocalPublicationIdentity().Fingerprint
		} else {
			source, err := flags.project.SourceIdentity(ctx)
			if err != nil {
				return err
			}
			sourceID = source.Fingerprint
		}
		projectLabel, serviceLabel = flags.project.Worktree.Label.Project, key
	}
	if flags.KubeUser == "" && flags.KubeTokenFile == "" && (flags.KubeUserConfig != "" || service.KubernetesAuth == nil) {
		return publisherCLIError("kubernetes requires --kube-token-file or both --kube-user-config and --kube-user")
	}
	source, err := kubeconfig.ResolveSource(kubeconfig.Source{ConfigFile: flags.KubeUserConfig, ExistingUser: flags.KubeUser, TokenFile: flags.KubeTokenFile}, service.KubernetesAuth)
	if err != nil {
		return err
	}
	helper, err := os.Executable()
	if err != nil {
		return err
	}
	helper, err = filepath.EvalSymlinks(helper)
	if err != nil {
		return err
	}
	owner := kubeconfig.Owner{ControlURL: session.authenticated.ServerEndpoint, TeamID: service.TeamId, SourceID: sourceID, ServiceID: service.Id}
	server := profile.URL
	if listen != "" {
		server = "https://" + listen
	}
	options := kubeconfig.Options{Owner: owner, ProjectLabel: projectLabel, Service: serviceLabel, Namespace: flags.Namespace, Server: server, TLSServerName: profile.Hostname, Helper: helper}
	credentials := kubeconfig.Profile{Owner: owner, StateDir: session.database.Root(), IdentityID: session.identity.Identity.Id, Source: source}
	if flags.childKube == nil || flags.Kubeconfig != "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		path := flags.Kubeconfig
		if path == "" {
			path = os.Getenv("KUBECONFIG")
		}
		plan, err := kubeconfig.PlanLocal(home, path)
		if err != nil {
			return err
		}
		prepared, err := kubeconfig.PrepareConnection(ctx, plan, options, credentials)
		if err != nil {
			return err
		}
		if flags.childKube == nil {
			setKubeProfile(profile, prepared)
			return nil
		}
		options.Namespace = prepared.Namespace
	}
	child := flags.childKube
	child.plan, err = kubeconfig.PlanSession(filepath.Join(credentials.StateDir, "kubernetes"), rand.Text())
	if err != nil {
		return err
	}
	child.result, err = kubeconfig.PrepareConnection(ctx, child.plan, options, credentials)
	if err != nil {
		return err
	}
	setKubeProfile(profile, child.result)
	return nil
}

func setKubeProfile(profile *Profile, prepared kubeconfig.Result) {
	profile.Kubeconfig, profile.Namespace = &prepared, prepared.Namespace
	profile.Command = []string{"kubectl", "--kubeconfig", prepared.File, "--context", prepared.Context, "get", "namespaces"}
}
