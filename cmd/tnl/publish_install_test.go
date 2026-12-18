package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	clientproject "github.com/madebyentropy/tnl/internal/client/project"
	"github.com/madebyentropy/tnl/internal/config"
	"github.com/madebyentropy/tnl/internal/failure"
	installedjobs "github.com/madebyentropy/tnl/internal/installed"
	"github.com/madebyentropy/tnl/internal/publisher/setup"
)

func TestSystemInstallLoadsConfiguredTargetBeforeSetup(t *testing.T) {
	root := t.TempDir()
	configuration := filepath.Join(root, "tnl.json")
	if err := os.WriteFile(configuration, []byte(`{"version":1,"tnl":{"environments":{"local":{"services":{"opencode":{"http":{"app":true},"public":true}}}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var output, diagnostics bytes.Buffer
	err := run(t.Context(), []string{"--no-telemetry", "--config", configuration, "publish", "opencode", "--name", "opencode", "--install", "--system", "--state-dir", filepath.Join(root, "state")}, &output, &diagnostics)
	if reason, ok := failure.ReasonOf(err); !ok || reason != failure.InstalledTargetMissing {
		t.Fatal("system installation skipped configured target selection", err)
	}
	if output.Len() != 0 || diagnostics.Len() != 0 {
		t.Fatal("invalid configured target reached authentication or installation")
	}
}

func TestPrivateInstallationResultPreservesOnlyAnOwnedFailure(t *testing.T) {
	var output bytes.Buffer
	err := runPublicationRegister(t.Context(), serviceRegisterCommand{PrivateResult: true}, strings.NewReader(`{"job":{"access_token":"human-secret"}}`), &output,
		installedjobs.ExecutorFunc(func(context.Context, installedjobs.Command) error {
			t.Fatal("invalid private payload reached the supervisor")
			return nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	var result setup.RegistrationResult
	if json.Unmarshal(output.Bytes(), &result) != nil || result.Reason != failure.InvalidTunnelFlags || result.Output != "" || bytes.Contains(output.Bytes(), []byte("human-secret")) {
		t.Fatal("private installer exposed raw input or lost its failure reason")
	}
}

func TestConfiguredInstallUsesOnlySelectedStableService(t *testing.T) {
	server, hostname := "https://control.example", "orders.example"
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	target := config.Target("https://" + listener.Addr().String())
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	project := projectConfiguration{Project: clientproject.Project{Root: root, Worktree: namedTestWorktree(root, "shop"), Config: config.TNL{
		Server: &server, Team: new("studio"), Services: config.Services{
			"orders": {Public: new(true), Hostname: &hostname, Target: &config.ServiceTarget{Type: "address", Address: &target, TLS: &config.TargetTLS{}}, HTTP: &config.HTTPService{Readiness: &config.Readiness{Path: "/health"}}},
			"api":    {Target: &config.ServiceTarget{Type: "app"}},
		},
	}}}
	renamed := publishCommand{Target: "orders", backgroundPublishFlags: backgroundPublishFlags{ServiceName: "different"}}
	if err := project.applyInstalledService(&renamed); err == nil {
		t.Fatal("configured service name could be hidden behind a different CLI name")
	}
	if err := project.applyInstalledService(&publishCommand{Target: "api"}); err == nil {
		t.Fatal("app-reported target was silently installed without a stable address")
	} else if reason, ok := failure.Of(err); !ok || reason.Reason() != failure.InstalledTargetMissing {
		t.Fatalf("app-reported target has no fixed-target diagnostic: %v", err)
	}
	flags := publishCommand{Target: "orders", remoteFlags: remoteFlags{StateDir: filepath.Join(root, "client")},
		backgroundPublishFlags: backgroundPublishFlags{Install: true, SystemStateDir: filepath.Join(root, "installed")}}
	if err := project.applyInstalledService(&flags); err != nil {
		t.Fatal(err)
	}
	if flags.Service != "orders" || flags.ServiceName != "orders" || flags.ServerURL != server || flags.selectedTeam != "studio" ||
		flags.Target != string(target) || flags.Protocol != "http" || flags.projectRoot != root || flags.publicationReadinessPath() != "/health" {
		t.Fatal("lost selected service, team, address or readiness path")
	}
	err = runPublicationInstall(t.Context(), flags, io.Discard, io.Discard)
	if reason, ok := failure.ReasonOf(err); !ok || reason != failure.TargetUnavailable {
		t.Fatalf("configured install skipped target preflight: %v", err)
	}
	project.Config.Services["orders"].Target.TLS.CA = new("not a CA certificate")
	err = runPublicationInstall(t.Context(), flags, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "target.tls.ca") {
		t.Fatal("invalid configured trust reached target preflight", err)
	}
	for _, path := range []string{flags.StateDir, flags.SystemStateDir} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("preflight mutated state at %s: %v", path, err)
		}
	}
}
