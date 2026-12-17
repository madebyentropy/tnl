package connector_test

import (
	"context"
	"errors"
	"flag"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/client/project/workloadmanifest"
	"github.com/madebyentropy/tnl/internal/testutil"
	"github.com/madebyentropy/tnl/pkg/tnl"
)

var goEnvironmentChild = flag.Bool("tnl-go-environment-child", false, "run inside the Go workload fixture")

func TestIntegrationConnectionConnectorOwnerGo(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	runConnectionNativeOwnerStartup(t, "http", "go-pinned")
}

// use a fresh process for the fixture's trust roots, just like Node and Python.
func runGoEnvironmentChild(t *testing.T, directory, binary string, env []string) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestGoEnvironmentProcess$", "-tnl-test-tier=integration", "-tnl-go-environment-child", "-tnl-cli-binary="+binary)
	cmd.Dir, cmd.Env = directory, append(env, "TMPDIR="+directory)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Go workload: %v\n%s", err, out)
	}
	if files, err := filepath.Glob(filepath.Join(directory, "tnl-connections-*")); err != nil || len(files) != 0 {
		t.Fatal("application retained its private connection registry", err)
	}
}

func TestGoEnvironmentProcess(t *testing.T) {
	if !*goEnvironmentChild {
		t.Skip("only run as the Go workload fixture child")
	}
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	m, err := workloadmanifest.Read(".tnl/generated/workloads.json")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	acquisitions := 0
	options := tnl.EnvironmentOptions{
		Project: m.Team + "/" + m.ProjectKey, Binary: *connectionCLIBinary, Services: m.Services, Workload: "test",
		Assertion: func(context.Context) (string, error) {
			acquisitions++
			data, err := os.ReadFile("assertion")
			return string(data), err
		},
	}
	wrong, err := tnl.OpenEnvironment(ctx, "other", options)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrong.Connect(ctx, "api"); err == nil || acquisitions != 0 {
		t.Fatal("wrong environment reached workload acquisition")
	}
	if err := wrong.Close(); err != nil {
		t.Fatal(err)
	}
	selected, err := tnl.OpenEnvironment(ctx, "remote", options)
	if err != nil {
		t.Fatal(err)
	}
	defer selected.Close()
	if _, err := selected.Connect(ctx, "api", tnl.ConnectOptions{Publisher: "pub_wrong"}); err == nil || acquisitions != 0 {
		t.Fatal("invalid pin reached workload acquisition")
	}
	pin := tnl.ConnectOptions{Publisher: actionPublisher}
	first, err := selected.Connect(ctx, "api", pin)
	if err != nil {
		t.Fatal("pinned connection", err)
	}
	if first.TLS == nil || first.TLS.ServerName != "service.example.test" || first.TLS.InsecureSkipVerify || first.Host != "127.0.0.1" || first.Publisher != actionPublisher {
		t.Fatal("missing verified service settings")
	}
	if _, err := selected.Connect(ctx, "api", tnl.ConnectOptions{Publisher: "p-abcdefghijkm"}); err == nil {
		t.Fatal("a missing publisher reused the ready listener")
	}
	second, err := selected.Connect(ctx, "api", pin)
	if err != nil || second.Address() != first.Address() || second.TransportID != first.TransportID {
		t.Fatal("lost the ready publisher after a sibling failure", err)
	}
	transport := &http.Transport{TLSClientConfig: first.TLS, DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", first.Address())
	}}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, first.URL, strings.NewReader("streamed-body"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer application-only")
	response, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(response.Body)
	if errors.Join(err, response.Body.Close()) != nil || response.StatusCode != http.StatusCreated || string(data) != "streamed-body" {
		t.Fatal("Go client did not receive the verified application response")
	}
	cancel()
	if err := selected.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := selected.Connect(t.Context(), "api", pin); !errors.Is(err, context.Canceled) {
		t.Fatal("closed environment accepted a connection", err)
	}
	listener, err := net.Listen("tcp4", first.Address())
	if err != nil {
		t.Fatal("environment returned before closing its listener", err)
	}
	listener.Close()
}
