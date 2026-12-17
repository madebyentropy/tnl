package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/testutil"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

var kubeVisitorHostname = flag.String("tnl-kube-visitor-hostname", "", "expected visitor TLS hostname for the CLI client-go subprocess")

// run as the connector's child, using the same default loading rules as kubectl.
func TestKubernetesVisitorProcess(t *testing.T) {
	if *kubeVisitorHostname == "" {
		t.Skip("only run as a Kubernetes workflow child")
	}
	testutil.RequireTestTier(t, testutil.TestTierIntegration)
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	config, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	selected := config.Contexts[config.CurrentContext]
	if len(config.Contexts) != 1 || selected == nil || selected.Namespace != "orders" || !strings.HasPrefix(config.CurrentContext, "tnl:") {
		t.Fatal("child did not select its private context")
	}
	clientConfig, err := clientcmd.NewDefaultClientConfig(*config, &clientcmd.ConfigOverrides{}).ClientConfig()
	if err != nil || !strings.HasPrefix(clientConfig.Host, "https://127.0.0.1:") || clientConfig.ServerName != *kubeVisitorHostname || clientConfig.Insecure {
		t.Fatal("client did not use the loopback listener with verified service TLS", err)
	}
	client, err := rest.HTTPClientFor(clientConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	request, err := http.NewRequestWithContext(t.Context(), "GET", clientConfig.Host+"/api/v1/namespaces/orders/pods", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != 200 || string(body) != `{"kind":"PodList","items":[]}` {
		t.Fatal("cluster request failed", response.StatusCode, err)
	}
	fmt.Println(os.Getenv("KUBECONFIG"))
}

func TestIntegrationCLIConnectKubernetesChild(t *testing.T) {
	if !cliWorkflowInChild(t) {
		return
	}
	f := newCLIWorkflow(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	person, root := f.state(t, "visitor"), t.TempDir()
	f.loginPerson(t, person)
	session, err := openTeamSession(ctx, remoteFlags{ServerURL: f.url, StateDir: person}, "Kubernetes workflow", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	for _, args := range [][]string{{"init", "--quiet", root}, {"-C", root, "remote", "add", "origin", "https://example.test/cli/checkout.git"}} {
		if err := exec.CommandContext(ctx, "git", args...).Run(); err != nil {
			t.Fatal(err)
		}
	}
	cluster := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer cluster-fixture" || r.URL.Path != "/api/v1/namespaces/orders/pods" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, `{"kind":"PodList","items":[]}`)
	}))
	defer cluster.Close()
	host := f.pairHost(t, person, "office")
	path := filepath.Join(root, "tnl.json")
	targetCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cluster.Certificate().Raw})
	data, err := json.Marshal(map[string]any{"version": 1, "tnl": map[string]any{
		"server": f.url, "team": session.Identity().PersonalTeamId, "environments": map[string]any{
			"production": map[string]any{"via": "office", "services": map[string]any{
				"cluster": map[string]any{"kubernetes": map[string]any{"address": cluster.URL, "tls": map[string]any{"hostname": "example.com", "ca": string(targetCA)}}},
			}},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	applied := pushWorkflowEnvironment(t, path, person, "production")
	service, err := session.Authenticated().Control.GetService(ctx, *applied.Services[0].ServiceId)
	if err != nil || service.Endpoint == nil {
		t.Fatal("missing cluster service", err)
	}
	ready, joined := f.command(t, ctx, cancel, serveHostArgs(host))
	select {
	case <-ready:
	case <-joined:
		t.Fatal("publisher ended before readiness")
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	write := func(name, contents string) string {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	const original = "apiVersion: v1\nkind: Config\ncurrent-context: unrelated\n"
	global := write("config", original)
	ca := write("ca.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.issuer.Raw})))
	token := write("token", "cluster-fixture")
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	run := func(t *testing.T, child ...string) string {
		t.Helper()
		args := []string{"connect", "cluster", "--env", "production", "--namespace", "orders",
			"--kube-token-file", token, "--state-dir", person, "--"}
		command := exec.CommandContext(ctx, workflowExecutable(t), append(args, child...)...)
		command.Dir = root
		command.Env = append(command.Environ(), "KUBECONFIG="+global, "SSL_CERT_FILE="+ca, "GODEBUG=x509usefallbackroots=0", "QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING=true")
		var diagnostics strings.Builder
		command.Stderr = &diagnostics
		out, err := command.Output()
		if err != nil {
			t.Fatalf("%s child: %v %s %s", child[0], err, out, diagnostics.String())
		}
		return string(out)
	}
	out := run(t, executable, "-test.run=^TestKubernetesVisitorProcess$", "-tnl-test-tier=integration", "-tnl-kube-visitor-hostname="+service.Endpoint.Hostname)
	private, _, _ := strings.Cut(out, "\n")
	if !filepath.IsAbs(private) || private == global {
		t.Fatal("child did not receive a separate kubeconfig", private)
	}
	for _, name := range []string{private, private + ".tnl-lock"} {
		if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("child configuration outlived its owner", err)
		}
	}
	t.Run("kubectl", func(t *testing.T) {
		if _, err := exec.LookPath("kubectl"); err != nil {
			t.Skip("kubectl is not installed")
		}
		// --raw exercises the real client and exec credential without requiring
		// the cluster fixture to implement Kubernetes API discovery.
		out := run(t, "kubectl", "get", "--raw=/api/v1/namespaces/orders/pods")
		if strings.TrimSpace(out) != `{"kind":"PodList","items":[]}` {
			t.Fatalf("kubectl output: %q", out)
		}
	})
	if data, err := os.ReadFile(global); err != nil || string(data) != original {
		t.Fatal("foreground child modified the global kubeconfig", err)
	}
	cancel()
	<-joined
}
