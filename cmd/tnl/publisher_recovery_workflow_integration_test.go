package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	clientcontrol "github.com/madebyentropy/tnl/internal/client/control"
	"github.com/madebyentropy/tnl/internal/connector"
	connectorstream "github.com/madebyentropy/tnl/internal/connector/stream"
)

func TestIntegrationCLIPairedPublisherCertificateRecovery(t *testing.T) {
	if !cliWorkflowInChild(t) {
		return
	}
	f := newCLIWorkflow(t)
	ctx := t.Context()
	person := f.state(t, "person")
	f.loginPerson(t, person)
	session, err := openTeamSession(ctx, remoteFlags{ServerURL: f.url, StateDir: person}, "publisher recovery", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	team, control := session.Identity().PersonalTeamId, session.Authenticated().Control
	root := t.TempDir()
	for _, args := range [][]string{{"init", "--quiet", root}, {"-C", root, "remote", "add", "origin", "https://example.test/cli/recovery.git"}} {
		if output, err := exec.CommandContext(ctx, "git", args...).CombinedOutput(); err != nil {
			t.Fatalf("fixture Git setup: %v %s", err, output)
		}
	}
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "private api")
	}))
	defer target.Close()
	config := filepath.Join(root, "tnl.json")
	writeProject := func(name string, siblings ...string) {
		t.Helper()
		ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: target.Certificate().Raw})
		binding := map[string]any{
			"http":   map[string]any{"address": target.URL, "tls": map[string]any{"hostname": "example.com", "ca": string(ca)}},
			"access": "team",
		}
		services := map[string]any{"api": binding}
		for _, sibling := range siblings {
			services[sibling] = binding
		}
		data, err := json.Marshal(map[string]any{"version": 1, "tnl": map[string]any{
			"server": f.url, "team": team, "environments": map[string]any{name: map[string]any{
				"via": "office", "services": services,
			}},
		}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(config, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeProject("production")
	host := f.pairHost(t, person, "office")
	args := append(serveHostArgs(host), "--certificates", filepath.Join(t.TempDir(), "certificates"))
	applied := pushWorkflowEnvironment(t, config, person, "production")
	service, err := control.GetService(ctx, *applied.Services[0].ServiceId)
	if err != nil || service.Endpoint == nil {
		t.Fatal("missing service endpoint", err)
	}
	inspect, err := pgx.Connect(ctx, f.databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer inspect.Close(ctx)
	// interrupt the first issuer after saving its CSR. renaming the environment
	// while it is waiting must not replace the assignment, run or process.
	f.certificateWorkPaused.Store(true)
	work, stop := context.WithCancel(ctx)
	_, stopped := f.command(t, work, stop, args)
	var pending, runID, first string
	workflowWait(t, 20*time.Second, func() bool {
		return inspect.QueryRow(ctx, `SELECT o.id,r.id,r.publisher_identity_id FROM control.acme_orders o
			JOIN control.service_runs r ON r.id=o.service_run_id WHERE r.service_id=$1 AND r.closed_at IS NULL`,
			service.Id).Scan(&pending, &runID, &first) == nil
	})
	before, err := control.GetDeployment(ctx, team, applied.ProjectKey, "production")
	if err != nil {
		t.Fatal(err)
	}
	cliCall(t, ctx, []string{"--config", config, "environment", "rename", "production", "live", "--state-dir", person})
	live, err := control.GetProjectConfiguration(ctx, team, applied.ProjectKey, "live")
	if err != nil || live.AssignmentId == nil || *live.AssignmentId != *applied.AssignmentId || live.Revision <= applied.Revision {
		t.Fatal("rename changed assignment or lost project revision", err)
	}
	after, err := control.GetDeployment(ctx, team, live.ProjectKey, before.Id)
	if err != nil || after.Revision != before.Revision || after.Id != before.Id {
		t.Fatal("rename replaced the serving revision", err)
	}
	writeProject("live")
	status := cliCall(t, ctx, []string{"--config", config, "status", "--env", "live", "--server-only", "--state-dir", person})
	if !strings.Contains(string(status), "live") {
		t.Fatal("status retained the old selector")
	}
	var current string
	if err := inspect.QueryRow(ctx, `SELECT id FROM control.service_runs WHERE publisher_identity_id=$1 AND closed_at IS NULL`, first).Scan(&current); err != nil || current != runID {
		t.Fatal("rename replaced the issuer", err)
	}
	stop()
	<-stopped
	var reason string
	if err := inspect.QueryRow(ctx, `SELECT last_error FROM control.acme_orders WHERE id=$1 AND state='canceled'`, pending).Scan(&reason); err != nil || reason != "no authorized certificate consumer" {
		t.Fatal("pending order outlived its last consumer", err, reason)
	}
	f.certificateWorkPaused.Store(false)
	writeProject("live", "web")
	live = pushWorkflowEnvironment(t, config, person, "live")
	if len(live.Services) != 2 || live.Services[1].Service != "web" || live.Services[1].ServiceId == nil {
		t.Fatal("missing sibling")
	}
	sibling, err := control.GetService(ctx, *live.Services[1].ServiceId)
	if err != nil || sibling.Endpoint == nil || sibling.Endpoint.Hostname != "web."+strings.TrimPrefix(service.Endpoint.Hostname, "api.") ||
		!strings.HasPrefix(service.Endpoint.Hostname, "api.production.recovery.") {
		t.Fatal("sibling did not inherit the saved namespace after a selector rename", err)
	}
	seen := map[string]bool{first: true}
	var certificate []byte
	var installed string
	for attempt := range 3 {
		work, stop := context.WithCancel(ctx)
		ready, stopped := f.command(t, work, stop, args)
		select {
		case <-ready:
		case <-time.After(30 * time.Second):
			t.Fatal("replacement did not become ready")
		}
		var publisher, issuance string
		if err := inspect.QueryRow(ctx, `SELECT publisher_identity_id,certificate_issuance_id FROM control.service_runs
			WHERE service_id=$1 AND closed_at IS NULL`, service.Id).Scan(&publisher, &issuance); err != nil || seen[publisher] {
			t.Fatal("replacement reused a process identity", err)
		}
		seen[publisher] = true
		if attempt == 0 {
			installed = issuance
		}
		var siblingIssuance string
		if err := inspect.QueryRow(ctx, `SELECT certificate_issuance_id FROM control.service_runs
			WHERE service_id=$1 AND publisher_identity_id=$2 AND closed_at IS NULL`, sibling.Id, publisher).Scan(&siblingIssuance); err != nil || siblingIssuance != installed {
			t.Fatal("sibling did not install the same certificate", err)
		}
		var orders int
		if err := inspect.QueryRow(ctx, `SELECT count(*) FROM control.acme_orders o JOIN control.service_runs r
			ON r.id=o.service_run_id WHERE r.service_id IN ($1,$2)`, service.Id, sibling.Id).Scan(&orders); err != nil || orders != 2 || issuance != installed || issuance == pending {
			t.Fatal("expected one replacement order and reuse after restart", err, orders)
		}
		var address string
		connect := func(name, id string) (context.CancelFunc, <-chan struct{}) {
			t.Helper()
			visitor, cancel := context.WithCancel(ctx)
			ready, joined := f.command(t, visitor, cancel, []string{"--config", config, "connect", name, "--env", "live", "--state-dir", person}, connectorstream.ErrServiceConnection, clientcontrol.ErrNotFound)
			select {
			case <-ready:
				address, err = session.Store().ServiceListenAddress(ctx, session.Identity().Identity.Id, id, "http", "")
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(25 * time.Second):
				t.Fatal("connector did not become ready")
			}
			return cancel, joined
		}
		visit := func(client *http.Client) []byte {
			t.Helper()
			var leaf []byte
			workflowWait(t, 10*time.Second, func() bool {
				response, err := client.Get("https://" + address + "/replacement")
				if err != nil {
					return false
				}
				defer response.Body.Close()
				body, _ := io.ReadAll(response.Body)
				if response.StatusCode != 200 || string(body) != "private api" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
					return false
				}
				leaf = bytes.Clone(response.TLS.PeerCertificates[0].Raw)
				return true
			})
			return leaf
		}
		cancel, joined := connect("api", service.Id)
		client := workflowNativeHTTPClient(t, f, service.Endpoint.Hostname)
		leaf := visit(client)
		if attempt == 0 {
			certificate = leaf
			// check both bindings while the API's normal connector holds its port.
			raw := cliCall(t, ctx, []string{"--config", config, "verify", "--env", "live", "--state-dir", person, "--output=json"})
			var report struct {
				Environment string         `json:"environment"`
				Services    []verification `json:"services"`
			}
			if err := json.Unmarshal(raw, &report); err != nil || report.Environment != "live" || len(report.Services) != 2 ||
				report.Services[0] != (verification{Service: "api", Protocol: "http", Hostname: service.Endpoint.Hostname, VisitorTLS: true}) ||
				report.Services[1] != (verification{Service: "web", Protocol: "http", Hostname: sibling.Endpoint.Hostname, VisitorTLS: true}) {
				t.Fatal("environment verification did not check both siblings", string(raw), err)
			}
		} else if !bytes.Equal(leaf, certificate) {
			t.Fatal("process replacement changed the certificate")
		}
		if attempt == 2 {
			cancel()
			<-joined
			apiAddress := address
			cancel, joined = connect("web", sibling.Id)
			if address == apiAddress {
				t.Fatal("sibling took over the API's reserved connector port")
			}
			if !bytes.Equal(visit(workflowNativeHTTPClient(t, f, sibling.Endpoint.Hostname)), certificate) {
				t.Fatal("sibling served a different certificate")
			}
			cancel()
			<-joined
			cliCall(t, ctx, []string{"--config", config, "environment", "namespace", "rename", "live", "new-dns", "--expected-revision", strconv.FormatInt(live.Revision, 10), "--request-id", "dns-move", "--state-dir", person})
			project, err := loadProjectConfiguration(ctx, cli{ConfigPath: config, Connect: connectCommand{Start: connectStartCommand{Deployment: "live"}}}, person)
			if err != nil {
				t.Fatal(err)
			}
			selected, err := connector.Select(ctx, control, project.Project, "api", team)
			if err != nil || selected.Id != service.Id || selected.Endpoint == nil || selected.Endpoint.Hostname == service.Endpoint.Hostname || selected.Endpoint.Port != service.Endpoint.Port {
				t.Fatal("namespace change lost the binding or port", err)
			}
			device, err := session.Store().EnsureEnrolledVisitorDevice(ctx, session.Identity().Identity.Id, control.EnrollVisitorDevice)
			if err != nil {
				t.Fatal(err)
			}
			workflowWait(t, 25*time.Second, func() bool {
				run, err := control.SelectServiceRun(ctx, service.Id, device.ID)
				return err == nil && run.Endpoint != nil && run.Endpoint.Hostname == selected.Endpoint.Hostname
			})
			_, joined = connect("api", service.Id)
			if address != apiAddress {
				t.Fatal("namespace change moved the API's connector")
			}
			visit(workflowNativeHTTPClient(t, f, selected.Endpoint.Hostname))
			if response, err := client.Get("https://" + address + "/old-name"); err == nil {
				_ = response.Body.Close()
				t.Fatal("old hostname authenticated the new namespace")
			}
		}
		stop()
		<-stopped
		select {
		case <-joined:
		case <-time.After(10 * time.Second):
			t.Fatal("connector survived the end of its only publisher")
		}
		if conn, err := net.DialTimeout("tcp", address, time.Second); err == nil {
			_ = conn.Close()
			t.Fatal("old listener survived replacement")
		}
	}
	if f.deploymentEnrollmentRequests.Load() != 0 {
		t.Fatal("publisher depended on enrollment")
	}
	if err := host.Unpair(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := control.IntegrationByName(ctx, team, "office"); err != nil {
		t.Fatal("unpair removed the team integration", err)
	}
	if err := run(ctx, args, io.Discard, io.Discard); err == nil {
		t.Fatal("unpaired host restarted")
	}
}
