package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	clientcontrol "github.com/madebyentropy/tnl/internal/client/control"
	clientstate "github.com/madebyentropy/tnl/internal/client/state"
	connectorstream "github.com/madebyentropy/tnl/internal/connector/stream"
	"github.com/madebyentropy/tnl/internal/failure"
	"github.com/madebyentropy/tnl/internal/transport/tunnel"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
	"github.com/madebyentropy/tnl/pkg/protocol/tunnelv1"
)

var (
	deploymentDatabaseAddress  = flag.String("tnl-test-postgres-address", "", "disposable verified TLS database target")
	deploymentDatabaseCA       = flag.String("tnl-test-postgres-ca-file", "", "disposable database CA")
	deploymentDatabaseHostname = flag.String("tnl-test-postgres-tls-hostname", "", "disposable database certificate hostname")
	_                          = flag.String("tnl-test-postgres-client-container", "", "disposable database container owned by the Task")
)

func TestDeploymentDatabaseWorkflow(t *testing.T) {
	if !cliWorkflowInChild(t) {
		return
	}
	if *deploymentDatabaseAddress == "" || *deploymentDatabaseCA == "" || *deploymentDatabaseHostname == "" {
		t.Fatal("run task go:test:integration:deployment-database for the isolated TLS target")
	}
	if _, err := exec.LookPath("psql"); err != nil {
		t.Fatal("deployment database workflow needs psql 16 or newer on PATH", err)
	}
	ca, err := os.ReadFile(*deploymentDatabaseCA)
	if err != nil {
		t.Fatal(err)
	}
	f := newCLIWorkflow(t, ca)
	person := f.state(t, "database-manager")
	f.loginPerson(t, person)
	session, err := openTeamSession(t.Context(), remoteFlags{ServerURL: f.url, StateDir: person}, "deployment database workflow", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	team, control := session.Identity().PersonalTeamId, session.Authenticated().Control
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/accounts-health" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_, _ = io.WriteString(w, "walkthrough app\n")
	}))
	t.Cleanup(app.Close)
	hostArgs := serveHostArgs(f.pairHost(t, person, "office"))
	approveWorkflowIntegration(t, f.database, team, session.Identity().Identity.Id, "aws-sibling")
	project := deploymentDatabaseProject(t, f.url, team, app.URL)
	push := func(env string) controlv1.AppliedProjectConfiguration {
		t.Helper()
		var saved controlv1.AppliedProjectConfiguration
		if err := json.Unmarshal(cliCall(t, t.Context(), []string{"--config", filepath.Join(project, "tnl.json"), "push", env, "--state-dir", person, "--output=json"}), &saved); err != nil {
			t.Fatal(err)
		}
		return saved
	}
	applied := push("local")
	remote := []string{"--server", f.url, "--team", team, "--project-key", applied.ProjectKey, "--state-dir", person}
	create := func(name string) controlv1.Deployment {
		t.Helper()
		push(name)
		args := append([]string{"--no-config", "environment", "show", name, "--output", "json"}, remote...)
		var value controlv1.Deployment
		if err := json.Unmarshal(cliCall(t, t.Context(), args), &value); err != nil {
			t.Fatal(err)
		}
		target := value.Targets["orders"]
		if target.Address == nil || target.Tls == nil || target.Tls.Hostname == nil || *target.Tls.Hostname != *deploymentDatabaseHostname {
			t.Fatal("database deployment lost its verified TLS target")
		}
		return value
	}
	staging, sibling := create("staging"), create("sibling")
	orders := staging.Services["orders"]
	if staging.Id == sibling.Id || orders.Id == sibling.Services["orders"].Id {
		t.Fatal("same logical service reused another deployment's identity")
	}
	publishCtx, stopPublisher := context.WithCancel(t.Context())
	_, publisherJoined := f.command(t, publishCtx, stopPublisher, hostArgs)
	var publisher string
	workflowWait(t, 25*time.Second, func() bool {
		saved, err := control.GetProjectConfiguration(t.Context(), team, applied.ProjectKey, "staging")
		if err != nil || saved.Publishers == nil || len(*saved.Publishers) != 1 {
			return false
		}
		p := (*saved.Publishers)[0]
		if p.State != "ready" || p.Service != "orders" || p.Publisher == nil {
			return false
		}
		publisher = *p.Publisher
		return true
	})
	device, err := session.Store().EnsureEnrolledVisitorDevice(t.Context(), session.Identity().Identity.Id, control.EnrollVisitorDevice)
	if err != nil {
		t.Fatal(err)
	}
	for _, service := range []string{sibling.Services["admin"].Id, sibling.Services["orders"].Id} {
		if _, err := control.SelectPublisherRun(t.Context(), service, device.ID, publisher); err == nil {
			t.Fatal("publisher acquired an unapproved or sibling service run", err)
		}
	}
	workflowWait(t, 25*time.Second, func() bool {
		_, err := control.SelectServiceRun(t.Context(), orders.Id, device.ID)
		return err == nil
	})
	verify := []string{"--config", filepath.Join(project, "tnl.json"), "verify", "orders", "--state-dir", person, "--env", "staging", "--publisher", publisher}
	report := string(cliCall(t, t.Context(), verify))
	if !strings.Contains(report, "Visitor TLS") || !strings.Contains(report, "verified") || !strings.Contains(report, orders.Endpoint.Hostname) {
		t.Fatal("missing visitor TLS evidence", report)
	}
	var unavailable bytes.Buffer
	verify[len(verify)-1] = "p-abcdefghijkl"
	err = run(t.Context(), append(verify, "--output=json"), &unavailable, io.Discard)
	var failed struct {
		Services []verification `json:"services"`
	}
	if err == nil || json.Unmarshal(unavailable.Bytes(), &failed) != nil || len(failed.Services) != 1 ||
		failed.Services[0].VisitorTLS || failed.Services[0].Reason == "" || failed.Services[0].Service != "orders" {
		t.Fatal("missing publisher pin fell back to a live replica or lost the failed check", err, unavailable.String())
	}
	testDeploymentDatabaseClient(t, f, project, person, session.Store(), session.Identity().Identity.Id, device.ID, orders.Id, func(t *testing.T, query func(*testing.T)) {
		testCLIWalkthrough(t, f, project, app, session, query)
	})
	listener := workflowListen(t)
	address := listener.Addr().String()
	_ = listener.Close()
	connectCtx, stopConnector := context.WithCancel(t.Context())
	connectorReady, connectorJoined := f.commandWithStop(t, connectCtx, stopConnector, []string{"--no-config", "connect", orders.Id, "--publisher", publisher, "--server", f.url, "--team", team, "--state-dir", person, "--listen", address}, deploymentDatabaseConnectorStop)
	select {
	case <-connectorReady:
	case <-connectorJoined:
		t.Fatal("database connector ended before readiness")
	case <-time.After(25 * time.Second):
		t.Fatal("database connector did not become ready")
	}
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	// visitor and target TLS have separate certificates; database authentication
	// must not bind the visitor certificate to the target's TLS channel.
	config, err := pgx.ParseConfig("postgres://tnl_client:testpass@127.0.0.1/tnl_fixture?sslmode=require&channel_binding=disable")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(f.issuer)
	config.Host, config.Port = host, uint16(port)
	config.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: orders.Endpoint.Hostname}
	config.Fallbacks = nil
	var database *pgx.Conn
	lastConnectError := ""
	workflowWait(t, 25*time.Second, func() bool {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		database, err = pgx.ConnectConfig(ctx, config)
		if err != nil && err.Error() != lastConnectError {
			t.Logf("disposable database connect: %v", err)
			lastConnectError = err.Error()
		}
		return err == nil
	})
	defer func() { _ = database.Close(context.Background()) }()
	var answer int
	var targetTLS bool
	if err := database.QueryRow(t.Context(), `SELECT 42, ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()`).Scan(&answer, &targetTLS); err != nil || answer != 42 || !targetTLS {
		t.Fatal("real database query or verified publisher-to-target TLS failed", answer, targetTLS, err)
	}
	cliCall(t, t.Context(), append([]string{"--no-config", "environment", "remove", staging.Id}, remote...))
	workflowWait(t, 20*time.Second, func() bool {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		_, err := database.Exec(ctx, "SELECT 1")
		return err != nil
	})
	if _, err := control.SelectServiceRun(t.Context(), orders.Id, device.ID); !errors.Is(err, clientcontrol.ErrNotFound) {
		t.Fatal("revoked publisher retained a selectable database run", err)
	}
	page, err := control.GetProjectConfiguration(t.Context(), team, applied.ProjectKey, "sibling")
	if err != nil || page.Via == nil || *page.Via != "aws-sibling" || page.Publishers == nil || len(*page.Publishers) != 2 {
		t.Fatal("staging setup or revocation changed sibling publisher authority", err)
	}
	for _, p := range *page.Publishers {
		if p.Publisher != nil {
			t.Fatal("unexpected sibling publisher", p.Service)
		}
	}
	stopConnector()
	stopPublisher()
	for _, joined := range []<-chan struct{}{connectorJoined, publisherJoined} {
		select {
		case <-joined:
		case <-time.After(15 * time.Second):
			t.Fatal("database workflow owner did not join")
		}
	}
}

func deploymentDatabaseProject(t *testing.T, server, team, appURL string) string {
	t.Helper()
	root := t.TempDir()
	for _, args := range [][]string{{"init", "--quiet"}, {"remote", "add", "origin", "https://example.test/database.git"}} {
		git := exec.CommandContext(t.Context(), "git", args...)
		git.Dir = root
		if output, err := git.CombinedOutput(); err != nil {
			t.Fatalf("Git fixture: %v %s", err, output)
		}
	}
	orders := map[string]any{"postgres": map[string]any{"address": *deploymentDatabaseAddress,
		"tls": map[string]any{"hostname": *deploymentDatabaseHostname, "ca": "system", "allow_classical": true}}}
	configuration, err := json.Marshal(map[string]any{"version": 1, "tnl": map[string]any{
		"server": server, "team": team,
		"environments": map[string]any{
			"local": map[string]any{"services": map[string]any{
				"accounts": map[string]any{"public": true, "access": "team", "http": map[string]any{"address": appURL, "readiness": map[string]string{"path": "/accounts-health"}}},
				"api":      map[string]any{"http": appURL, "public": true, "access": "team"},
			}},
			"staging": map[string]any{"via": "office", "services": map[string]any{"orders": orders}},
			"sibling": map[string]any{"via": "aws-sibling", "services": map[string]any{"orders": orders, "admin": orders}},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "tnl.json"), configuration, 0600); err != nil {
		t.Fatal(err)
	}
	return root
}

func testDeploymentDatabaseClient(t *testing.T, f *cliWorkflow, project, state string, store *clientstate.Store, identity, device, service string, walkthrough func(*testing.T, func(*testing.T))) {
	t.Helper()
	control, err := pgx.Connect(t.Context(), f.databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close(t.Context())
	ownerCounts := func(t *testing.T) (total, outstanding int) {
		t.Helper()
		err := control.QueryRow(t.Context(), `SELECT count(*), count(*) FILTER (WHERE pair.retired_at IS NULL OR EXISTS (
			SELECT 1 FROM control.connector_peer_pair_leg_claims claim WHERE claim.pair_id = pair.id))
			FROM control.connector_peer_pairs pair WHERE pair.service_id = $1 AND pair.subject_kind = 'human_device' AND pair.subject_id = $2`,
			service, device).Scan(&total, &outstanding)
		if err != nil {
			t.Fatal(err)
		}
		return total, outstanding
	}
	ca := filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.issuer.Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	binary := workflowExecutable(t)
	connect := func(ctx context.Context, args ...string) *exec.Cmd {
		command := exec.CommandContext(ctx, binary, append([]string{"connect", "orders", "--env", "staging"}, args...)...)
		command.Dir = project
		command.Env = append(slices.DeleteFunc(command.Environ(), func(entry string) bool {
			return strings.HasPrefix(entry, "PG") || strings.HasPrefix(entry, "TNL_")
		}), "TNL_STATE_DIR="+state, "TNL_NO_TELEMETRY=true",
			"SSL_CERT_FILE="+ca, "SSL_CERT_DIR="+filepath.Dir(ca), "LC_ALL=C", "PSQLRC="+os.DevNull,
			"PGDATABASE=tnl_fixture", "PGUSER=tnl_client", "PGPASSWORD=testpass", "PGCONNECT_TIMEOUT=10")
		// quic-go logs a warning for the inner session's virtual packet socket.
		command.Env = append(command.Env, "QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING=true")
		command.WaitDelay = 5 * time.Second
		return command
	}
	address := func(t *testing.T) string {
		t.Helper()
		port, found, err := store.ServicePort(t.Context(), identity, service)
		if err != nil || !found {
			t.Fatal("staging connector did not bind its service's loopback port", found, err)
		}
		return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	}
	rebind := func(t *testing.T) net.Listener {
		t.Helper()
		listener, err := net.Listen("tcp4", address(t))
		if err != nil {
			t.Fatal("connector returned before releasing the listener", err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		return listener
	}
	query := []string{"--client", "psql", "--", "-At", "-c", "select 1"}
	t.Run("single host", func(t *testing.T) {
		// the isolated Linux runner can map this fixture name with --add-host.
		// an unmapped machine must get the exact mapping before any selection.
		const alias = "127-orders.staging.database.developer.apps.integration.test"
		answers, _ := net.DefaultResolver.LookupHost(t.Context(), alias)
		before, _ := ownerCounts(t)
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		cmd := connect(ctx, append([]string{"--loopback-host"}, query...)...)
		output, err := cmd.CombinedOutput()
		if len(answers) == 0 {
			total, outstanding := ownerCounts(t)
			if err == nil || !bytes.Contains(output, []byte(alias)) || !bytes.Contains(output, []byte("127.0.0.1")) || total != before || outstanding != 0 {
				t.Fatalf("missing DNS should fail before activation with the local mapping: %v %s", err, output)
			}
			t.Log("rejected missing mapping before opening a connector")
			return
		}
		if err != nil || string(output) != "1\n" {
			t.Fatalf("single-host psql: %v %s", err, output)
		}
		cmd = connect(ctx, "--loopback-host", "--bg", "--output=json")
		raw, err := cmd.Output()
		var profile struct {
			JobID             string `json:"job_id"`
			ConnectorHostname string `json:"connector_hostname"`
			Port              int    `json:"port"`
		}
		if err != nil || json.Unmarshal(raw, &profile) != nil || profile.JobID == "" {
			t.Fatalf("background connector receipt: %v %s", err, raw)
		}
		defer cliCall(t, t.Context(), []string{"stop", profile.JobID, "--state-dir", state})
		if profile.ConnectorHostname != alias || address(t) != net.JoinHostPort("127.0.0.1", strconv.Itoa(profile.Port)) {
			t.Fatal("background connector changed the single-host settings", profile)
		}
		psql := exec.CommandContext(ctx, "psql", "-At", "-c", "select current_user")
		psql.Env = append(cmd.Env, "PGHOST="+alias, "PGPORT="+strconv.Itoa(profile.Port), "PGSSLMODE=verify-full", "PGSSLROOTCERT=system", "PGCHANNELBINDING=disable", "PGGSSENCMODE=disable")
		if out, err := psql.CombinedOutput(); err != nil || string(out) != "tnl_client\n" {
			t.Fatalf("single-host psql through background connector: %v %s", err, out)
		}
		t.Log("foreground and background psql verified the connector hostname")
	})
	missing := filepath.Join(project, "missing-client")
	for _, test := range []struct {
		name, input, stdout, stderr string
		args                        []string
		code                        int
	}{
		{name: "client cannot start", args: []string{"--", missing}, code: 1},
		{name: "query", args: query, stdout: "1\n"},
		{name: "explicit database", args: []string{"--client", "psql", "--", "-U", "tnl_client", "-d", "tnl_fixture", "-At", "-c", "select current_database()"}, stdout: "tnl_fixture\n"},
		{name: "plain psql", args: []string{"--", "psql", "-d", "tnl_fixture", "-At", "-c", "select current_user"}, stdout: "tnl_client\n"},
		{name: "SQL error", args: []string{"--client", "psql", "--", "-At", "-v", "ON_ERROR_STOP=1", "-f", "-"}, input: "select 'before error';\nselect 1 / 0;\n",
			stdout: "before error\n", stderr: "psql:<stdin>:2: ERROR:  division by zero\n", code: 3},
		{name: "busy port", args: query, code: 1},
	} {
		run := func(t *testing.T) {
			busy := test.name == "busy port"
			if busy {
				rebind(t) // keep the socket open for the whole failed attempt.
			}
			before, _ := ownerCounts(t)
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			command := connect(ctx, test.args...)
			if test.name == "plain psql" {
				command.Env = append(command.Env, "PGHOSTADDR=127.0.0.2", "PGPORT=1", "PGSSLMODE=disable", "PGSERVICE=unrelated")
			}
			var stdout, stderr bytes.Buffer
			command.Stdin, command.Stdout, command.Stderr = strings.NewReader(test.input), &stdout, &stderr
			err := command.Run()
			if ctx.Err() != nil || command.ProcessState == nil || command.ProcessState.ExitCode() != test.code || stdout.String() != test.stdout {
				t.Fatalf("connect exit=%v, stdout=%q, stderr=%q", err, stdout.String(), stderr.String())
			}
			if busy || test.name == "client cannot start" {
				if !strings.HasPrefix(stderr.String(), "Error: ") {
					t.Fatalf("expected a tnl diagnostic, got %q", stderr.String())
				}
			} else if stderr.String() != test.stderr {
				t.Fatalf("stderr = %q, want %q", stderr.String(), test.stderr)
			}
			t.Logf("exit=%d, stdout=%q, stderr=%q", test.code, stdout.String(), stderr.String())
			total, outstanding := ownerCounts(t)
			wantTotal := before
			if !busy {
				wantTotal++
			}
			if outstanding != 0 || total != wantTotal {
				t.Fatalf("connector owners before = %d, after = %d, still active = %d", before, total, outstanding)
			}
			if !busy {
				rebind(t)
			}
		}
		if test.name == "query" {
			t.Run("query", func(t *testing.T) { walkthrough(t, run) })
		} else {
			t.Run(test.name, run)
		}
	}
	t.Run("interrupt", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		command := connect(ctx, "--client", "psql", "--", "-At")
		command.Cancel = func() error { return command.Process.Signal(os.Interrupt) }
		read, input, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer read.Close()
		defer input.Close()
		output, write, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer output.Close()
		defer write.Close()
		deadline, _ := ctx.Deadline()
		if err := output.SetReadDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		var stderr bytes.Buffer
		command.Stdin, command.Stdout, command.Stderr = read, write, &stderr
		if err := command.Start(); err != nil {
			t.Fatal(err)
		}
		waited := false
		defer func() {
			if !waited {
				_ = input.Close()
				cancel()
				_ = command.Wait()
			}
		}()
		_ = read.Close()
		_ = write.Close()
		if _, err := io.WriteString(input, "select 1;\n"); err != nil {
			t.Fatal(err)
		}
		reader := bufio.NewReader(output)
		if line, err := reader.ReadString('\n'); err != nil || line != "1\n" {
			t.Fatalf("psql did not query staging before interruption: %q, %v", line, err)
		}
		if _, active := ownerCounts(t); active != 1 {
			t.Fatalf("live psql owns %d connector pairs, want 1", active)
		}
		// psql is still waiting for another command: stdin stays open until
		// after tnl has returned and the child's stdout has closed.
		if err := command.Process.Signal(os.Interrupt); err != nil {
			t.Fatal(err)
		}
		err = command.Wait()
		waited = true
		if err != nil || ctx.Err() != nil || stderr.Len() != 0 {
			t.Fatalf("connect interrupt: %v, context=%v, stderr=%q", err, ctx.Err(), stderr.String())
		}
		if _, active := ownerCounts(t); active != 0 {
			t.Fatalf("connect returned with %d active connector pairs", active)
		}
		rebind(t)
		if extra, err := reader.ReadByte(); err != io.EOF {
			t.Fatalf("client retained stdout or produced extra output: %q, %v", extra, err)
		}
		t.Log(`exit=0 after SIGINT, stdout="1\n", stderr=""`)
	})
}

// revocation can retire the run before selection or deny its established pair.
// accept only those leaves, never an independent joined cleanup failure.
func deploymentDatabaseConnectorStop(err error) bool {
	if err == nil {
		return true
	}
	if _, cleanup := err.(*connectorstream.CleanupError); cleanup {
		return false
	}
	if err == context.Canceled || err == clientcontrol.ErrNotFound || err == connectorstream.ErrServiceConnection {
		return true
	}
	if denial, ok := err.(*tunnel.ProtocolError); ok {
		return denial != nil && denial.Code == tunnelv1.Unauthenticated
	}
	switch wrapped := err.(type) {
	case interface{ Unwrap() []error }:
		for _, child := range wrapped.Unwrap() {
			if !deploymentDatabaseConnectorStop(child) {
				return false
			}
		}
		return true
	case interface{ Unwrap() error }:
		return deploymentDatabaseConnectorStop(wrapped.Unwrap())
	}
	if problem, ok := err.(*clientcontrol.ProblemError); ok {
		return problem.Status == http.StatusForbidden && problem.Problem.Code == controlv1.Forbidden
	}
	return false
}

func TestDeploymentDatabaseConnectorStopPreservesFailures(t *testing.T) {
	denied := &clientcontrol.ProblemError{Status: http.StatusForbidden, Problem: controlv1.Problem{Code: controlv1.Forbidden}}
	revoked := failure.Wrap("authorize service connection", failure.ConnectAccessRequired,
		errors.Join(connectorstream.ErrServiceConnection, failure.Wrap("request control API", failure.ServerDenied, denied)))
	unrelated := errors.New("independent cleanup failure")
	for _, test := range []struct {
		name string
		err  error
		want bool
	}{
		{"revoked", revoked, true},
		{"cancelled", context.Canceled, true},
		{"missing run", clientcontrol.ErrNotFound, true},
		{"joined failure", errors.Join(revoked, unrelated), false},
		{"cancelled failure", errors.Join(context.Canceled, unrelated), false},
		{"cleanup denial", errors.Join(revoked, &connectorstream.CleanupError{Err: denied}), false},
		{"relay denial", &tunnel.ProtocolError{Code: tunnelv1.Unauthenticated}, true},
		{"relay cleanup denial", &connectorstream.CleanupError{Err: &tunnel.ProtocolError{Code: tunnelv1.Unauthenticated}}, false},
		{"relay denial with physical failure", errors.Join(&tunnel.ProtocolError{Code: tunnelv1.Unauthenticated}, unrelated), false},
		{"unavailable relay", &tunnel.ProtocolError{Code: tunnelv1.Unavailable}, false},
		{"different denial", &clientcontrol.ProblemError{Status: http.StatusUnauthorized, Problem: controlv1.Problem{Code: controlv1.Forbidden}}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := deploymentDatabaseConnectorStop(test.err); got != test.want {
				t.Fatalf("accepted stop=%t, want %t: %v", got, test.want, test.err)
			}
		})
	}
}
