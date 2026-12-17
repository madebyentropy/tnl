package daemon

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/ecs/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/jackc/pgx/v5"
	connectorstream "github.com/madebyentropy/tnl/internal/connector/stream"
	daemonconfig "github.com/madebyentropy/tnl/internal/daemon/config"
	"github.com/madebyentropy/tnl/internal/testutil"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

// this short-lived init container shares only the target's certificate and
// key with PostgreSQL. the CA signing key dies with the container.
func TestIntegrationAWSTargetCertificate(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierCustomerLab)
	ca := newTestCertificateAuthority(t)
	server := ca.issue(t, postgresLoadHostname)
	for name, data := range map[string][]byte{"ca.pem": ca.certificatePEM, "server.pem": server.certificatePEM, "server.key": server.privateKeyPEM} {
		mode := os.FileMode(0644)
		if name == "server.key" {
			mode = 0600
		}
		file, err := os.OpenFile("/database-fixture/"+name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			t.Fatal(err)
		}
		_, err = file.Write(data)
		if err = errors.Join(err, file.Close()); err != nil {
			t.Fatal(err)
		}
	}
}

var (
	labRun         = flag.String("tnl-lab-run", "", "unique customer lab stack suffix")
	labAccount     = flag.String("tnl-lab-account", "", "customer lab AWS account")
	labBucket      = flag.String("tnl-lab-bucket", "", "customer lab artifact bucket")
	labSamples     = flag.Int("tnl-lab-ecs-samples", 0, "measure this many ECS starts instead of the handoff suite")
	labActivations = flag.Int("tnl-lab-activation-samples", 0, "measure this many visitor-triggered starts instead of the handoff suite")
	labWarm        = flag.Bool("tnl-lab-warm", false, "check a fresh warm installation and a task definition update")
	labCPU         = flag.Int("tnl-lab-ecs-cpu", 256, "publisher task CPU units")
)

// the fixture runs as a single task in its own VPC. expose only the public
// control and relay listeners to the publisher stack. keep private
// control, test CA keys, administration and the visitor on this task.
func customerLab(t *testing.T) (*privateSeparatedFixture, string) {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	var host string
	for _, addr := range addrs {
		if p, err := netip.ParsePrefix(addr.String()); err == nil && netip.MustParsePrefix("10.84.0.0/24").Contains(p.Addr()) {
			host = p.Addr().String()
		}
	}
	if host == "" {
		t.Fatal("run the customer lab in the fixture VPC")
	}
	plan := func(owner *runtimeTopology, c daemonconfig.Config, ca *testCertificateAuthority) []relayProcessSettings {
		var relays []relayProcessSettings
		for i := range 2 {
			addr := net.JoinHostPort(host, strconv.Itoa(9444+i))
			tcp, err := net.Listen("tcp4", addr)
			if err != nil {
				t.Fatal(err)
			}
			owner.cleanupResource(t, func() { _ = tcp.Close() })
			udp, err := net.ListenPacket("udp4", addr)
			if err != nil {
				t.Fatal(err)
			}
			owner.cleanupResource(t, func() { _ = udp.Close() })
			relays = append(relays, planFixtureRelaySockets(t, owner, c, ca, "lab-"+strconv.Itoa(i), tcp, udp))
		}
		return relays
	}
	f := newServiceRuntimeFixturePlan(t, false, nil, true, nil, plan, func(c *daemonconfig.Config, _ *http.Transport, _ *testCertificateAuthority) {
		if *labSamples > 0 {
			c.VisitorConnectionLimit, c.RelayStreamCapacity, c.PublisherConnectionStreamLimit = 8192, 8192, 8192
		}
	})
	listener, err := net.Listen("tcp4", net.JoinHostPort(host, "443"))
	if err != nil {
		t.Fatal(err)
	}
	serveIntegrationControlProxy(t, f.owner, listener, f.controlConfig.ControlListen, serviceRuntimeTLS(t, f.certificateAuthority, f.controlConfig.ServerHostname()))
	return f, host
}

// the lab driver gets the public roots and team name from this single private
// object. no control or database credentials leave the test task.
func TestIntegrationAWSPostgres(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierCustomerLab)
	if !regexp.MustCompile(`^[a-z0-9]{6,12}$`).MatchString(*labRun) || !regexp.MustCompile(`^[0-9]{12}$`).MatchString(*labAccount) || *labBucket == "" {
		t.Fatal("supply the lab run, account and artifact bucket")
	}
	if *labActivations != 0 && (*labSamples != 0 || *labActivations < 2 || *labActivations > 12 || *labCPU != 256) {
		t.Fatal("use 2 to 12 visitor starts with the default task size and no capacity sweep")
	}
	ctx := t.Context()
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f, host := customerLab(t)
	web := newLabHTTP(t, f, host, 8443)
	password := rand.Text()
	if _, err = f.inspect.ExecContext(ctx, `CREATE ROLE lab_visitor LOGIN PASSWORD '`+password+`'`); err != nil {
		t.Fatal("create application role")
	}
	var team string
	if err = f.inspect.QueryRowContext(ctx, `SELECT display_name FROM control.teams WHERE id=$1`, f.identity.teamID).Scan(&team); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(map[string]string{"team": team, "address": host, "roots": string(f.certificateAuthority.certificatePEM) + string(f.visitorRootPEM)})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s3.NewFromConfig(cfg).PutObject(ctx, &s3.PutObjectInput{Bucket: labBucket, Key: aws.String("fixture/" + *labRun + ".json"), Body: bytes.NewReader(data), IfNoneMatch: aws.String("*")})
	if err != nil {
		t.Fatal(err)
	}
	t.Log("fixture ready for customer stack reports")
	name := "tnl-ecs-" + *labRun
	svc, httpServices := assignLabPostgres(t, f, cfg, name, net.JoinHostPort(host, "5432"), web)
	if *labWarm {
		checkLabWarmVisitors(t, f, svc, password, web, httpServices)
		return
	}
	if *labSamples > 0 || *labActivations > 0 {
		connect, open := labPostgresClient(t, f, svc, password, nil)
		visit := func() (*pgx.Conn, func()) {
			local, stop := connect("")
			return open(local), stop
		}
		measureLabECS(t, f, cfg, name, svc.Id, web, httpServices, visit)
		return
	}
	exerciseLabPostgres(t, f, cfg, svc, name, password, web, httpServices)
}

func labWait(t *testing.T, timeout time.Duration, description string, check func(context.Context) (bool, error)) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	for {
		ok, err := check(ctx)
		if err != nil {
			t.Fatalf("%s: %v", description, err)
		}
		if ok {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("timed out waiting for %s", description)
		case <-time.After(2 * time.Second):
		}
	}
}

func signalLabStack(t *testing.T, cfg aws.Config, phase string) {
	t.Helper()
	_, err := s3.NewFromConfig(cfg).PutObjectTagging(t.Context(), &s3.PutObjectTaggingInput{
		Bucket: labBucket, Key: aws.String("fixture/" + *labRun + ".json"), ExpectedBucketOwner: labAccount,
		Tagging: &s3types.Tagging{TagSet: []s3types.Tag{{Key: aws.String("stack"), Value: aws.String(phase)}}},
	})
	if err != nil {
		t.Fatal(err)
	}
}

func waitLabStack(t *testing.T, cfg aws.Config, phase string) {
	t.Helper()
	store := s3.NewFromConfig(cfg)
	timeout := 5 * time.Minute
	if phase == "ready" {
		// initial setup includes a task health check and, for cold starts,
		// stopping that task and deploying a new revision at zero.
		timeout = 10 * time.Minute
	}
	labWait(t, timeout, "customer stack "+phase, func(ctx context.Context) (bool, error) {
		out, err := store.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{
			Bucket: labBucket, Key: aws.String("fixture/" + *labRun + ".json"), ExpectedBucketOwner: labAccount,
		})
		if err != nil {
			return false, err
		}
		for _, tag := range out.TagSet {
			if aws.ToString(tag.Key) == "stack" && aws.ToString(tag.Value) == phase {
				return true, nil
			}
		}
		return false, nil
	})
}

func assignLabPostgres(t *testing.T, f *privateSeparatedFixture, cfg aws.Config, name, target string, web *labHTTP) (controlv1.Service, labHTTPServices) {
	t.Helper()
	ctx := t.Context()
	team := f.identity.teamID
	var ref string
	stack := "arn:aws:cloudformation:" + cfg.Region + ":" + *labAccount + ":stack/" + name + "/"
	labWait(t, 15*time.Minute, "signed installation "+name, func(ctx context.Context) (bool, error) {
		err := f.inspect.QueryRowContext(ctx, `SELECT id FROM control.integration_installations WHERE team_id=$1 AND requested_name=$2 AND starts_with(resource_id,$3) ORDER BY verified_at DESC LIMIT 1`, team, name, stack).Scan(&ref)
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return err == nil, err
	})
	review, err := f.identity.routes.GetIntegrationSetup(ctx, team, ref)
	if err != nil || !strings.HasPrefix(review.ResourceId, stack) || review.Spec.Name != name || review.Spec.Compute != "ecs" || review.Spec.AccountId != *labAccount || review.RuntimeRoleId == "" || review.ComputeResource == "" ||
		review.LauncherArn == nil || review.OnDemand == nil || *review.OnDemand != (*labSamples == 0 && !*labWarm) {
		t.Fatal("unexpected stack report", err)
	}
	// the driver finishes the stack and prepares the requested capacity
	// before approval. no setup task can serve an unapproved installation.
	waitLabStack(t, cfg, "ready")
	var desired int32
	if *labWarm {
		// exercise the real scalable target before approval. neither the
		// launcher nor visitor demand can raise the minimum for this test.
		waitLabService(t, cfg, name, 1)
		t.Log("fresh service reached its minimum before approval")
		desired = 2
		setLabCount(t, ecs.NewFromConfig(cfg), name, desired)
		waitLabService(t, cfg, name, desired)
		signalLabStack(t, cfg, "scaled")
		waitLabStack(t, cfg, "updated")
	}
	waitLabService(t, cfg, name, desired)
	person, err := f.identity.authority.IdentityContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	paired, err := f.database.ApproveIntegration(ctx, team, person.Identity.Id, ref, time.Now())
	if err != nil || !paired.Paired || !paired.CanUse {
		t.Fatal("approve stack", err)
	}
	t.Log("approved", review.ComputeResource)
	trust := postgresLoadMetadata(t)
	request := controlv1.ApplyProjectConfigurationRequest{
		TeamId: team, Source: &testProjectSource, Deployment: "ecs", Via: &name,
		ServiceDeclarations: controlv1.ProjectServiceDeclarations{"db": controlv1.Postgres},
		Configuration: controlv1.ProjectConfiguration{Settings: &controlv1.DeploymentSettings{}, Webhooks: map[string]controlv1.ProjectWebhook{},
			Services: map[string]controlv1.ProjectServiceConfiguration{"db": {
				Protocol: new(controlv1.Postgres), Target: target, Access: &controlv1.ProjectServiceAccess{Team: true},
				TargetTls: &controlv1.ProjectTargetTLS{Hostname: trust.TargetTls.Hostname, CaPem: trust.TargetTls.Pem}, TargetSecurity: trust.TargetSecurity,
			}}},
	}
	web.declare(&request)
	applied, err := f.identity.routes.ApplyProjectConfiguration(ctx, "lab", request)
	if err != nil || len(applied.Services) != 3 || applied.AssignmentId == nil {
		t.Fatal("assign database", err)
	}
	httpServices := web.services(t, f, applied)
	var database string
	for _, service := range applied.Services {
		if service.Service == "db" && service.ServiceId != nil {
			database = *service.ServiceId
		}
	}
	svc, err := f.identity.routes.GetService(ctx, database)
	if err != nil {
		t.Fatal(err)
	}
	var count int
	if err = f.inspect.QueryRowContext(ctx, `SELECT count(*) FROM control.publisher_activations`).Scan(&count); err != nil || count != 0 {
		t.Fatal("push or service read woke a publisher", err)
	}
	waitLabService(t, cfg, name, desired)
	return svc, httpServices
}

func checkLabWarmVisitors(t *testing.T, f *privateSeparatedFixture, svc controlv1.Service, password string, web *labHTTP, sites labHTTPServices) {
	t.Helper()
	labWait(t, 3*time.Minute, "two warm publishers serving all three services", func(ctx context.Context) (bool, error) {
		var ready int
		err := f.inspect.QueryRowContext(ctx, `SELECT count(*) FROM (
			SELECT publisher_identity_id FROM control.service_runs
			WHERE state='ready' AND healthy AND closed_at IS NULL AND publisher_expires_at>clock_timestamp()
			GROUP BY publisher_identity_id HAVING count(DISTINCT service_id)=3) publishers`).Scan(&ready)
		return ready == 2, err
	})
	connect, open := labPostgresClient(t, f, svc, password, nil)
	local, stop := connect("")
	defer stop()
	db := open(local)
	defer db.Close(t.Context())
	web.exercise(t, sites, false)
	var activated bool
	if err := f.inspect.QueryRowContext(t.Context(), `SELECT EXISTS(SELECT 1 FROM control.publisher_activations)`).Scan(&activated); err != nil || activated {
		t.Fatal("warm traffic requested activation", err)
	}
	t.Log("two warm tasks served PostgreSQL and HTTPS without activation after the stack update")
}

func waitLabService(t *testing.T, cfg aws.Config, name string, desired int32) {
	t.Helper()
	client := ecs.NewFromConfig(cfg)
	labWait(t, 5*time.Minute, "healthy ECS service", func(ctx context.Context) (bool, error) {
		out, err := client.DescribeServices(ctx, &ecs.DescribeServicesInput{Cluster: &name, Services: []string{name}})
		if err != nil || len(out.Services) != 1 {
			return false, err
		}
		s := out.Services[0]
		return s.RunningCount == desired && s.PendingCount == 0 && s.DesiredCount == desired && len(s.Deployments) == 1 && s.Deployments[0].RolloutState == types.DeploymentRolloutStateCompleted, nil
	})
}

func labPostgresClient(t *testing.T, f *privateSeparatedFixture, svc controlv1.Service, password string, warning chan<- time.Time) (func(string) (*pgx.ConnConfig, func()), func(*pgx.ConnConfig) *pgx.Conn) {
	t.Helper()
	ctx := t.Context()
	db, err := pgx.ParseConfig(f.databaseURL + "&channel_binding=disable")
	if err != nil {
		t.Fatal(err)
	}
	db.User, db.Password = "lab_visitor", password
	db.TLSConfig, db.Fallbacks = f.visitorRoots.Clone(), nil
	db.TLSConfig.ServerName = svc.Endpoint.Hostname
	person, err := f.identity.authority.IdentityContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	connect := func(publisher string) (*pgx.ConnConfig, func()) {
		t.Helper()
		client, err := connectorstream.NewPublisherControl(f.identity.routes, f.identity.state, person.Identity.Id, publisher)
		if err != nil {
			t.Fatal(err)
		}
		quic, tcp := f.connectors()
		start := time.Now()
		options := connectorstream.Config{Control: client, IdentityID: person.Identity.Id, RelayQUIC: quic, RelayWebSocket: tcp}
		if warning != nil {
			options.ObserveWithdrawal = func(until time.Time) { warning <- until }
		}
		listener, stop := startRuntimeConnector(t, f, svc, options)
		addr := listener.Addr().(*net.TCPAddr)
		local := db.Copy()
		local.Host, local.Port = addr.IP.String(), uint16(addr.Port)
		t.Log("connector ready in", time.Since(start))
		return local, stop
	}
	open := func(local *pgx.ConnConfig) *pgx.Conn {
		t.Helper()
		call, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		conn, err := pgx.ConnectConfig(call, local.Copy())
		if err != nil {
			t.Fatal("PostgreSQL connect", err)
		}
		var version string
		if err := conn.QueryRow(call, `SELECT version FROM pg_stat_ssl WHERE pid=pg_backend_pid() AND ssl`).Scan(&version); err != nil || version != "TLSv1.3" {
			_ = conn.Close(ctx)
			t.Fatal("expected PostgreSQL target TLS 1.3", version, err)
		}
		return conn
	}
	return connect, open
}

func exerciseLabPostgres(t *testing.T, f *privateSeparatedFixture, cfg aws.Config, svc controlv1.Service, name, password string, web *labHTTP, sites labHTTPServices) {
	t.Helper()
	ctx := t.Context()
	warning := make(chan time.Time, 1)
	connect, open := labPostgresClient(t, f, svc, password, warning)
	var err error
	var local *pgx.ConnConfig
	a, stop, query, https := firstLabVisitors(t, time.Now(), web, sites, func() (*pgx.Conn, func()) {
		var stop func()
		local, stop = connect("")
		return open(local), stop
	})
	defer stop()
	t.Logf("visitor-triggered activation: query=%s https=%s", query, https)
	waitLabService(t, cfg, name, 1)
	defer a.Close(ctx)
	transaction := newPostgresContinuityProbe(t, ctx, a)
	transaction.check(t, ctx)
	first := readRebindingObservation(t, f, svc.Id)
	t.Log("transaction started", first.runID, "backend", transaction.pid)
	approval := func(onDemand bool) string {
		t.Helper()
		var id string
		var enabled bool
		err := f.inspect.QueryRowContext(ctx, `SELECT p.id,p.launcher_enabled FROM control.integrations i
			JOIN control.integration_installations p ON p.id=i.installation_id
			WHERE i.name=$1 AND i.team_id=$2 AND i.removed_at IS NULL`, name, f.identity.teamID).Scan(&id, &enabled)
		if err != nil || enabled != onDemand {
			t.Fatal("unexpected approved launcher mode", enabled, err)
		}
		return id
	}
	ref := approval(true)
	for _, step := range []struct{ signal, wait string }{{"transaction", "warm"}, {"verified", "updated"}} {
		signalLabStack(t, cfg, step.signal)
		waitLabStack(t, cfg, step.wait)
		transaction.check(t, ctx)
		if approval(step.wait == "updated") != ref || readRebindingObservation(t, f, svc.Id).runID != first.runID {
			t.Fatal("stack update replaced the approval or service run")
		}
		t.Log("same approval, service run and backend after stack update", step.wait, transaction.pid)
	}
	web.exercise(t, sites, false)
	startLabRollout(t, ecs.NewFromConfig(cfg), name)
	waitLabWithdrawal(t, warning)
	b := open(local)
	defer b.Close(ctx)
	replacement := newPostgresContinuityProbe(t, ctx, b)
	replacement.check(t, ctx)
	if transaction.pid == replacement.pid {
		t.Fatal("expected an independent backend")
	}
	var publishers, orders, instances int
	if err = f.inspect.QueryRowContext(ctx, `SELECT count(DISTINCT r.publisher_identity_id),count(DISTINCT o.id),count(DISTINCT p.compute_id)
		FROM control.service_runs r JOIN control.integration_publishers p ON p.publisher_identity_id=r.publisher_identity_id
		LEFT JOIN control.acme_orders o ON o.service_run_id=r.id WHERE r.service_id IN (
			SELECT service_id FROM control.applied_project_services WHERE deployment_id=(
				SELECT deployment_id FROM control.applied_project_services WHERE service_id=$1))`, svc.Id).Scan(&publishers, &orders, &instances); err != nil || publishers != 2 || instances != 2 || orders != 1 {
		t.Fatal("expected two AWS publishers and one certificate order", publishers, instances, orders, err)
	}
	oldTask := checkLabDrain(t, f, cfg, name, first.runID)
	transaction.check(t, ctx)
	transaction.commit(t, ctx)
	if err = a.Close(ctx); err != nil {
		t.Fatal(err)
	}
	waitLabTaskStopped(t, cfg, name, oldTask)
	waitLabService(t, cfg, name, 1)
	web.exercise(t, sites, false)
	exerciseLabScale(t, f, cfg, name, svc.Id, func(pin string) (*pgx.Conn, func()) {
		pinned, stop := connect(pin)
		return open(pinned), stop
	})
	exerciseLabRollback(t, f, cfg, name, svc.Id, replacement)
	replacement.check(t, ctx)
	replacement.commit(t, ctx)
	t.Log("second backend", replacement.pid, "committed; two publisher identities used one certificate")
	if err = b.Close(ctx); err != nil {
		t.Fatal(err)
	}
	exerciseLabCutoff(t, f, cfg, name, svc.Id, warning, func() *pgx.Conn { return open(local) })
	web.exercise(t, sites, false)
	// leave the listener open but close all sockets. only the production
	// scaling policy can take the last task to zero.
	idle := time.Now()
	client := ecs.NewFromConfig(cfg)
	var wake string
	if err := f.inspect.QueryRowContext(ctx, `SELECT id FROM control.publisher_activations`).Scan(&wake); err != nil {
		t.Fatal("missing initial activation", err)
	}
	var lastTask string
	if err := f.inspect.QueryRowContext(ctx, `SELECT p.compute_id FROM control.service_runs r
		JOIN control.integration_publishers p USING(publisher_identity_id)
		WHERE r.service_id=$1 AND r.state='ready' AND r.healthy AND r.closed_at IS NULL
		AND p.lease_expires_at>clock_timestamp()`, svc.Id).Scan(&lastTask); err != nil {
		t.Fatal("read last serving task", err)
	}
	labWait(t, 24*time.Minute, "idle scale to zero", func(ctx context.Context) (bool, error) {
		out, err := client.DescribeServices(ctx, &ecs.DescribeServicesInput{Cluster: &name, Services: []string{name}})
		if err != nil || len(out.Services) != 1 {
			return false, err
		}
		s := out.Services[0]
		return s.DesiredCount == 0 && s.PendingCount == 0 && s.RunningCount == 0, nil
	})
	// ECS stops counting a task as running when it enters STOPPING. the
	// publisher handles SIGTERM then, and the connector learns on renewal.
	t.Log("ECS reported zero running tasks after", time.Since(idle))
	select {
	case until := <-warning:
		t.Log("idle connector observed withdrawal with", time.Until(until), "remaining")
	case <-time.After(90 * time.Second):
		t.Fatal("idle connector did not observe scale-in withdrawal")
	case <-ctx.Done():
		t.Fatal(context.Cause(ctx))
	}
	waitLabTaskStopped(t, cfg, name, lastTask)
	t.Log("idle scale to zero in", time.Since(idle))
	startLabRollout(t, client, name)
	waitLabService(t, cfg, name, 0)
	var unchanged bool
	if err := f.inspect.QueryRowContext(ctx, `SELECT id=$1 FROM control.publisher_activations`, wake).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("idle listener or deployment woke compute", err)
	}
	start := time.Now()
	reconnected := open(local)
	defer reconnected.Close(ctx)
	t.Log("authenticated query through the original listener after scale to zero in", time.Since(start))
	if err := f.inspect.QueryRowContext(ctx, `SELECT id=$1 FROM control.publisher_activations`, wake).Scan(&unchanged); err != nil || unchanged {
		t.Fatal("missing activation from new local socket", err)
	}
	web.exercise(t, sites, true)
	if err := reconnected.Close(ctx); err != nil {
		t.Fatal(err)
	}
	stop()
}
