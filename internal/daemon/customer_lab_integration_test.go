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
	"github.com/aws/aws-sdk-go-v2/service/lambdamicrovms"
	vmtypes "github.com/aws/aws-sdk-go-v2/service/lambdamicrovms/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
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
	labRun     = flag.String("tnl-lab-run", "", "unique customer lab stack suffix")
	labAccount = flag.String("tnl-lab-account", "", "customer lab AWS account")
	labBucket  = flag.String("tnl-lab-bucket", "", "customer lab artifact bucket")
)

// the fixture runs as a single task in its own VPC. expose only the public
// control and relay listeners to the two publisher stacks. keep private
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
	f := newServiceRuntimeFixturePlan(t, false, nil, true, nil, plan)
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
	ctx := t.Context()
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f, host := customerLab(t)
	// AWS cold starts can take longer than the default ten seconds.
	f.controlConfig.PendingTimeout = 30 * time.Second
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
	var revision int64
	for _, compute := range []string{"ecs", "microvm"} {
		t.Run(compute, func(t *testing.T) {
			name := "tnl-ecs-" + *labRun
			if compute == "microvm" {
				name = "tnl-vm-" + *labRun
			}
			svc, httpServices := assignLabPostgres(t, f, cfg, name, compute, net.JoinHostPort(host, "5432"), &revision, web)
			exerciseLabPostgres(t, f, cfg, svc, name, compute, password, func(cold bool) {
				web.exercise(t, httpServices, cold)
			})
		})
	}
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

func assignLabPostgres(t *testing.T, f *privateSeparatedFixture, cfg aws.Config, name, compute, target string, revision *int64, web *labHTTP) (controlv1.Service, labHTTPServices) {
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
	if err != nil || !strings.HasPrefix(review.ResourceId, stack) || review.Spec.Name != name || string(review.Spec.Compute) != compute || review.Spec.AccountId != *labAccount || review.RuntimeRoleId == "" || review.ComputeResource == "" {
		t.Fatal("unexpected stack report", err)
	}
	// CloudFormation must reach steady state independently of approval.
	if compute == "ecs" {
		waitLabService(t, cfg, name, 1)
	}
	paired, err := f.identity.routes.ApproveIntegration(ctx, team, ref)
	if err != nil || !paired.Paired || !paired.CanUse {
		t.Fatal("approve stack", err)
	}
	t.Log("approved", review.ComputeResource)
	trust := postgresLoadMetadata(t)
	request := controlv1.ApplyProjectConfigurationRequest{
		TeamId: team, Source: &testProjectSource, Deployment: compute, Via: &name, ExpectedRevision: *revision,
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
	*revision = applied.Revision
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
	if compute == "ecs" {
		labWait(t, 2*time.Minute, "warm publisher", func(ctx context.Context) (bool, error) {
			var ready bool
			err := f.inspect.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM control.service_runs WHERE service_id=$1 AND state='ready' AND healthy AND closed_at IS NULL)`, svc.Id).Scan(&ready)
			return ready, err
		})
	} else {
		var count int
		if err = f.inspect.QueryRowContext(ctx, `SELECT count(*) FROM control.microvm_activations WHERE assignment_id=$1`, *applied.AssignmentId).Scan(&count); err != nil || count != 0 {
			t.Fatal("push or service read woke a publisher", err)
		}
	}
	return svc, httpServices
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
		return s.RunningCount == desired && s.DesiredCount == desired && len(s.Deployments) == 1 && s.Deployments[0].RolloutState == types.DeploymentRolloutStateCompleted, nil
	})
}

func exerciseLabPostgres(t *testing.T, f *privateSeparatedFixture, cfg aws.Config, svc controlv1.Service, name, compute, password string, exerciseHTTP func(bool)) {
	t.Helper()
	ctx := t.Context()
	db, err := pgx.ParseConfig(f.databaseURL + "&channel_binding=disable")
	if err != nil {
		t.Fatal(err)
	}
	db.User, db.Password = "lab_visitor", password
	db.TLSConfig, db.Fallbacks = f.visitorRoots.Clone(), nil
	db.TLSConfig.ServerName = svc.Endpoint.Hostname
	warning := make(chan time.Time, 1)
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
		listener, stop := startRuntimeConnector(t, f, svc, connectorstream.Config{Control: client, IdentityID: person.Identity.Id, RelayQUIC: quic, RelayWebSocket: tcp, ObserveWithdrawal: func(until time.Time) { warning <- until }})
		addr := listener.Addr().(*net.TCPAddr)
		local := db.Copy()
		local.Host, local.Port = addr.IP.String(), uint16(addr.Port)
		t.Log("connector ready in", time.Since(start))
		return local, stop
	}
	open := func(local *pgx.ConnConfig) *pgx.Conn {
		t.Helper()
		call, cancel := context.WithTimeout(ctx, 15*time.Second)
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
	local, stop := connect("")
	defer stop()
	a := open(local)
	defer a.Close(ctx)
	transaction := newPostgresContinuityProbe(t, ctx, a)
	transaction.check(t, ctx)
	first := readRebindingObservation(t, f, svc.Id)
	t.Log("transaction started", first.runID, "backend", transaction.pid)
	if compute == "ecs" {
		exerciseHTTP(false)
		startLabRollout(t, ecs.NewFromConfig(cfg), name)
		waitLabWithdrawal(t, warning)
	} else {
		transaction.commit(t, ctx)
		if err = a.Close(ctx); err != nil {
			t.Fatal(err)
		}
		stop()
		vms := lambdamicrovms.NewFromConfig(cfg)
		labWait(t, 3*time.Minute, "first VM idle and terminated", func(ctx context.Context) (bool, error) {
			var id string
			err := f.inspect.QueryRowContext(ctx, `SELECT microvm_id FROM control.microvm_activations WHERE draining_at IS NOT NULL AND terminated_at IS NULL`).Scan(&id)
			if errors.Is(err, sql.ErrNoRows) {
				return false, nil
			}
			if err != nil {
				return false, err
			}
			vm, err := vms.GetMicrovm(ctx, &lambdamicrovms.GetMicrovmInput{MicrovmIdentifier: &id})
			return err == nil && aws.ToString(vm.MicrovmId) == id && vm.State == vmtypes.MicrovmStateTerminated, err
		})
		t.Log("first VM terminated; public HTTP must observe termination before replacement")
		exerciseHTTP(true)
		local, stop = connect("")
		defer stop()
	}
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
	if compute == "ecs" {
		oldTask := checkLabDrain(t, f, cfg, name, first.runID)
		transaction.check(t, ctx)
		transaction.commit(t, ctx)
		if err = a.Close(ctx); err != nil {
			t.Fatal(err)
		}
		waitLabTaskStopped(t, cfg, name, oldTask)
		waitLabService(t, cfg, name, 1)
		exerciseHTTP(false)
		exerciseLabScale(t, f, cfg, name, svc.Id, func(pin string) (*pgx.Conn, func()) {
			pinned, stop := connect(pin)
			return open(pinned), stop
		})
		exerciseLabRollback(t, f, cfg, name, svc.Id, replacement)
	}
	replacement.check(t, ctx)
	replacement.commit(t, ctx)
	t.Log("second backend", replacement.pid, "committed; two publisher identities used one certificate")
	if err = b.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if compute == "ecs" {
		exerciseLabCutoff(t, f, cfg, name, svc.Id, warning, func() *pgx.Conn { return open(local) })
		exerciseHTTP(false)
	}
	stop()
	if compute == "microvm" {
		labWait(t, 3*time.Minute, "second VM idle", func(ctx context.Context) (bool, error) {
			var done bool
			err := f.inspect.QueryRowContext(ctx, `SELECT count(*)=2 AND count(draining_at)=2 AND count(terminated_at)=1 FROM control.microvm_activations`).Scan(&done)
			return done, err
		})
	}
}
