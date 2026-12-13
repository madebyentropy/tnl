package daemon

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	connectorstream "github.com/madebyentropy/tnl/internal/connector/stream"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func runIngressNATPostgres(t *testing.T, ctx context.Context, f *privateSeparatedFixture, runtime *ingressRuntime, service controlv1.Service, network *connectorNATNetwork, opened <-chan privateObservation) {
	t.Helper()
	profile, authenticated := connectorNATClient(t, ctx, "connector")
	identity, err := authenticated.Authority.IdentityContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	control, err := connectorstream.NewControl(authenticated.Control, profile, identity.Identity.Id)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := control.ConnectorSigner(ctx, identity.Identity.Id)
	if err != nil {
		t.Fatal(err)
	}
	f.identity = serviceRuntimeIdentity{routes: authenticated.Control, state: profile, authority: authenticated.Authority, teamID: service.TeamId}
	certificate := issueServiceClientCertificate(t, f, service.Id, signer.Subject.DeviceID)
	config, err := pgx.ParseConfig("postgres://postgres:disposable-target-only@localhost/postgres?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	dial := workloadPublicEndpointDialer(t, runtime.server, service.Endpoint.Port)
	config.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		raw, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		trust := connectorNATTLS(t)
		trust.ServerName, trust.Certificates = service.Endpoint.Hostname, []tls.Certificate{certificate}
		visitor := tls.Client(raw, trust)
		if err := visitor.HandshakeContext(ctx); err != nil {
			_ = visitor.Close()
			return nil, err
		}
		return visitor, nil
	}
	connection, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal("public PostgreSQL over WSS", err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := connection.Close(cleanup); err != nil {
			t.Error("close public PostgreSQL", err)
		}
	}()
	probe := newPostgresContinuityProbe(t, ctx, connection)
	exchange := func() {
		t.Helper()
		probe.check(t, ctx)
		ingressNATRequireRetainedPeer(t, runtime)
	}
	exchange()
	ingressNATRequireAdmission(t, ctx, opened)
	network.apply(t, ctx, "relay-restore")
	connectorNATWaitPath(t, ctx, false, exchange)
	ingressNATRequireWSS(t, ctx, network)
	ingressNATRelayRecovery(t, ctx, network, exchange)
	probe.commit(t, ctx)
	if err := authenticated.Control.RevokeVisitorDevice(ctx, signer.Subject.DeviceID); err != nil {
		t.Fatal(err)
	}
	revoked, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	for {
		if _, err := connection.PgConn().ReceiveMessage(revoked); err != nil {
			if revoked.Err() != nil || !connection.PgConn().IsClosed() {
				t.Fatal("revocation did not close the retained WSS PostgreSQL connection", err)
			}
			break
		}
	}
	t.Log("public WSS retained the PostgreSQL backend, transaction, temporary rows and settings through relay recovery; revocation closed it")
}
