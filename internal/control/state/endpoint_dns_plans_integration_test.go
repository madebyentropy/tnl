package state

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
)

func TestIntegrationEndpointDNSPlansUseCurrentWildcardProof(t *testing.T) {
	d, now, _, _ := newPublishRunPrerequisites(t)
	ctx := t.Context()
	if err := d.EnsurePrimaryIngressPool(ctx, []string{"192.0.2.10", "192.0.2.11"}, []string{"2001:db8::10", "2001:db8::11"}, now); err != nil {
		t.Fatal(err)
	}
	request := appliedProjectRequest(t, d, now)
	domain := deploymentCustomDomain(t, d, request, now)
	canonical := "production." + domain.CanonicalDomain
	parent := "publishers." + canonical
	request.Configuration = ProjectConfiguration{
		Settings: &DeploymentSettings{DomainID: domain.ID},
		Services: map[string]ProjectServiceConfiguration{"api": {
			Target: "localhost:3000", Public: new(true), Hostname: canonical,
			RunAliasParent: parent, CertificateScope: parent,
		}},
	}
	request.DNSAutomation = true
	request = selectedProjectRequest(request, "production")
	if _, err := d.ApplyProjectConfiguration(ctx, request); err != nil {
		t.Fatal(err)
	}
	enrollment, err := testDeploymentPublisherEnrollment(d, ctx, request.TeamID, request.ProjectKey, "production", request.ActorID, 1, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	replica := enrollAppliedDeployment(t, d, request, enrollment, now)
	assignment := replica.assignments.Services[0]
	access := deploymentAssignmentAccess(t, d, replica, assignment, now)
	service, err := d.GetService(ctx, assignment.ServiceID, request.ActorID)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := d.PrepareServiceRun(ctx, service.ID, access.PublisherIdentity, "dns-proof", now,
		ServiceRunRequest{Metadata: service.ServiceMetadata})
	if err != nil {
		t.Fatal(err)
	}
	work, found, err := d.ClaimPublisherAliasWildcard(ctx, "dns-plan-test", now, time.Minute)
	if err != nil || !found || work.Parent != parent || work.Removing || !work.PoolUsable {
		t.Fatal("missing wildcard authority", work, found, err)
	}
	if err := d.PinPublisherAliasWildcardZone(ctx, work, "ZDEPLOYMENT", now); err != nil {
		t.Fatal(err)
	}
	if err := d.SavePublisherAliasWildcard(ctx, work, nil, PublisherAliasWildcardVerified, 0, now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	connection, err := d.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Release()
	installPreviousEndpointDNSFunction(t, connection)
	until := now.Add(PublisherAliasWildcardLifetime)
	for _, test := range []struct {
		name  string
		sql   string
		args  []any
		at    time.Time
		ready bool
	}{
		{name: "verified", ready: true},
		{name: "at expiry", at: until},
		{name: "after expiry", at: until.Add(time.Nanosecond)},
		{name: "observed shadow", sql: `UPDATE control.publisher_alias_wildcards SET shadowed_labels=ARRAY[split_part($1,'.',1)] WHERE parent=$2`, args: []any{prepared.RunHostname, parent}},
		{name: "other shadow", ready: true, sql: `UPDATE control.publisher_alias_wildcards SET shadowed_labels=ARRAY['another-publisher'] WHERE parent=$1`, args: []any{parent}},
		{name: "withdrawn proof", sql: `UPDATE control.publisher_alias_wildcards SET verified_until=NULL WHERE parent=$1`, args: []any{parent}},
		{name: "changed zone", sql: `UPDATE control.publisher_alias_wildcards SET zone_id='ZREPLACEMENT' WHERE parent=$1`, args: []any{parent}},
		{name: "changed domain revision", sql: `UPDATE control.domains SET authority_revision=authority_revision+1 WHERE id=$1`, args: []any{domain.ID}},
		{name: "changed ingress address", sql: `UPDATE control.ingress_pools SET ipv4_addresses=ARRAY['192.0.2.11']::inet[] WHERE id=$1`, args: []any{PrimaryIngressPoolID}},
		{name: "changed second IPv4", sql: `UPDATE control.ingress_pools SET ipv4_addresses=ARRAY['192.0.2.10','192.0.2.12']::inet[] WHERE id=$1`, args: []any{PrimaryIngressPoolID}},
		{name: "changed second IPv6", sql: `UPDATE control.ingress_pools SET ipv6_addresses=ARRAY['2001:db8::10','2001:db8::12']::inet[] WHERE id=$1`, args: []any{PrimaryIngressPoolID}},
		{name: "disabled ingress", sql: `UPDATE control.ingress_pools SET state='disabled' WHERE id=$1`, args: []any{PrimaryIngressPoolID}},
		{name: "draining ingress", ready: true, sql: `UPDATE control.ingress_pools SET state='draining' WHERE id=$1`, args: []any{PrimaryIngressPoolID}},
		{name: "different certificate", sql: `UPDATE control.service_runs SET certificate_identifiers=ARRAY[certificate_hostname] WHERE id=$1`, args: []any{prepared.RunID}},
		{name: "disabled service", sql: `UPDATE control.services SET enabled=false WHERE id=$1`, args: []any{service.ID}},
	} {
		t.Run(test.name, func(t *testing.T) {
			tx, err := connection.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollbackTestTransaction(t, tx)
			if test.sql != "" {
				if _, err := tx.Exec(ctx, test.sql, test.args...); err != nil {
					t.Fatal(err)
				}
			}
			at := test.at
			if at.IsZero() {
				at = now
			}
			var expected any
			if test.ready {
				expected = until
			}
			// repeat on this backend: cached execution plans must not cache
			// proof rows, snapshots, or an earlier observation deadline.
			for range 3 {
				var matches bool
				if err := tx.QueryRow(ctx, `WITH observation AS MATERIALIZED (
					SELECT control.publisher_alias_dns_until(endpoint,$2) AS current,
					       pg_temp.previous_endpoint_dns_until(endpoint,$2) AS previous
					FROM control.service_endpoints endpoint WHERE hostname=$1 AND wildcard_dns)
					SELECT current IS NOT DISTINCT FROM previous
					   AND current IS NOT DISTINCT FROM $3::timestamptz FROM observation`,
					prepared.RunHostname, at, expected).Scan(&matches); err != nil || !matches {
					t.Fatal("cached plan changed current DNS authority or its fixed deadline", err)
				}
			}
		})
	}
}

func installPreviousEndpointDNSFunction(t *testing.T, connection controlstatedb.DBTX) {
	t.Helper()
	if _, err := connection.Exec(t.Context(), `CREATE TEMP TABLE dns_plan_fixture(value integer)`); err != nil {
		t.Fatal(err)
	}
	// derive the reference from the immutable published migration. do not
	// maintain a second handwritten model of wildcard authorization in Go.
	source, err := migrationFiles.ReadFile("migrations/00003_publisher_alias_wildcards.sql")
	if err != nil {
		t.Fatal(err)
	}
	_, body, found := strings.Cut(string(source), "CREATE FUNCTION control.publisher_alias_dns_until")
	if !found {
		t.Fatal("published DNS function missing")
	}
	body, _, found = strings.Cut(body, "-- +goose StatementEnd")
	if !found {
		t.Fatal("published DNS function terminator missing")
	}
	body = strings.ReplaceAll(strings.ReplaceAll(body, "ipv4_address", "ipv4_addresses"), "ipv6_address", "ipv6_addresses")
	if _, err := connection.Exec(t.Context(), "CREATE FUNCTION pg_temp.previous_endpoint_dns_until"+body); err != nil {
		t.Fatal(err)
	}
}

func TestIntegrationExactEndpointDNSDoesNotPlanWildcardReads(t *testing.T) {
	d, directURL, _ := newControlStateIntegrationDatabaseWithURL(t, "exact_dns_plans")
	cfg, err := parseDirectConfig(directURL)
	if err != nil {
		t.Fatal(err)
	}
	owner := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { _ = owner.Close() })
	role := cfg.Database + "_exact_runtime"
	runtimeURL := rollingMigrationRuntimeURL(t, owner, directURL, role)
	if _, err := owner.ExecContext(t.Context(), `REVOKE ALL ON control.publisher_alias_wildcards,
		control.publisher_alias_wildcard_facts FROM `+pgx.Identifier{role}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	runtimeConfig, err := pgx.ParseConfig(runtimeURL)
	if err != nil {
		t.Fatal(err)
	}
	connection, err := pgx.ConnectConfig(t.Context(), runtimeConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	for _, automated := range []bool{false, true} {
		for _, state := range []string{"pending", "published", "unmanaged", "failed", "removing", "removed"} {
			t.Run(fmt.Sprintf("%s/automated=%t", state, automated), func(t *testing.T) {
				var ready bool
				if err := connection.QueryRow(t.Context(), `SELECT control.publisher_alias_dns_until(
					jsonb_populate_record(NULL::control.service_endpoints,$1::jsonb),now()) IS NOT NULL`,
					fmt.Sprintf(`{"wildcard_dns":false,"dns_state":%q,"dns_automation":%t}`, state, automated)).Scan(&ready); err != nil {
					t.Fatal("exact endpoint attempted an unnecessary wildcard read", err)
				}
				if want := state == "published" || state == "unmanaged" && !automated; ready != want {
					t.Fatal("exact endpoint changed its DNS decision", ready, want)
				}
			})
		}
	}
	if err := d.Readiness(t.Context()); err != nil {
		t.Fatal(err)
	}
}
