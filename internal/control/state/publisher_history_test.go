package state

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/control/state/controlstatedb"
	"github.com/madebyentropy/tnl/internal/naming/opaqueid"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	"github.com/madebyentropy/tnl/internal/testutil"
)

type publisherHistoryFixture struct {
	database *Database
	request  CreateDeploymentPublisherEnrollmentRequest
	target   DeploymentPublisherEnrollment
	knownKey publisherproof.PublicKey
	freshKey publisherproof.PublicKey
}

// the target keeps one live and one revoked member. unrelated history is
// synthetic revoked publisher/key/member state, not a visitor or turnover load.
func newPublisherHistoryFixture(t *testing.T, history int) publisherHistoryFixture {
	t.Helper()
	if history < 1 || history > 100000 {
		t.Fatal("publisher lookup history must contain 1..100000 records")
	}
	d, now := newControlStateIntegrationDatabase(t, "publisher_lookup_history")
	_, request := deploymentPublisherRequest(t, d, now)
	target, err := d.CreateDeploymentPublisherEnrollment(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	enroll := func(enrollment DeploymentPublisherEnrollment) (DeploymentPublisherIdentity, publisherproof.PublicKey) {
		t.Helper()
		public, _, err := publisherproof.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		member, err := d.RedeemDeploymentPublisherEnrollment(t.Context(), enrollment.Key, public, request.Now)
		if err != nil {
			t.Fatal(err)
		}
		return member, public
	}
	enroll(target)
	retired, _ := enroll(target)
	if err := d.RevokeDeploymentPublisher(t.Context(), request.DeploymentScope, request.Selector,
		retired.PublisherIdentityID, request.Now); err != nil {
		t.Fatal(err)
	}
	oldRequest := request
	oldRequest.IdempotencyKey, oldRequest.MaxMembers = "unrelated-history", history
	old, err := d.CreateDeploymentPublisherEnrollment(t.Context(), oldRequest)
	if err != nil {
		t.Fatal(err)
	}
	seed, public := enroll(old)
	if err := d.RevokeDeploymentPublisher(t.Context(), request.DeploymentScope, request.Selector,
		seed.PublisherIdentityID, request.Now); err != nil {
		t.Fatal(err)
	}
	if _, err := d.pool.Exec(t.Context(), `UPDATE control.publisher_identity_keys SET retired_at=$2 WHERE id=$1`,
		seed.KeyID, request.Now); err != nil {
		t.Fatal(err)
	}
	// use bounded fixture inserts, preserving foreign keys, unique keys, row
	// checks, and triggers. no production admission or permission is inferred
	// from this synthetic setup; measured lookups use the actual named queries.
	for first := 1; first < history; first += 1000 {
		last := min(first+999, history-1)
		started := time.Now()
		_, err := d.pool.Exec(t.Context(), `WITH expanded AS MATERIALIZED (
			SELECT $4::text||substr(md5($1::text||':'||n::text),1,22) AS publisher,
				$5::text||substr(md5($2::text||':'||n::text),1,22) AS signing,
				decode(md5($1::text||':'||n::text)||md5($2::text||':'||n::text),'hex') AS public_key
			FROM generate_series($6::integer,$7::integer) AS n
		), publishers AS (
			INSERT INTO control.publisher_identities
				(id,team_id,name,kind,created_by_identity_id,ownership,created_at,revoked_at)
			SELECT expanded.publisher,seed.team_id,seed.name,seed.kind,
				seed.created_by_identity_id,seed.ownership,seed.created_at,seed.revoked_at
			FROM expanded CROSS JOIN control.publisher_identities seed WHERE seed.id=$1
			RETURNING id
		), keys AS (
			INSERT INTO control.publisher_identity_keys
				(id,publisher_identity_id,public_key,revision,created_at,retired_at)
			SELECT expanded.signing,publishers.id,expanded.public_key,seed.revision,seed.created_at,seed.retired_at
			FROM publishers JOIN expanded ON expanded.publisher=publishers.id
			CROSS JOIN control.publisher_identity_keys seed WHERE seed.id=$2
			RETURNING id,publisher_identity_id,public_key
		)
		INSERT INTO control.deployment_publisher_members
			(publisher_identity_id,deployment_id,enrollment_id,public_key,key_id)
		SELECT keys.publisher_identity_id,seed.deployment_id,$3,keys.public_key,keys.id
		FROM keys CROSS JOIN control.deployment_publisher_members seed WHERE seed.publisher_identity_id=$1`,
			seed.PublisherIdentityID, seed.KeyID, old.ID, opaqueid.PublisherIdentityPrefix,
			opaqueid.PublisherIdentityKeyPrefix, first, last)
		if err != nil {
			t.Fatal("populate synthetic retired publisher lookup history", first, err)
		}
		t.Logf("phase=history_insert history=%d writers=1 first=%d records=%d elapsed_ns=%d",
			history, first, last-first+1, time.Since(started).Nanoseconds())
	}
	if history > 1 {
		if err := d.pool.QueryRow(t.Context(), `SELECT public_key FROM control.publisher_identity_keys
			WHERE id=$1::text||substr(md5($2::text||':'||$3::integer::text),1,22)`,
			opaqueid.PublisherIdentityKeyPrefix, seed.KeyID, history-1).Scan(&public); err != nil {
			t.Fatal("read the last historical key", err)
		}
	}
	var total int
	if err := d.pool.QueryRow(t.Context(), `SELECT count(*) FROM control.deployment_publisher_members
		WHERE enrollment_id=$1`, old.ID).Scan(&total); err != nil || total != history {
		t.Fatal("historical member count changed", total, err)
	}
	if _, err := d.pool.Exec(t.Context(), `VACUUM (ANALYZE) control.publisher_identity_keys`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.pool.Exec(t.Context(), `VACUUM (ANALYZE) control.deployment_publisher_members`); err != nil {
		t.Fatal(err)
	}
	fresh, _, err := publisherproof.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return publisherHistoryFixture{database: d, request: request, target: target, knownKey: public, freshKey: fresh}
}

func TestIntegrationPublisherHistoryLookupFacts(t *testing.T) {
	f := newPublisherHistoryFixture(t, 128)
	q := controlstatedb.New(f.database.pool)
	consumed, err := q.CountDeploymentPublisherEnrollmentMembers(t.Context(), f.target.ID)
	if err != nil || consumed != 2 {
		t.Fatal("revocation refunded a consumed enrollment slot", consumed, err)
	}
	known, err := q.PublisherPublicKeyExists(t.Context(), f.knownKey)
	if err != nil || !known {
		t.Fatal("reuse lookup omitted a retired key on a revoked publisher", known, err)
	}
	fresh, err := q.PublisherPublicKeyExists(t.Context(), f.freshKey)
	if err != nil || fresh {
		t.Fatal("reuse lookup confused a fresh and historical key", fresh, err)
	}
	if _, err := f.database.RedeemDeploymentPublisherEnrollment(t.Context(), f.target.Key, f.freshKey,
		f.request.Now); !errors.Is(err, ErrDeploymentPublisher) {
		t.Fatal("full enrollment admitted a replacement for its revoked member", err)
	}
	if _, err := f.database.CreateDeploymentPublisherEnrollment(t.Context(), f.request); !errors.Is(err, ErrPublisherEnrollment) {
		t.Fatal("full enrollment recovered another installation slot", err)
	}
}

func TestLoadPublisherHistoryLookups(t *testing.T) {
	testutil.RequireTestTier(t, testutil.TestTierDatabaseLoad)
	history := *loadRetiredPublishers
	if history == 0 {
		t.Skip("set RETIRED_PUBLISHERS=10000 or 100000 to profile publisher history lookups")
	}
	if history != 10000 && history != 100000 {
		t.Fatal("publisher lookup profiles require RETIRED_PUBLISHERS=10000 or 100000")
	}
	f := newPublisherHistoryFixture(t, history)
	var inventory []byte
	if err := f.database.pool.QueryRow(t.Context(), `SELECT jsonb_agg(
		jsonb_build_object('name',indexrelid::regclass::text,'bytes',pg_relation_size(indexrelid))
		ORDER BY indexrelid::regclass::text)
		FROM pg_index WHERE indrelid IN('control.publisher_identity_keys'::regclass,
			'control.deployment_publisher_members'::regclass)`).Scan(&inventory); err != nil {
		t.Fatal(err)
	}
	t.Logf("phase=index_inventory history=%d indexes=%s", history, inventory)
	p := &loadQueryPlan{DBTX: f.database.pool}
	q := controlstatedb.New(p)
	queries := []struct {
		name  string
		table string
		call  func(context.Context) error
	}{
		{"enrollment_count", "deployment_publisher_members", func(ctx context.Context) error {
			count, err := q.CountDeploymentPublisherEnrollmentMembers(ctx, f.target.ID)
			if err != nil || count != 2 {
				return errors.Join(errors.New("enrollment history count changed"), err)
			}
			return nil
		}},
		{"retired_key_hit", "publisher_identity_keys", func(ctx context.Context) error {
			known, err := q.PublisherPublicKeyExists(ctx, f.knownKey)
			if err != nil || !known {
				return errors.Join(errors.New("retired key disappeared"), err)
			}
			return nil
		}},
		{"fresh_key_miss", "publisher_identity_keys", func(ctx context.Context) error {
			known, err := q.PublisherPublicKeyExists(ctx, f.freshKey)
			if err != nil || known {
				return errors.Join(errors.New("fresh key reused historical authority"), err)
			}
			return nil
		}},
	}
	for _, query := range queries {
		t.Run(query.name, func(t *testing.T) {
			for round := range 6 {
				times := make([]time.Duration, 0, 100)
				var total time.Duration
				for sample := range 105 {
					ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
					started := time.Now()
					err := query.call(ctx)
					elapsed := time.Since(started)
					cancel()
					if err != nil {
						t.Fatal("lookup failed without extending its request deadline", err)
					}
					t.Logf("history=%d query=%s round=%d sample=%d warmup=%t elapsed_ns=%d",
						history, query.name, round, sample, sample < 5, elapsed.Nanoseconds())
					if sample >= 5 {
						times = append(times, elapsed)
						total += elapsed
					}
				}
				slices.Sort(times)
				t.Logf("history=%d controls=1 pool_conns=%d readers=1 writers=0 query=%s round=%d completed=%d mean_ns=%d p95_ns=%d max_ns=%d",
					history, f.database.pool.Config().MaxConns, query.name, round, len(times),
					total.Nanoseconds()/int64(len(times)), times[94].Nanoseconds(), times[99].Nanoseconds())
			}
			for trial := range 3 {
				var raw []byte
				if err := f.database.pool.QueryRow(t.Context(), "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+p.sql,
					p.args...).Scan(&raw); err != nil {
					t.Fatal(err)
				}
				var plans []struct {
					Plan publisherHistoryPlan `json:"Plan"`
				}
				if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
					t.Fatal("invalid query plan", err)
				}
				visited, indexes := plans[0].Plan.visited(query.table)
				t.Logf("history=%d query=%s trial=%d plan_rows_visited=%.0f indexes=%v shared_hit_blocks=%d shared_read_blocks=%d plan=%s",
					history, query.name, trial, visited, indexes, plans[0].Plan.SharedHitBlocks, plans[0].Plan.SharedReadBlocks, raw)
			}
		})
	}
}

type publisherHistoryPlan struct {
	Relation         string                 `json:"Relation Name"`
	Index            string                 `json:"Index Name"`
	Rows             float64                `json:"Actual Rows"`
	Removed          float64                `json:"Rows Removed by Filter"`
	Loops            float64                `json:"Actual Loops"`
	SharedHitBlocks  int                    `json:"Shared Hit Blocks"`
	SharedReadBlocks int                    `json:"Shared Read Blocks"`
	Plans            []publisherHistoryPlan `json:"Plans"`
}

func (p publisherHistoryPlan) visited(table string) (float64, []string) {
	var rows float64
	var indexes []string
	if p.Relation == table {
		rows = (p.Rows + p.Removed) * p.Loops
		if p.Index != "" {
			indexes = append(indexes, p.Index)
		}
	}
	for _, child := range p.Plans {
		count, used := child.visited(table)
		rows += count
		indexes = append(indexes, used...)
	}
	return rows, indexes
}
