package daemon

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/jackc/pgx/v5"
)

// start either with visitors and the deployed launcher or with the fixture's
// UpdateService call. never reuse a task, connector, or visitor TLS connection.
func measureLabECS(t *testing.T, f *privateSeparatedFixture, cfg aws.Config, name, service string, web *labHTTP, sites labHTTPServices, connect func() (*pgx.Conn, func())) {
	client := ecs.NewFromConfig(cfg)
	ctx := t.Context()
	samples := max(*labSamples, *labActivations)
	var previous, revision, lastActivation string
	var queries, responses []time.Duration
	for n := 1; n <= samples; n++ {
		if n == samples {
			revision = startLabRollout(t, client, name)
			waitLabService(t, cfg, name, 0)
		}
		var db *pgx.Conn
		var stop func()
		var ack, query, httpElapsed time.Duration
		start := time.Now()
		if *labActivations > 0 {
			// do not wait for readiness before sending either visitor. only the
			// launcher's own UpdateService request can start the first task.
			db, stop, query, httpElapsed = firstLabVisitors(t, start, web, sites, connect)
		} else {
			setLabCount(t, client, name, 1)
			ack = time.Since(start)
		}
		var task, firstHTTP, lastHTTP string
		var registered, dbReady, allReady time.Time
		// use control's own timestamps rather than the time of the next ECS
		// poll. all three runs must belong to the same new publisher.
		privateWait(t, 3*time.Minute, func(ctx context.Context) (bool, error) {
			err := f.inspect.QueryRowContext(ctx, `SELECT p.compute_id,i.created_at,
				max(r.ready_at) FILTER (WHERE r.service_id=$1),max(r.ready_at),
				min(r.id) FILTER (WHERE r.protocol='http'), max(r.id) FILTER (WHERE r.protocol='http')
				FROM control.integration_publishers p
				JOIN control.publisher_identities i ON i.id=p.publisher_identity_id
				JOIN control.service_runs r USING (publisher_identity_id)
				WHERE p.compute_id<>$2 AND r.closed_at IS NULL AND r.state='ready' AND r.healthy
				GROUP BY p.compute_id,i.created_at HAVING count(DISTINCT r.service_id)=3 AND bool_or(r.service_id=$1)`,
				service, previous).Scan(&task, &registered, &dbReady, &allReady, &firstHTTP, &lastHTTP)
			if errors.Is(err, sql.ErrNoRows) {
				return false, nil
			}
			return err == nil, err
		})
		previous = task
		var routed time.Duration
		if *labSamples > 0 {
			privateWait(t, time.Minute, func(context.Context) (bool, error) {
				_, a := web.ingress.RunRoutingValidity(firstHTTP)
				_, b := web.ingress.RunRoutingValidity(lastHTTP)
				return a.After(time.Now()) && b.After(time.Now()), nil
			})
			routed = time.Since(start)
			db, stop, query, httpElapsed = firstLabVisitors(t, start, web, sites, connect)
		}
		result, err := client.DescribeTasks(ctx, &ecs.DescribeTasksInput{Cluster: &name, Tasks: []string{task}})
		if err != nil || len(result.Tasks) != 1 {
			t.Fatal("describe new task", err)
		}
		job := result.Tasks[0]
		cpu := *labCPU
		if job.CreatedAt == nil || job.PullStartedAt == nil || job.PullStoppedAt == nil || job.StartedAt == nil ||
			aws.ToString(job.TaskArn) != task || aws.ToString(job.Cpu) != strconv.Itoa(cpu) || aws.ToString(job.Memory) != strconv.Itoa(2*cpu) ||
			revision != "" && aws.ToString(job.StartedBy) != "ecs-svc/"+path.Base(revision) {
			t.Fatal("incomplete or unexpected ECS startup", task, aws.ToString(job.StartedBy))
		}
		var orders, publishers int
		if err := f.inspect.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM control.acme_orders),
			(SELECT count(*) FROM control.integration_publishers)`).Scan(&orders, &publishers); err != nil || orders != 1 || publishers != n {
			t.Fatal("expected one shared certificate and one new publisher per start", orders, publishers, err)
		}
		if *labActivations > 0 {
			var activation string
			if err := f.inspect.QueryRowContext(ctx, `SELECT id FROM control.publisher_activations`).Scan(&activation); err != nil || activation == lastActivation {
				t.Fatal("new visitors did not trigger a new activation", err)
			}
			lastActivation = activation
			t.Logf("visitor_start n=%d fresh=%t rollout=%t request=%s created=%s pull_start=%s pull_end=%s running=%s registered=%s db_ready=%s all_ready=%s query=%s https=%s",
				n, n == 1, revision != "", start.UTC().Format(time.RFC3339Nano), job.CreatedAt.Sub(start), job.PullStartedAt.Sub(start), job.PullStoppedAt.Sub(start), job.StartedAt.Sub(start), registered.Sub(start), dbReady.Sub(start), allReady.Sub(start), query, httpElapsed)
			queries = append(queries, query)
			responses = append(responses, httpElapsed)
			waitLabService(t, cfg, name, 1)
		} else {
			t.Logf("ecs_start n=%d cpu=%d fresh=%t rollout=%t request=%s ack=%s created=%s pull_start=%s pull_end=%s running=%s registered=%s db_ready=%s all_ready=%s routed=%s query=%s https=%s",
				n, *labCPU, n == 1, revision != "", start.UTC().Format(time.RFC3339Nano), ack, job.CreatedAt.Sub(start), job.PullStartedAt.Sub(start), job.PullStoppedAt.Sub(start), job.StartedAt.Sub(start), registered.Sub(start), dbReady.Sub(start), allReady.Sub(start), routed, query, httpElapsed)
		}
		if n == *labSamples {
			checkLabProtection(t, client, name, task)
			first := web.nextSample(t)
			idle := web.nextSample(t)
			t.Logf("ecs_pg_idle sessions=1 cpu_pct=%.1f rss_mib=%.1f fds=%d", idle.cpu(first), float64(idle.rss)/(1<<20), idle.fds)
			web.exercise(t, sites, true)
			measureLabPostgres(t, db, web)
			measureLabChurn(t, db, web, sites)
			measureLabCapacity(t, f, db, web, sites)
		}
		if err := db.Close(ctx); err != nil {
			t.Fatal(err)
		}
		stop()
		sleep := time.Now()
		setLabCount(t, client, name, 0)
		waitLabTaskStopped(t, cfg, name, task)
		waitLabService(t, cfg, name, 0)
		stopped := time.Since(sleep)
		// a task can disappear before it reports withdrawal. do not wait
		// out its lease: the next visitors must handle that state directly.
		var remaining int
		if err := f.inspect.QueryRowContext(ctx, `SELECT count(*) FROM control.service_runs r
			JOIN control.integration_publishers p USING(publisher_identity_id)
			WHERE p.compute_id=$1 AND r.closed_at IS NULL AND r.publisher_expires_at>clock_timestamp()
			AND NOT EXISTS(SELECT 1 FROM control.service_run_withdrawals w WHERE w.service_run_id=r.id)`, task).Scan(&remaining); err != nil {
			t.Fatal("inspect remaining service run leases", err)
		}
		t.Logf("ecs_zero n=%d stopped=%s remaining_leases=%d", n, stopped, remaining)
	}
	if *labActivations > 0 {
		for protocol, times := range map[string][]time.Duration{"postgres": queries, "https": responses} {
			slices.Sort(times)
			median := (times[(samples-1)/2] + times[samples/2]) / 2
			t.Logf("visitor_summary protocol=%s samples=%d min=%s median=%s max=%s", protocol, samples, times[0], median, times[samples-1])
		}
	}
}

func firstLabVisitors(t *testing.T, start time.Time, web *labHTTP, sites labHTTPServices, connect func() (*pgx.Conn, func())) (*pgx.Conn, func(), time.Duration, time.Duration) {
	var httpElapsed time.Duration
	var httpErr error
	var requests sync.WaitGroup
	requests.Go(func() {
		httpErr = web.request(t.Context(), sites.restricted, "/startup", sites.token, http.StatusOK)
		httpElapsed = time.Since(start)
	})
	defer requests.Wait()
	db, stop := connect()
	query := time.Since(start)
	requests.Wait()
	if httpErr != nil {
		t.Fatal("first HTTPS visitor", httpErr)
	}
	return db, stop, query, httpElapsed
}

type labResourceSample struct {
	at              time.Time
	ticks, rss, fds int64
}

func (web *labHTTP) sample(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	var values [5]int64
	for i, field := range []string{"user", "system", "pages", "size", "fds"} {
		value, err := strconv.ParseInt(r.PostFormValue(field), 10, 64)
		if err != nil || value < 0 || value > 1<<32 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		values[i] = value
	}
	select {
	case web.samples <- labResourceSample{time.Now(), values[0] + values[1], values[2] * values[3], values[4]}:
	default:
	}
	w.WriteHeader(http.StatusNoContent)
}

func (web *labHTTP) nextSample(t *testing.T) labResourceSample {
	t.Helper()
	deadline := time.After(18 * time.Second)
	now := time.Now()
	for {
		select {
		case s := <-web.samples:
			if s.at.After(now) {
				return s
			}
		case <-deadline:
			t.Fatal("no fresh publisher resource sample")
		}
	}
}

func (s labResourceSample) cpu(prev labResourceSample) float64 {
	// linux exposes 100 user ticks per cpu second, so ticks per second
	// are percent of one core. normalize to the configured fraction.
	return float64(s.ticks-prev.ticks) * 1024 / float64(*labCPU) / s.at.Sub(prev.at).Seconds()
}

func (s labResourceSample) nearLimit() bool {
	// the three lab task sizes all provide two MiB per cpu unit.
	return s.rss >= int64(*labCPU)*2*(1<<20)*3/4
}

// keep the fixture's control pool well below PostgreSQL's connection limit.
// the bulk case checks whether a single session can saturate a publisher.
func measureLabPostgres(t *testing.T, db *pgx.Conn, web *labHTTP) {
	const sessions = 24
	ctx := t.Context()
	conns := []*pgx.Conn{db}
	for len(conns) < sessions {
		call, cancel := context.WithTimeout(ctx, 10*time.Second)
		conn, err := pgx.ConnectConfig(call, db.Config())
		cancel()
		if err != nil {
			t.Fatal("open database load session", len(conns), err)
		}
		defer conn.Close(ctx)
		conns = append(conns, conn)
	}
	first := web.nextSample(t)
	idle := web.nextSample(t)
	t.Logf("ecs_pg_idle sessions=%d cpu_pct=%.1f rss_mib=%.1f fds=%d", sessions, idle.cpu(first), float64(idle.rss)/(1<<20), idle.fds)
	for _, load := range []struct{ clients, bytes int }{{1, 1}, {sessions, 1}, {1, 1 << 20}} {
		results := make([][]time.Duration, load.clients)
		usage, duration := web.load(t, load.clients, func(i int) error {
			before := time.Now()
			call, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			var value string
			err := conns[i].QueryRow(call, "SELECT repeat('x', $1)", load.bytes).Scan(&value)
			if err != nil || len(value) != load.bytes {
				return fmt.Errorf("session %d returned %d bytes: %v", i, len(value), err)
			}
			results[i] = append(results[i], time.Since(before))
			return nil
		})
		latencies := slices.Concat(results...)
		slices.Sort(latencies)
		t.Logf("ecs_pg_active clients=%d bytes=%d cpu_pct=%.1f queries_s=%.1f p50=%s p95=%s p99=%s", load.clients, load.bytes, usage, float64(len(latencies))/duration.Seconds(), exactLatencyPercentile(latencies, 50), exactLatencyPercentile(latencies, 95), exactLatencyPercentile(latencies, 99))
	}
}

// keep the workers busy across a whole sampling interval. do not charge
// waiting for a health probe after a workload finishes to its CPU average.
func (web *labHTTP) load(t *testing.T, workers int, operation func(int) error) (float64, time.Duration) {
	failures := make([]error, workers)
	var group sync.WaitGroup
	ctx, cancel := context.WithCancel(t.Context())
	defer group.Wait()
	defer cancel()
	start := time.Now()
	for i := range workers {
		group.Go(func() {
			for ctx.Err() == nil {
				if err := operation(i); err != nil {
					failures[i] = err
					return
				}
			}
		})
	}
	first := web.nextSample(t)
	end := web.nextSample(t)
	cancel()
	group.Wait()
	if err := errors.Join(failures...); err != nil {
		t.Fatal(err)
	}
	return end.cpu(first), time.Since(start)
}

// repeat full TLS handshakes while the same database session stays open.
// each response must match its request, with exactly one target hit per call.
func measureLabChurn(t *testing.T, db *pgx.Conn, web *labHTTP, sites labHTTPServices) {
	const workers = 16
	var requests [workers]int
	start := web.hits.Load()
	usage, duration, queries := web.mixedLoad(t, db, workers, func(i int) error {
		requests[i]++
		path := fmt.Sprintf("/churn/%d/%d", i, requests[i])
		return web.request(t.Context(), sites.anonymous, path, "", http.StatusOK)
	})
	total := 0
	for _, n := range requests {
		total += n
	}
	if got := web.hits.Load() - start; got != int64(total) {
		t.Fatal("unexpected HTTPS target count", got, total)
	}
	t.Logf("ecs_churn workers=%d cpu_pct=%.1f requests_s=%.1f queries=%d p50=%s p95=%s p99=%s", workers, usage, float64(total)/duration.Seconds(), len(queries), exactLatencyPercentile(queries, 50), exactLatencyPercentile(queries, 95), exactLatencyPercentile(queries, 99))
}

func (web *labHTTP) mixedLoad(t *testing.T, db *pgx.Conn, workers int, operation func(int) error) (float64, time.Duration, []time.Duration) {
	var queries []time.Duration
	usage, duration := web.load(t, workers+1, func(i int) error {
		if i < workers {
			return operation(i)
		}
		before := time.Now()
		call, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		var x int
		if err := db.QueryRow(call, "SELECT 1").Scan(&x); err != nil || x != 1 {
			return fmt.Errorf("probe result %d: %v", x, err)
		}
		queries = append(queries, time.Since(before))
		return nil
	})
	slices.Sort(queries)
	return usage, duration, queries
}

// open at most 16 new sockets at a time. retain each target socket across
// steps and verify an echo on every stream, not just the upgrade response.
func measureLabCapacity(t *testing.T, f *privateSeparatedFixture, db *pgx.Conn, web *labHTTP, sites labHTTPServices) {
	ctx := t.Context()
	dial := web.client.Transport.(*http.Transport).DialContext
	hostname := strings.TrimPrefix(sites.anonymous, "https://")
	visitors := make([]publicUpgradeVisitor, 4096)
	defer func() {
		for _, v := range visitors {
			if v.connection != nil {
				_ = v.connection.Close()
			}
		}
	}()
	prev := web.nextSample(t)
	t.Logf("ecs_baseline cpu_units=%d rss_mib=%.1f fds=%d", *labCPU, float64(prev.rss)/(1<<20), prev.fds)
	count := 0
	for _, goal := range []int{100, 250, 500, 750, 1000, 1250, 1500, 2000, 3000, 4096} {
		start := time.Now()
		for count < goal {
			end := min(goal, count+16)
			errs := make([]error, end-count)
			var group sync.WaitGroup
			for i := count; i < end; i++ {
				group.Go(func() {
					visitors[i], errs[i-count] = openPublicUpgrade(ctx, dial, f.visitorRoots, hostname, "/"+strconv.Itoa(i))
				})
			}
			group.Wait()
			for i, err := range errs {
				if err != nil {
					t.Fatalf("capacity step=%d visitor=%d retained=%d: %v", goal, count+i, web.upgrades.active.Load(), err)
				}
			}
			count = end
			// leave headroom for kernel memory, the Go heap and new work.
			select {
			case sample := <-web.samples:
				if sample.nearLimit() {
					t.Logf("ecs_capacity stopped at memory guard visitors=%d rss_mib=%.1f fds=%d", count, float64(sample.rss)/(1<<20), sample.fds)
					return
				}
			default:
			}
		}
		ramp := time.Since(start)
		baseline := web.nextSample(t)
		idle := web.nextSample(t)
		if web.upgrades.active.Load() != int32(count) {
			t.Fatal("lost target connections", count, web.upgrades.active.Load())
		}
		t.Logf("ecs_idle visitors=%d ramp=%s ramp_cpu_pct=%.1f idle_cpu_pct=%.1f rss_mib=%.1f fds=%d", count, ramp, baseline.cpu(prev), idle.cpu(baseline), float64(idle.rss)/(1<<20), idle.fds)
		if idle.nearLimit() {
			t.Log("stopping at publisher memory guard")
			return
		}
		const workers = 16
		var ops [workers]int
		usage, duration, latencies := web.mixedLoad(t, db, workers, func(i int) error {
			// give each worker a disjoint range of sockets.
			first, end := i*count/workers, (i+1)*count/workers
			index := first + ops[i]%(end-first)
			ops[i]++
			return visitors[index].echo(strconv.Itoa(index) + "\n")
		})
		total := 0
		for i, n := range ops {
			if n < (i+1)*count/workers-i*count/workers {
				t.Fatal("did not exercise every visitor")
			}
			total += n
		}
		web.upgrades.requireOpen(t)
		prev = web.nextSample(t)
		t.Logf("ecs_active visitors=%d cpu_pct=%.1f rss_mib=%.1f echoes_s=%.1f queries=%d p50=%s p95=%s p99=%s", count, usage, float64(prev.rss)/(1<<20), float64(total)/duration.Seconds(), len(latencies), exactLatencyPercentile(latencies, 50), exactLatencyPercentile(latencies, 95), exactLatencyPercentile(latencies, 99))
		if prev.nearLimit() {
			t.Log("stopping at publisher memory guard")
			return
		}
	}
}
