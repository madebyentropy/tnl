package stream_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgxpool"
	connectorruntime "github.com/madebyentropy/tnl/internal/connector/runtime"
	"github.com/madebyentropy/tnl/pkg/tnl"
)

func runGoDatabaseSmoke(t *testing.T, handle string, backend *databaseSmokeBackend, protocol string) {
	t.Helper()
	t.Setenv("TNL_CONNECTION_HANDLE", handle)
	t.Setenv("TNL_PATH_SELECTION", "")
	t.Setenv("TNL_TOKEN", "")
	if err := os.Unsetenv("TNL_TOKEN"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	env, err := tnl.OpenEnvironment(ctx, "production", tnl.EnvironmentOptions{
		Project: "fixture/driver-fixture", Services: map[string]string{"database": protocol},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := env.Close(); err != nil {
			t.Error(err)
		}
	}()
	const pin = "p-abcdefghijkl"
	pinned, err := env.Connect(ctx, "database", tnl.ConnectOptions{Publisher: pin})
	if err != nil || pinned.Publisher != pin || pinned.TLS == nil || pinned.TLS.InsecureSkipVerify {
		t.Fatal("missing verified publisher connection", err)
	}
	regular, err := env.Connect(ctx, "database")
	if err != nil || regular.Port == pinned.Port || regular.Publisher != "" || regular.TLS == nil || regular.TLS.ServerName != pinned.TLS.ServerName {
		t.Fatal("ordinary connection reused a pinned listener", err)
	}
	if _, err := env.Connect(ctx, "database", tnl.ConnectOptions{Publisher: "p-abcdefghijkm"}); err == nil {
		t.Fatal("missing publisher fell back to a ready listener")
	}
	if protocol == "mysql" {
		config := mysql.NewConfig()
		config.Net, config.Addr, config.TLS = "tcp", pinned.Address(), pinned.TLS
		config.User, config.Passwd, config.DBName = "tnl_client", "testpass", "tnl_fixture"
		driver, err := mysql.NewConnector(config)
		if err != nil {
			t.Fatal(err)
		}
		db := sql.OpenDB(driver)
		defer db.Close()
		var name, cipher string
		if err := db.QueryRowContext(ctx, "SHOW SESSION STATUS LIKE 'Ssl_cipher'").Scan(&name, &cipher); err != nil || cipher == "" {
			t.Fatal("missing verified MySQL connection", err)
		}
		return
	}
	draining := make(chan *pgxpool.Pool, 1)
	deadline := time.Now().UTC().Add(time.Hour)
	factory, err := tnl.NewClient(env, "database", tnl.ClientOptions[*pgxpool.Pool]{
		Create: func(ctx context.Context, settings tnl.Connection) (*pgxpool.Pool, error) {
			cfg, err := pgxpool.ParseConfig("user=tnl_client password=testpass dbname=tnl_fixture channel_binding=disable")
			if err != nil {
				return nil, err
			}
			cfg.MaxConns = 1
			cfg.ConnConfig.Host, cfg.ConnConfig.Port = settings.Host, uint16(settings.Port)
			cfg.ConnConfig.TLSConfig, cfg.ConnConfig.Fallbacks = settings.TLS, nil
			return pgxpool.NewWithConfig(ctx, cfg)
		},
		Close: func(pool *pgxpool.Pool) error { pool.Close(); return nil },
		Drain: func(pool *pgxpool.Pool, until time.Time) error {
			draining <- pool
			pool.Close()
			if !deadline.Equal(until) {
				return errors.New("changed withdrawal deadline")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	get := func() *pgxpool.Pool {
		t.Helper()
		pool, err := factory.Get(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return pool
	}
	first := get()
	backend.mu.Lock()
	backend.transport = "b"
	backend.mu.Unlock()
	other := get()
	backend.mu.Lock()
	backend.transport = "a"
	backend.mu.Unlock()
	if other == first || get() != first {
		t.Fatal("A/B/A did not retain the original pool")
	}
	tx, err := first.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.WithoutCancel(ctx))
	if _, err := tx.Exec(ctx, "CREATE TEMP TABLE original AS SELECT pg_backend_pid() AS pid"); err != nil {
		t.Fatal(err)
	}
	backend.mu.Lock()
	backend.handoff = &connectorruntime.Handoff{Sequence: 1, DrainUntil: deadline}
	backend.mu.Unlock()
	replacement := get()
	if replacement == first || replacement == other || get() != replacement {
		t.Fatal("withdrawal did not rotate exactly one pool")
	}
	select {
	case pool := <-draining:
		if pool != first {
			t.Fatal("drained an unrelated transport")
		}
	case <-ctx.Done():
		t.Fatal("no drain while a transaction was open")
	}
	var old, current, next int
	var secure bool
	if err := replacement.QueryRow(ctx, "SELECT pid, ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()").Scan(&next, &secure); err != nil || !secure {
		t.Fatal("replacement PostgreSQL connection", err)
	}
	if err := tx.QueryRow(ctx, "SELECT pid, pg_backend_pid() FROM original").Scan(&old, &current); err != nil || old != current || old == next {
		t.Fatal("lost the original transaction or reused its backend", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Logf("pgx committed on backend %d while new work used backend %d", old, next)
}
