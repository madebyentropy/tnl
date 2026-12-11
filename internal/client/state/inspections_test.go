package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/madebyentropy/tnl/internal/observability"
	"github.com/madebyentropy/tnl/internal/observability/inspection"
)

func TestInspectionProtocolStorageAndFilterContracts(t *testing.T) {
	state, err := Open(t.Context(), filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	project := t.TempDir()
	now := time.Now().UTC()
	for _, protocol := range []inspection.Protocol{inspection.HTTP, inspection.Postgres, inspection.MySQL, inspection.Redis} {
		record := InspectionRecord{Protocol: protocol, ReceivedAt: now, Origin: "tnl"}
		switch protocol {
		case inspection.HTTP:
			record.Method, record.Path, record.Status, record.Result = "GET", "/health", 200, inspection.ResultOK
		case inspection.Redis:
			record.RedisCommand, record.Result = "PING", inspection.ResultOK
		default:
			record.Operation, record.Result = inspection.OperationQuery, inspection.ResultOK
		}
		if err := state.saveInspection(t.Context(), "tun_test", project, project, project, "service", record, testInspectionPolicy()); err != nil {
			t.Fatal(err)
		}
	}
	missingProtocol := InspectionRecord{ReceivedAt: now, Method: "GET", Path: "/health", Status: 200, Origin: "local_service"}
	if err := state.saveInspection(t.Context(), "tun_test", project, project, project, "service", missingProtocol, testInspectionPolicy()); err == nil {
		t.Fatal("accepted HTTP observation without an explicit protocol")
	}
	filter := InspectionFilter{Project: project, SharedProject: project, Limit: 10}
	items, err := state.ListInspections(t.Context(), filter)
	if err != nil || len(items) != 4 {
		t.Fatalf("empty protocol filter = %d, %v", len(items), err)
	}
	for index, protocol := range []inspection.Protocol{inspection.HTTP, inspection.Postgres, inspection.MySQL, inspection.Redis} {
		var stored string
		if err := state.db.QueryRowContext(t.Context(), `SELECT service_protocol FROM inspections WHERE number = ?`, index+1).Scan(&stored); err != nil || stored != string(protocol) {
			t.Fatalf("stored protocol = %q, %v", stored, err)
		}
		filter.Protocol = protocol
		items, err := state.ListInspections(t.Context(), filter)
		if err != nil || len(items) != 1 || items[0].Protocol != protocol {
			t.Fatalf("typed filter %s = %+v, %v", protocol, items, err)
		}
		data, err := json.Marshal(items[0])
		if err != nil || !strings.Contains(string(data), `"protocol":"`+string(protocol)+`"`) {
			t.Fatalf("protocol JSON = %s, %v", data, err)
		}
	}
	for _, protocol := range []inspection.Protocol{"tcp", "kubernetes", "HTTP", "unknown"} {
		filter.Protocol = protocol
		if _, err := state.ListInspections(t.Context(), filter); err == nil {
			t.Fatalf("accepted unsupported filter %q", protocol)
		}
		if err := state.saveInspection(t.Context(), "tun_test", project, project, project, "service", InspectionRecord{Protocol: protocol, ReceivedAt: now}, testInspectionPolicy()); err == nil {
			t.Fatalf("accepted unsupported observation %q", protocol)
		}
	}
}

func testInspectionPolicy() inspection.Policy {
	return inspection.Policy{Retention: inspection.DefaultRetention, MaxBytes: inspection.DefaultMaxBytes}
}

func TestHTTPInspectionPersistsCompletionErrorsIndependentlyOfStatus(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "state")
	state, err := Open(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	project := t.TempDir()
	now := time.Now().UTC()
	var original [2]observability.NetworkPath
	for index, result := range []inspection.Result{inspection.ResultOK, inspection.ResultError} {
		summary := inspection.Summary{Protocol: inspection.HTTP, ReceivedAt: now.Add(time.Duration(index) * time.Millisecond),
			Method: http.MethodGet, Path: "/response", Status: http.StatusOK, Origin: "local_service", Result: result}
		// historical evidence is not refreshed or expired when it is read.
		at := now.Add(-2 * time.Hour)
		path := observability.NetworkPath{Version: 2, AccessPath: []string{"public", "connector"}[index],
			ServiceID: "service", ServiceRunID: "run", VisitorConnectionID: "visitor-" + string(rune('a'+index)),
			TraceParent:        "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01",
			PublisherRTTMillis: 60_001.125, PublisherRTTObservedAt: at}
		if index == 0 {
			path.IngressID, path.IngressRunID, path.IngressRegion = "ingress", "ingress-run", "aws:us-east-1"
		}
		for slot, direction := range []*observability.NetworkDirection{&path.ToPublisher, &path.FromPublisher} {
			*direction = observability.NetworkDirection{Delivery: "relay", ObservedAt: at.Add(-time.Duration(slot+1) * time.Second),
				RelayServiceID: "relay-service-" + string(rune('a'+slot)), RelayID: "relay-" + string(rune('a'+slot)),
				RelayRunID: "relay-run-" + string(rune('a'+slot)), RelayRegion: []string{"aws:us-west-1", "aws:eu-west-1"}[slot],
				PublisherConnectionID: "connection-" + string(rune('a'+slot)), ConnectionSlot: uint8(slot),
				ConnectionAssignmentRevision: ^uint64(0) - uint64(slot),
				RelayPublisherTransport:      []string{"wss", "quic"}[slot], RelayPublisherRTTMillis: float64(20+slot) + 0.25,
				RelayPublisherRTTObservedAt: at.Add(-time.Duration(slot+3) * time.Second)}
			if index == 0 {
				direction.IngressRelayTransport, direction.IngressRelayRTTMillis, direction.IngressRelayRTTObservedAt =
					"quic", float64(10+slot)+0.125, at.Add(-time.Duration(slot+5)*time.Second)
			} else {
				direction.ConnectorRelayTransport, direction.ConnectorRelayRTTMillis, direction.ConnectorRelayRTTObservedAt =
					"wss", float64(10+slot)+0.125, at.Add(-time.Duration(slot+5)*time.Second)
			}
		}
		original[index], summary.NetworkPath = path, &path
		record := InspectionRecordFromSummary(summary)
		if record.Result != result {
			t.Fatal("completion result was discarded before persistence")
		}
		if err := state.saveInspection(t.Context(), "tun_test", project, project, project, "web", record, testInspectionPolicy()); err != nil {
			t.Fatal(err)
		}
	}
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	state = reopened
	for index, result := range []inspection.Result{inspection.ResultOK, inspection.ResultError} {
		items, err := state.ListInspections(t.Context(), InspectionFilter{Project: project, SharedProject: project,
			Protocol: inspection.HTTP, Status: http.StatusOK, Result: result, Limit: 1})
		if err != nil || len(items) != 1 || items[0].Number != int64(index+1) || items[0].Result != result {
			t.Fatal("HTTP completion filtering used status or limited before filtering", items, err)
		}
		stored, err := state.GetInspection(t.Context(), project, int64(index+1))
		if err != nil || stored.Status != http.StatusOK || stored.Result != result {
			t.Fatal("stored HTTP completion result changed", stored, err)
		}
		for _, item := range []InspectionRecord{stored, items[0]} {
			if item.NetworkPath == nil || *item.NetworkPath != original[index] {
				t.Fatal("reopened inspection changed the original complete path", item.NetworkPath, original[index])
			}
		}
	}
	for _, result := range []inspection.Result{"", "unknown"} {
		record := InspectionRecord{Protocol: inspection.HTTP, ReceivedAt: now, Method: http.MethodGet, Path: "/",
			Status: http.StatusOK, Origin: "local_service", Result: result}
		if err := state.saveInspection(t.Context(), "tun_test", project, project, project, "web", record, testInspectionPolicy()); err == nil {
			t.Fatal("accepted HTTP activity without an explicit completion result")
		}
	}
	if _, err := state.db.ExecContext(t.Context(), `UPDATE inspections SET status=500,result='ok'`); err == nil {
		t.Fatal("SQLite accepted a successful HTTP error status")
	}
	if _, err := state.db.ExecContext(t.Context(), `UPDATE inspections SET result=''`); err == nil {
		t.Fatal("SQLite accepted an absent HTTP completion result")
	}
}

func TestInspectionLegacyNetworkPathOmitsAmbiguousRTTOnRead(t *testing.T) {
	state, err := Open(t.Context(), filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	project := t.TempDir()
	now := time.Now().UTC()
	record := InspectionRecord{Protocol: inspection.HTTP, ReceivedAt: now, Method: http.MethodGet, Path: "/",
		Status: http.StatusOK, Origin: "local_service", Result: inspection.ResultOK}
	if err := state.saveInspection(t.Context(), "tun_test", project, project, project, "web", record, testInspectionPolicy()); err != nil {
		t.Fatal(err)
	}
	legacy := `{"version":1,"service_id":"service","visitor_connection_id":"visitor",
		"relay_id":"old-relay","publisher_rtt_ms":7,"publisher_rtt_observed_at":"` + now.Format(time.RFC3339Nano) + `"}`
	if _, err := state.db.ExecContext(t.Context(), `UPDATE inspections SET network_path = ?`, legacy); err != nil {
		t.Fatal(err)
	}
	stored, err := state.GetInspection(t.Context(), project, 1)
	if err != nil {
		t.Fatal(err)
	}
	items, err := state.ListInspections(t.Context(), InspectionFilter{Project: project, SharedProject: project, Limit: 1})
	if err != nil || len(items) != 1 {
		t.Fatal("legacy inspection was not readable", items, err)
	}
	for _, item := range []InspectionRecord{stored, items[0]} {
		path := item.NetworkPath
		if path == nil || path.Version != 1 || path.ServiceID != "service" || path.VisitorConnectionID != "visitor" {
			t.Fatal("legacy inspection lost its version or correlation fields", path)
		}
		if path.PublisherRTTMillis != 0 || !path.PublisherRTTObservedAt.IsZero() ||
			path.ToPublisher != (observability.NetworkDirection{}) || path.FromPublisher != (observability.NetworkDirection{}) {
			t.Fatal("legacy inspection invented peer measurements", path)
		}
		wire, err := json.Marshal(item)
		if err != nil || strings.Contains(string(wire), `"publisher_rtt_`) {
			t.Fatal("legacy hop RTT escaped in inspection output", string(wire), err)
		}
	}
	var raw string
	if err := state.db.QueryRowContext(t.Context(), `SELECT network_path FROM inspections`).Scan(&raw); err != nil || raw != legacy {
		t.Fatal("reading an old observation rewrote saved evidence", raw, err)
	}
}

func TestInspectionNumbersAndTypedResultsAcrossWorktrees(t *testing.T) {
	state, err := Open(t.Context(), filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	primary := filepath.Join(t.TempDir(), "shop")
	project := filepath.Join(primary, "apps/web")
	otherWorktree := filepath.Join(t.TempDir(), "shop-feature", "apps/web")
	now := time.Now().UTC()
	for _, entry := range []struct {
		project string
		record  InspectionRecord
	}{
		{project, InspectionRecord{Protocol: inspection.HTTP, ReceivedAt: now, Method: "POST", Path: "/checkout", Status: 500,
			Origin: "local_service", Result: inspection.ResultError}},
		{otherWorktree, InspectionRecord{ReceivedAt: now.Add(time.Second), Protocol: "postgres",
			Origin: "tnl", Operation: inspection.OperationExecute, Result: inspection.ResultError, SQLState: "42703"}},
		{project, InspectionRecord{ReceivedAt: now.Add(2 * time.Second), Protocol: "mysql",
			Origin: "tnl", Operation: inspection.OperationQuery, Result: inspection.ResultOK, Rows: 2, ResultSets: 1}},
		{project, InspectionRecord{ReceivedAt: now.Add(3 * time.Second), Protocol: "redis",
			Origin: "tnl", RedisCommand: "PING", Result: inspection.ResultOK}},
	} {
		if err := state.saveInspection(t.Context(), "tun_test", primary, entry.project, project, "orders", entry.record, testInspectionPolicy()); err != nil {
			t.Fatal(err)
		}
	}
	filter := InspectionFilter{Project: project, SharedProject: project, Limit: 10, Result: inspection.ResultError}
	items, err := state.ListInspections(t.Context(), filter)
	if err != nil || len(items) != 1 || items[0].Number != 1 || items[0].Protocol != inspection.HTTP {
		t.Fatalf("current worktree errors = %+v, %v", items, err)
	}
	filter.AllWorktrees = true
	items, err = state.ListInspections(t.Context(), filter)
	if err != nil || len(items) != 2 || items[0].Number != 2 || items[0].Protocol != "postgres" || items[1].Number != 1 {
		t.Fatalf("linked worktree failures = %+v, %v", items, err)
	}
	filter.Result = inspection.ResultOK
	filter.Protocol = "mysql"
	items, err = state.ListInspections(t.Context(), filter)
	if err != nil || len(items) != 1 || items[0].Number != 3 || items[0].ResultSets != 1 || items[0].Rows != 2 {
		t.Fatalf("MySQL outcomes = %+v, %v", items, err)
	}
	show, err := state.GetInspection(t.Context(), primary, 2)
	if err != nil || show.SQLState != "42703" || show.Operation != inspection.OperationExecute {
		t.Fatalf("local SQL summary = %+v, %v", show, err)
	}
	filter.Protocol = "redis"
	filter.Method = ""
	items, err = state.ListInspections(t.Context(), filter)
	if err != nil || len(items) != 1 || items[0].Number != 4 || items[0].RedisCommand != "PING" || items[0].Result != inspection.ResultOK {
		t.Fatalf("Redis summary = %+v, %v", items, err)
	}
	invalid := InspectionRecord{Protocol: "redis", ReceivedAt: now, Origin: "tnl", Result: inspection.ResultOK, RedisCommand: "AUTH password"}
	if err := state.saveInspection(t.Context(), "tun_test", primary, project, project, "orders", invalid, testInspectionPolicy()); err == nil {
		t.Fatal("Redis inspection retained command arguments")
	}
	filter.Protocol = "mysql"
	if _, err := state.GetInspection(t.Context(), filepath.Join(t.TempDir(), "different"), 2); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("another checkout found inspection: %v", err)
	}
	filter.Method = "GET"
	if _, err := state.ListInspections(t.Context(), filter); err == nil {
		t.Fatal("MySQL method filter was accepted")
	}
}

func TestInspectionRetentionAndByteBudgetArePerServiceAndWorktree(t *testing.T) {
	state, err := Open(t.Context(), filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	project := t.TempDir()
	now := time.Now().UTC()
	state.now = func() time.Time { return now }
	short := inspection.Policy{Retention: time.Hour, MaxBytes: inspection.MinMaxBytes}
	long := inspection.Policy{Retention: 48 * time.Hour, MaxBytes: inspection.MinMaxBytes}
	observation := InspectionRecord{Protocol: inspection.HTTP, ReceivedAt: now, Method: "GET", Path: "/", Status: 200, Origin: "local_service", Result: inspection.ResultOK}
	if err := state.saveInspection(t.Context(), "tun_test", project, project, project, "web", observation, short); err != nil {
		t.Fatal(err)
	}
	if err := state.saveInspection(t.Context(), "tun_test", project, project, project, "orders", observation, long); err != nil {
		t.Fatal(err)
	}
	state.now = func() time.Time { return now.Add(2 * time.Hour) }
	if _, err := state.GetInspection(t.Context(), project, 1); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("short-lived inspection survived: %v", err)
	}
	if _, err := state.GetInspection(t.Context(), project, 2); err != nil {
		t.Fatalf("long-lived inspection expired early: %v", err)
	}
	state.now = func() time.Time { return now.Add(3 * time.Hour) }
	if err := state.saveInspection(t.Context(), "tun_test", project, project, project, "web", observation, short); err != nil {
		t.Fatal(err)
	}
	for index := range 150 {
		record := InspectionRecord{Protocol: inspection.HTTP, ReceivedAt: now.Add(time.Duration(index) * time.Second), Method: "GET",
			Path: "/" + strings.Repeat("x", 8<<10), Status: 200, Origin: "local_service", Result: inspection.ResultOK}
		if err := state.saveInspection(t.Context(), "tun_test", project, project, project, "orders", record, long); err != nil {
			t.Fatal(err)
		}
	}
	var size int64
	if err := state.db.QueryRowContext(context.Background(), `SELECT coalesce(sum(stored_bytes), 0) FROM inspections
		WHERE project_root = ? AND service = 'orders'`, project).Scan(&size); err != nil || size > long.MaxBytes {
		t.Fatalf("service inspection budget = %d, %v", size, err)
	}
	var accounted int64
	if err := state.db.QueryRowContext(t.Context(), `SELECT used_bytes FROM inspection_storage_usage
		WHERE project_root = ? AND service = 'orders'`, project).Scan(&accounted); err != nil || accounted != size {
		t.Fatalf("stored inspection byte accounting = %d, actual %d, %v", accounted, size, err)
	}
	if _, err := state.GetInspection(t.Context(), project, 2); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("oldest service inspection survived byte eviction: %v", err)
	}
	if _, err := state.GetInspection(t.Context(), project, 3); err != nil {
		t.Fatalf("other service was pruned by orders' budget: %v", err)
	}
	other := filepath.Join(t.TempDir(), "other-checkout")
	if err := state.saveInspection(t.Context(), "tun_other", other, other, project, "orders", observation, short); err != nil {
		t.Fatal(err)
	}
	if _, err := state.GetInspection(t.Context(), other, 1); err != nil {
		t.Fatalf("another worktree lost its service budget: %v", err)
	}
}
