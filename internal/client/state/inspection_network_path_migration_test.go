package state

import (
	"database/sql"
	"testing"
)

func TestInspectionNetworkPathUpgradePreservesExistingRows(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	migrations := clientMigrationFixture(t)
	delete(migrations, "00003_inspection_network_path.sql")
	delete(migrations, "00004_publisher_signing_algorithm.sql")
	if err := migrateClientSQLite(t.Context(), db, migrations, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(t.Context(), `INSERT INTO inspections
		(number,primary_checkout_root,tunnel_id,project_root,shared_project_root,service,service_protocol,
		 received_at,expires_at,stored_bytes,method,path,status,duration_ms,origin,result)
		VALUES (7,'/project','tun_saved','/project','/project','web','http',1,2,300,'GET','/saved',200,1,'local_service','ok')`); err != nil {
		t.Fatal(err)
	}
	if err := migrateClientSQLite(t.Context(), db, clientMigrationFixture(t), schemaVersion); err != nil {
		t.Fatal(err)
	}
	var path, network string
	var number, bytes int
	if err := db.QueryRowContext(t.Context(), `SELECT number,path,network_path,stored_bytes FROM inspections`).Scan(&number, &path, &network, &bytes); err != nil ||
		number != 7 || path != "/saved" || network != "" || bytes != 300 {
		t.Fatal("inspection upgrade rewrote existing observations", number, path, network, bytes, err)
	}
}
