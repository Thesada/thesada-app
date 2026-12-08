//go:build integration

package migrations_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"thesada.app/app/migrations"
	"thesada.app/app/pkg/db"
	"thesada.app/app/pkg/service/servicetest"
)

// assertRuntimeRoleShape checks the runtime role holds DML grants only.
// in: testing.T, superuser pool, base URL. out: none, t.Error per broken property.
func assertRuntimeRoleShape(t *testing.T, super *db.Pool, baseURL string) {
	t.Helper()
	ctx := context.Background()
	for _, c := range []struct {
		name, query string
		want        bool
	}{
		{"thesada_app is not a member of thesada_app_admin",
			`SELECT pg_has_role('thesada_app', 'thesada_app_admin', 'MEMBER')`, false},
		{"thesada_app cannot update user_passkeys (L34)",
			`SELECT has_table_privilege('thesada_app', 'user_passkeys', 'UPDATE')`, false},
		{"thesada_app_admin still updates user_passkeys",
			`SELECT has_table_privilege('thesada_app_admin', 'user_passkeys', 'UPDATE')`, true},
		{"thesada_app cannot read admin_audit",
			`SELECT has_table_privilege('thesada_app', 'admin_audit', 'SELECT')`, false},
		{"thesada_app_admin cannot delete admin_audit",
			`SELECT has_table_privilege('thesada_app_admin', 'admin_audit', 'DELETE')`, false},
		{"thesada_app writes devices",
			`SELECT has_table_privilege('thesada_app', 'devices', 'SELECT, INSERT, UPDATE, DELETE')`, true},
		{"thesada_app reads the hourly cagg",
			`SELECT has_table_privilege('thesada_app', 'device_telemetry_hourly', 'SELECT')`, true},
		{"thesada_app owns nothing",
			`SELECT EXISTS (SELECT 1 FROM pg_class WHERE relowner = 'thesada_app'::regrole)
			     OR EXISTS (SELECT 1 FROM pg_namespace WHERE nspowner = 'thesada_app'::regrole)
			     OR EXISTS (SELECT 1 FROM pg_proc WHERE proowner = 'thesada_app'::regrole)`, false},
		{"thesada_app cannot create in public",
			`SELECT has_schema_privilege('thesada_app', 'public', 'CREATE')`, false},
		{"no timescale job runs as thesada_app",
			`SELECT EXISTS (SELECT 1 FROM _timescaledb_config.bgw_job WHERE owner = 'thesada_app'::regrole)`, false},
	} {
		var got bool
		if err := super.QueryRow(ctx, c.query).Scan(&got); err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}

	// The privilege check above is the catalog view. This is the statement itself.
	app := servicetest.OpenAs(t, baseURL, "thesada_app")
	_, err := app.Exec(ctx, `UPDATE user_passkeys SET sign_count = sign_count WHERE false`)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Errorf("UPDATE user_passkeys as thesada_app: got %v, want permission denied (42501)", err)
	}
	if _, err := app.Exec(ctx, `SET ROLE thesada_app_admin`); err == nil {
		t.Error("SET ROLE thesada_app_admin as thesada_app succeeded, want refused")
	}
}

// TestRuntimeRole_FreshSchema migrates from scratch as the migrate role.
func TestRuntimeRole_FreshSchema(t *testing.T) {
	env := servicetest.Start(t)
	assertRuntimeRoleShape(t, env.Super, env.BaseURL)
}

// TestRuntimeRole_UpgradeFromRuntimeOwnedSchema migrates through 0050 the old
// way (thesada_app owns everything and is a member of thesada_app_admin), runs
// the production role split, then the rest as the migrate role.
func TestRuntimeRole_UpgradeFromRuntimeOwnedSchema(t *testing.T) {
	ctx := context.Background()
	super, baseURL := servicetest.StartPostgres(t)
	servicetest.BootstrapLegacyRoles(t, super)
	legacy := servicetest.OpenAs(t, baseURL, "thesada_app")
	if err := migrations.ApplyThrough(ctx, legacy, "0050_second_factor_hygiene"); err != nil {
		t.Fatalf("apply through 0050 as thesada_app: %v", err)
	}
	// Rows across chunks prove the reassign carried the chunks and their grants.
	if _, err := super.Exec(ctx, `
		INSERT INTO tenants (id, display_name) VALUES ('tenant-one', 'tenant one');
		INSERT INTO devices (tenant_id, device_id) VALUES ('tenant-one', 'd1');
		INSERT INTO device_telemetry (device_pk, metric, value_num, received_at)
		SELECT id, 'temp', 1, now() - make_interval(days => g)
		  FROM devices, generate_series(0, 3) g;`); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := legacy.Exec(ctx, `SELECT compress_chunk(c)
		FROM show_chunks('device_telemetry', older_than => interval '2 days') c`); err != nil {
		t.Fatalf("compress old chunks as thesada_app: %v", err)
	}

	// Migrating as thesada_app past 0050 must stop, not half-apply.
	if err := migrations.Apply(ctx, legacy); err == nil || !strings.Contains(err.Error(), "migrate role") {
		t.Fatalf("Apply as thesada_app after 0050: got %v, want the migrate role refusal", err)
	}
	legacy.Close()

	servicetest.SplitMigrateRole(t, super)
	migrator := servicetest.OpenAs(t, baseURL, servicetest.MigrateRole)
	if err := migrations.Apply(ctx, migrator); err != nil {
		t.Fatalf("Apply as %s: %v", servicetest.MigrateRole, err)
	}
	if err := migrations.Apply(ctx, migrator); err != nil {
		t.Fatalf("second Apply (idempotency): %v", err)
	}
	assertRuntimeRoleShape(t, super, baseURL)

	app := servicetest.OpenAs(t, baseURL, "thesada_app")
	var n int
	if err := app.QueryRow(ctx, `SELECT count(*) FROM device_telemetry`).Scan(&n); err != nil || n != 4 {
		t.Errorf("read device_telemetry as thesada_app: n=%d err=%v, want 4 rows", n, err)
	}
	if _, err := app.Exec(ctx, `
		INSERT INTO device_telemetry (device_pk, metric, value_num, received_at)
		SELECT id, 'temp', 2, now() - interval '30 days' FROM devices`); err != nil {
		t.Errorf("insert into a new chunk as thesada_app: %v", err)
	}
}
