//go:build integration

package servicetest

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"thesada.app/app/migrations"
	"thesada.app/app/pkg/config"
	"thesada.app/app/pkg/db"
	"thesada.app/app/pkg/service"
)

// Env is a fully migrated, role-scoped test database plus a Services bundle
// wired to it. Service tests drive Services for the code under test and use
// Super (the RLS-bypassing superuser pool) to seed and assert out-of-band.
type Env struct {
	BaseURL string   // superuser base connection URL
	Super   *db.Pool // superuser pool - bypasses RLS, used for seeding
	Pools   db.Pools // App / Admin role-scoped pools
	// MQTTRole is the ingest role's pool. Not part of Pools because ingest is
	// not routed through it; kept so its grants stay covered.
	MQTTRole *db.Pool
	// Migrate is the migrate role's pool, for tests that rerun one migration.
	Migrate  *db.Pool
	Services *service.Services
	Cfg      *config.Config
}

// tmplName holds the migrated schema each Start clones into dbName.
const tmplName = "thesada_tmpl"

// shared is one migrated container per test binary. Ryuk reaps it on exit.
// Without Ryuk each Start runs its own, which its cleanup terminates.
var shared struct {
	once    sync.Once
	baseURL string
	err     error
}

// migrateTemplate brings up a container with start, migrates dbName as the
// production migrate role, finalizes the role logins and grants, then turns
// dbName into the template. Same steps Start ran per test before.
// in: testing.T (for logs), start. out: base URL, error.
func migrateTemplate(t *testing.T, start func() (string, error)) (string, error) {
	ctx := context.Background()
	baseURL, err := startRetry(t, start)
	if err != nil {
		return "", fmt.Errorf("start timescaledb container: %w", err)
	}
	super, err := db.Open(ctx, baseURL)
	if err != nil {
		return "", fmt.Errorf("open superuser pool: %w", err)
	}
	defer super.Close()
	if err := provision(ctx, super); err != nil {
		return "", err
	}
	if err := bootstrapProdRoles(ctx, super); err != nil {
		return "", err
	}
	migrator, err := openAs(ctx, baseURL, MigrateRole)
	if err != nil {
		return "", err
	}
	err = migrations.Apply(ctx, migrator)
	migrator.Close()
	if err != nil {
		return "", fmt.Errorf("apply migrations as %s: %w", MigrateRole, err)
	}

	// 0013 created thesada_app_admin / thesada_app_mqtt as NOLOGIN. Grant LOGIN
	// + password so the test can open pools as them. No table grants: 0051 sets
	// them, and a blanket grant would undo a migration's REVOKE.
	if _, err := super.Exec(ctx, `
		ALTER ROLE thesada_app_admin LOGIN PASSWORD '`+rolePassword+`';
		ALTER ROLE thesada_app_mqtt  LOGIN PASSWORD '`+rolePassword+`';`,
	); err != nil {
		return "", fmt.Errorf("finalize role logins + app grants: %w", err)
	}
	super.Close()

	admin, err := openDB(ctx, baseURL, "postgres")
	if err != nil {
		return "", err
	}
	defer admin.Close()
	if _, err := admin.Exec(ctx, `ALTER DATABASE `+dbName+` RENAME TO `+tmplName); err != nil {
		return "", fmt.Errorf("make template: %w", err)
	}
	return baseURL, nil
}

// cloneSeq numbers the databases Start clones, so each Start gets its own.
// cloneMu keeps one CREATE DATABASE from the template at a time.
var (
	cloneSeq atomic.Uint64
	cloneMu  sync.Mutex
)

// cloneTemplate creates database name as a fresh copy of the template, with the
// template's owner and database ACL (0001 grants CONNECT on dbName), and drops
// it when t ends. in: testing.T, base URL, name. out: error.
func cloneTemplate(t *testing.T, baseURL, name string) error {
	ctx := context.Background()
	admin, err := openDB(ctx, baseURL, "postgres")
	if err != nil {
		return err
	}
	defer admin.Close()
	// Registered before the pools, so it runs after they close.
	t.Cleanup(func() {
		if admin, err := openDB(ctx, baseURL, "postgres"); err == nil {
			_, _ = admin.Exec(ctx, `DROP DATABASE IF EXISTS `+name+` WITH (FORCE)`)
			admin.Close()
		}
	})
	cloneMu.Lock()
	defer cloneMu.Unlock()
	for _, q := range []string{
		`CREATE DATABASE ` + name + ` TEMPLATE ` + tmplName + ` OWNER ` + MigrateRole,
		`UPDATE pg_database SET datacl = (SELECT datacl FROM pg_database WHERE datname = '` + tmplName + `') WHERE datname = '` + name + `'`,
	} {
		if _, err := admin.Exec(ctx, q); err != nil {
			return fmt.Errorf("clone template: %w", err)
		}
	}
	return nil
}

// sharedOrOwn is the binary's shared migrated container, or one for t alone when
// Ryuk is disabled. in: testing.T. out: base URL, error.
func sharedOrOwn(t *testing.T) (string, error) {
	if testcontainers.ReadConfig().Config.RyukDisabled {
		return migrateTemplate(t, func() (string, error) { return startOnce(t, postgres.Run) })
	}
	shared.once.Do(func() {
		shared.baseURL, shared.err = migrateTemplate(t, func() (string, error) { return startOnce(nil, postgres.Run) })
	})
	return shared.baseURL, shared.err
}

// Start gives the test a fully migrated database, opens the three role-scoped
// pools, and builds a Services bundle against them. The container and the
// migrations run once per test binary, once per Start without Ryuk. Each Start
// gets its own fresh copy of the migrated database, so tests may run in parallel.
//
// in: testing.T. out: ready *Env. All resources are released via t.Cleanup.
func Start(t *testing.T) *Env {
	t.Helper()
	ctx := context.Background()

	serverURL, err := sharedOrOwn(t)
	if err != nil {
		t.Fatalf("timescaledb: %v", err)
	}
	name := fmt.Sprintf("%s_%d", dbName, cloneSeq.Add(1))
	if err := cloneTemplate(t, serverURL, name); err != nil {
		t.Fatal(err)
	}
	baseURL, err := dbURL(serverURL, name)
	if err != nil {
		t.Fatal(err)
	}
	super, err := db.Open(ctx, baseURL)
	if err != nil {
		t.Fatalf("open superuser pool: %v", err)
	}
	t.Cleanup(super.Close)

	// Opened but not wired into Pools: proves the ingest role exists and can
	// log in with its grants intact, which is what routing will need.
	var mqttPool, migratePool *db.Pool
	pools := db.Pools{}
	for _, p := range []struct {
		role string
		dst  **db.Pool
	}{
		{"thesada_app", &pools.App},
		{"thesada_app_admin", &pools.Admin},
		{"thesada_app_mqtt", &mqttPool},
		{MigrateRole, &migratePool},
	} {
		dsn, err := roleURL(baseURL, p.role)
		if err != nil {
			t.Fatalf("build %s URL: %v", p.role, err)
		}
		pool, err := db.Open(ctx, dsn)
		if err != nil {
			t.Fatalf("open %s pool: %v", p.role, err)
		}
		*p.dst = pool
		t.Cleanup(pool.Close)
	}

	// Minimal config: enough for service.New + the bits service methods read.
	// Extend per-test as specific methods demand more fields.
	//
	// DeviceConfigKEK is set so the harness models the feature-ON steady state
	// (device-config secrets enabled): TenantService.Create then provisions a
	// per-tenant DEK, and SecretService round-trips. It is a deterministic
	// test-only base64 32-byte key, never a real deployment key.
	cfg := &config.Config{
		CookieSecret:      "servicetest-cookie-secret-32-bytes-min",
		CLIRequestTimeout: 30 * time.Second,
		CADir:             t.TempDir(),
		DeviceConfigKEK:   "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
		WebAuthnRPID:      PasskeyRPID,
		WebAuthnOrigins:   []string{PasskeyOrigin},
	}

	services, err := service.New(cfg, pools)
	if err != nil {
		t.Fatalf("build services: %v", err)
	}

	return &Env{
		BaseURL:  baseURL,
		Super:    super,
		Pools:    pools,
		MQTTRole: mqttPool,
		Migrate:  migratePool,
		Services: services,
		Cfg:      cfg,
	}
}

// SeedTenant inserts a tenant row through the superuser pool (bypassing RLS).
// Most service fixtures start from a tenant; this keeps that one-liner.
// in: testing.T, env, tenant slug. out: none; t.Fatal on failure.
func (e *Env) SeedTenant(t *testing.T, tenantID string) {
	t.Helper()
	if _, err := e.Super.Exec(context.Background(),
		`INSERT INTO tenants (id, display_name) VALUES ($1, $2)`,
		tenantID, "servicetest "+tenantID); err != nil {
		t.Fatalf("seed tenant %q: %v", tenantID, err)
	}
}

// Truncate empties the named tables (CASCADE) via the superuser pool, for tests
// that want a clean slate between subtests without a full container restart.
// in: testing.T, env, table names. out: none; t.Fatal on failure.
func (e *Env) Truncate(t *testing.T, tables ...string) {
	t.Helper()
	for _, tbl := range tables {
		// Table names are test-controlled constants, not request input: pgx
		// cannot bind a SQL identifier as a parameter, so concatenation is the
		// only option and is safe here.
		if _, err := e.Super.Exec(context.Background(),
			`TRUNCATE TABLE `+tbl+` CASCADE`); err != nil {
			t.Fatalf("truncate %q: %v", tbl, err)
		}
	}
}

// The relying party the test config uses, for webauthntest authenticators.
const (
	PasskeyRPID   = "app.thesada.test"
	PasskeyOrigin = "https://app.thesada.test"
)
