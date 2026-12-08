// Auto-extracted from service.go on 2026-05-05.
// Lives in package service. Imports cleaned by goimports.
package service

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"thesada.app/app/pkg/config"
	"thesada.app/app/pkg/db"
)

// ---------------------------------------------------------------------------
// TenantService - tenant CRUD + slug validation + in-memory slug cache.
// ---------------------------------------------------------------------------

// TenantService handles the tenants table and maintains a small in-memory
// slug-existence cache so that the MQTT ingest hot path does not hit the db
// on every incoming message. Cache is refreshed on Create/Delete and on a
// background Refresh() call at startup.
//
// RLS: the tenants table deliberately has NO row-level security -
// it is cross-tenant by definition (0016 leaves it ungated). Every DB
// method here is therefore a cross-tenant operation and runs under
// db.WithAdminAudit on the BYPASSRLS pool so the access is audit-logged in
// one place. UsageAny reads users, devices, alerts and subscriptions (which DO
// have RLS) across the tenant boundary for the super-admin pages - same treatment.
type TenantService struct {
	cfg     *config.Config
	pools   db.Pools
	secrets *SecretService // provisions the per-tenant DEK at Create; nil-safe when the feature is off

	mu    sync.RWMutex
	slugs map[string]struct{}
}

// Tenant is the exported shape of a tenants row.
type Tenant struct {
	ID          string // slug, immutable, also the PK
	DisplayName string
	UUID        uuid.UUID // secondary key for future external refs
	CreatedAt   time.Time
}

// reservedSlugs mirrors the database CHECK constraint so we can reject at the
// handler layer with a friendly error instead of letting the db throw.
var reservedSlugs = map[string]bool{
	"admin": true, "system": true, "api": true, "provision": true,
	"status": true, "info": true, "sensor": true, "alert": true,
	"cli": true, "cmd": true, "homeassistant": true,
}

// slugPattern mirrors the tenants_id_slug_format db CHECK.
var slugPattern = regexp.MustCompile(`^[a-z0-9-]{3,32}$`)

// ErrInvalidSlug means the proposed slug did not pass the regex.
var ErrInvalidSlug = errors.New("slug must match [a-z0-9-]{3,32}")

// ErrReservedSlug means the proposed slug is on the reserved list.
var ErrReservedSlug = errors.New("slug is reserved")

// ErrSlugTaken means a tenant with this slug already exists.
var ErrSlugTaken = errors.New("slug already in use")

// ErrTenantProtected means the caller tried to delete a tenant that must not
// be removed (default, or the acting super-admin's current tenant).
var ErrTenantProtected = errors.New("tenant is protected")

// ErrTenantHasDevices means a device row still belongs to the tenant. Devices
// leave through the device delete path, never by tenant cascade.
var ErrTenantHasDevices = errors.New("tenant still has devices")

// ErrTenantChanged means the slug no longer names the tenant the caller saw:
// it was deleted, or deleted and created again.
var ErrTenantChanged = errors.New("tenant changed since it was read")

// ErrTenantHasSuperAdmins means a super-admin user is homed in the tenant. The
// users FK cascades, so deleting it would delete those accounts.
var ErrTenantHasSuperAdmins = errors.New("tenant holds a super-admin user")

// ValidateSlug runs the regex and reserved-slug checks with no db round-trip.
// in: proposed slug. out: nil on ok, ErrInvalidSlug / ErrReservedSlug.
func ValidateSlug(slug string) error {
	if !slugPattern.MatchString(slug) {
		return ErrInvalidSlug
	}
	if reservedSlugs[slug] {
		return ErrReservedSlug
	}
	return nil
}

// Refresh loads every tenant slug into the in-memory cache. Call at startup
// and after any external schema change. Create/Delete update the cache in
// place so manual calls should be rare.
// out: error on db failure.
func (s *TenantService) Refresh() error {
	ctx := context.Background()
	fresh := make(map[string]struct{}, 8)
	err := db.WithAdminAudit(ctx, s.pools.Admin, "tenant.refresh", func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id FROM tenants`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			fresh[id] = struct{}{}
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.slugs = fresh
	s.mu.Unlock()
	return nil
}

// ExistsBySlug returns true if the slug is a known tenant. Hot-path lookup
// used by MQTT ingest to reject unknown 4-tier topic prefixes cheaply.
// in: slug. out: true if cached.
func (s *TenantService) ExistsBySlug(slug string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.slugs[slug]
	return ok
}

// List returns every tenant in slug order.
// out: []Tenant, error.
func (s *TenantService) List() ([]Tenant, error) {
	const query = `SELECT id, display_name, uuid, created_at FROM tenants ORDER BY id`
	ctx := context.Background()
	var out []Tenant
	err := db.WithAdminAudit(ctx, s.pools.Admin, "tenant.list", func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, query)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t Tenant
			if err := rows.Scan(&t.ID, &t.DisplayName, &t.UUID, &t.CreatedAt); err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Get returns a single tenant by slug or ErrNotFound.
// in: slug. out: *Tenant, error.
func (s *TenantService) Get(slug string) (*Tenant, error) {
	const query = `SELECT id, display_name, uuid, created_at FROM tenants WHERE id = $1`
	ctx := context.Background()
	var t Tenant
	err := db.WithAdminAudit(ctx, s.pools.Admin, "tenant.get", func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, query, slug).Scan(
			&t.ID, &t.DisplayName, &t.UUID, &t.CreatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &t, nil
}

// Create inserts a new tenant row after app-side slug validation. The db
// CHECK constraints are a second line of defense: if the app-side validation
// ever drifts from the regex/reserved list, the constraint still rejects.
// in: slug, display_name. out: *Tenant, error.
func (s *TenantService) Create(slug, displayName string) (*Tenant, error) {
	if err := ValidateSlug(slug); err != nil {
		return nil, err
	}
	if displayName == "" {
		displayName = slug
	}
	const query = `
		INSERT INTO tenants (id, display_name) VALUES ($1, $2)
		RETURNING id, display_name, uuid, created_at`
	ctx := context.Background()
	var t Tenant
	err := db.WithAdminAudit(ctx, s.pools.Admin, "tenant.create", func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, query, slug, displayName).Scan(
			&t.ID, &t.DisplayName, &t.UUID, &t.CreatedAt); err != nil {
			return err
		}
		// Seal the per-tenant device-config-secrets DEK in the same tx so a
		// tenant never exists without one while the feature is on. No-op when
		// off. Runs on the admin (BYPASSRLS) pool, so the tenant_dek RLS policy
		// is bypassed - correct, this is the row that policy will later gate.
		if s.secrets != nil {
			if err := s.secrets.ProvisionTenantDEKTx(ctx, tx, slug); err != nil {
				return fmt.Errorf("provision tenant DEK: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		// pg unique_violation = 23505. Wrap as ErrSlugTaken for the handler.
		if strings.Contains(err.Error(), "tenants_pkey") {
			return nil, ErrSlugTaken
		}
		return nil, err
	}
	s.mu.Lock()
	if s.slugs == nil {
		s.slugs = make(map[string]struct{})
	}
	s.slugs[slug] = struct{}{}
	s.mu.Unlock()
	return &t, nil
}

// TenantUsage is one tenant's counts on the admin pages.
type TenantUsage struct {
	Users        int
	Devices      int
	RecentAlerts int // stored in the last day
	Subscribers  int // users with a subscription on an enabled, confirmed channel
}

// tenantUsageQuery counts every tenant at once, so the admin pages cost one round trip.
const tenantUsageQuery = `
	SELECT t.id, coalesce(uc.n, 0), coalesce(dc.n, 0), coalesce(ac.n, 0), coalesce(sc.n, 0)
	FROM tenants t
	LEFT JOIN (SELECT tenant_id, count(*) AS n FROM users GROUP BY tenant_id) uc ON uc.tenant_id = t.id
	LEFT JOIN (SELECT tenant_id, count(*) AS n FROM devices GROUP BY tenant_id) dc ON dc.tenant_id = t.id
	LEFT JOIN (SELECT dv.tenant_id, count(*) AS n FROM device_alerts al
	           JOIN devices dv ON dv.id = al.device_pk
	           WHERE al.received_at > now() - interval '24 hours'
	           GROUP BY dv.tenant_id) ac ON ac.tenant_id = t.id
	LEFT JOIN (SELECT u.tenant_id, count(DISTINCT s.user_id) AS n FROM alert_subscriptions s
	           JOIN users u ON u.id = s.user_id
	           JOIN notification_channels c ON c.id = s.channel_id AND c.enabled AND ` + channelConfirmedSQL + `
	           WHERE ` + subCoversPaired + `
	           GROUP BY u.tenant_id) sc ON sc.tenant_id = t.id`

// UsageAny returns the usage counts of every tenant. Cross-tenant BY DESIGN,
// callers must be behind RequireSuperAdmin.
// in: ctx. out: usage by tenant slug, error.
func (s *TenantService) UsageAny(ctx context.Context) (map[string]TenantUsage, error) {
	out := map[string]TenantUsage{}
	err := db.WithAdminAudit(ctx, s.pools.Admin, "tenant.usage", func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, tenantUsageQuery)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var slug string
			var u TenantUsage
			if err := rows.Scan(&slug, &u.Users, &u.Devices, &u.RecentAlerts, &u.Subscribers); err != nil {
				return err
			}
			out[slug] = u
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("tenant usage: %w", err)
	}
	return out, nil
}

// DeleteAllowed is the guard Delete runs: the 'default' bootstrap tenant and
// every tenant the caller sits in (home and effective) are protected.
// in: slug, caller's tenant ids. out: ErrTenantProtected or nil.
func DeleteAllowed(slug string, callerTenantIDs ...string) error {
	if slug == "default" {
		return ErrTenantProtected
	}
	for _, id := range callerTenantIDs {
		if slug == id {
			return ErrTenantProtected
		}
	}
	return nil
}

// HasSuperAdmins reports whether any super-admin user is homed in the tenant.
// in: slug. out: bool, error.
func (s *TenantService) HasSuperAdmins(slug string) (bool, error) {
	ctx := context.Background()
	var has bool
	err := db.WithAdminAudit(ctx, s.pools.Admin, "tenant.has_super_admins", func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM users WHERE tenant_id = $1 AND is_super_admin)`, slug).Scan(&has)
	})
	return has, err
}

// Delete removes a tenant by slug, refusing while any device row or any
// super-admin user remains. The tenant row and its users are locked first, so
// a racing device insert or promote waits and then sees the tenant gone.
// tenantUUID is the identity the caller saw, so a slug recreated since is refused.
// in: ctx, tenant uuid, slug, caller's tenant ids. out: error (ErrTenantProtected,
// ErrTenantChanged, ErrTenantHasDevices, ErrTenantHasSuperAdmins).
func (s *TenantService) Delete(ctx context.Context, tenantUUID uuid.UUID, slug string, callerTenantIDs ...string) error {
	if err := DeleteAllowed(slug, callerTenantIDs...); err != nil {
		return err
	}
	if err := db.WithAdminAudit(ctx, s.pools.Admin, "tenant.delete", func(tx pgx.Tx) error {
		var current uuid.UUID
		err := tx.QueryRow(ctx, `SELECT uuid FROM tenants WHERE id = $1 FOR UPDATE`, slug).Scan(&current)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && current != tenantUUID) {
			return ErrTenantChanged
		}
		if err != nil {
			return err
		}
		var hasDevices bool
		if err := tx.QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM devices WHERE tenant_id = $1)`, slug).Scan(&hasDevices); err != nil {
			return err
		}
		if hasDevices {
			return ErrTenantHasDevices
		}
		var hasSuper bool
		if err := tx.QueryRow(ctx,
			`SELECT COALESCE(bool_or(is_super_admin), false)
			   FROM (SELECT is_super_admin FROM users WHERE tenant_id = $1 FOR UPDATE) u`, slug).Scan(&hasSuper); err != nil {
			return err
		}
		if hasSuper {
			return ErrTenantHasSuperAdmins
		}
		_, err = tx.Exec(ctx, `DELETE FROM tenants WHERE id = $1`, slug)
		return err
	}); err != nil {
		return err
	}
	s.mu.Lock()
	delete(s.slugs, slug)
	s.mu.Unlock()
	return nil
}
