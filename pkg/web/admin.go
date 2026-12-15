// Super-admin handlers for /admin. All handlers assume RequireSuperAdmin middleware wraps the route.
package web

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"thesada.app/app/pkg/authmw"
	"thesada.app/app/pkg/authz"
	"thesada.app/app/pkg/service"
)

// adminTenantRow is the view-model for a single row in the admin tenant list.
// Counts are computed by the handler so the template stays dumb.
type adminTenantRow struct {
	Tenant          service.Tenant
	UserCount       int
	DeviceCount     int
	EventCount      int
	SubscriberCount int // users with a subscription on an enabled channel
	IsDefault       bool
	IsCurrent       bool // caller's effective tenant
	CrossTenantRead bool // mqtt_cross_tenant_read on this tenant - paired devices subscribe across all tenants
}

// handleAdminIndex renders the super-admin dashboard with tenant/user/device/waitlist counts.
// in: writer, request. out: HTML page.
func (s *Server) handleAdminIndex(w http.ResponseWriter, r *http.Request) {
	tenants, err := s.services.Tenants.List()
	if err != nil {
		slog.Error("admin index list failed", "err", err)
		http.Error(w, "list failed", http.StatusInternalServerError)
		return
	}
	var totalUsers, totalDevices int
	for _, u := range s.tenantUsage(r) {
		totalUsers += u.Users
		totalDevices += u.Devices
	}
	pendingWaitlist, err := s.services.Auth.CountPendingWaitlist()
	if err != nil {
		slog.Warn("admin index waitlist count failed", "err", err)
		pendingWaitlist = 0
	}
	s.render(w, r, "admin-index.html", map[string]any{
		"TenantCount":     len(tenants),
		"TotalUsers":      totalUsers,
		"TotalDevices":    totalDevices,
		"PendingWaitlist": pendingWaitlist,
		"MultiTenantMode": s.services.Settings.GetBool("default", "multi_tenant_mode", false),
		"TopicRoot":       s.cfg.MQTTTopicRoot,
	})
}

// handleAdminTenants renders the tenant list with per-tenant user/device counts and inline actions.
// in: writer, request. out: HTML page.
func (s *Server) handleAdminTenants(w http.ResponseWriter, r *http.Request) {
	tenants, err := s.services.Tenants.List()
	if err != nil {
		slog.Error("admin tenant list failed", "err", err)
		http.Error(w, "list failed", http.StatusInternalServerError)
		return
	}
	rows := s.adminTenantRows(r, tenants)
	ok, bad := adminFlash(r.URL.Query())
	s.render(w, r, "admin-tenants.html", map[string]any{
		"Rows":            rows,
		"Flash":           ok,
		"Error":           bad,
		"QuotaUsers":      s.quotaUsers(),
		"QuotaDevices":    s.quotaDevices(),
		"QuotaEvents":     s.quotaEvents(),
		"MultiTenantMode": s.services.Settings.GetBool("default", "multi_tenant_mode", false),
		"TopicRoot":       s.cfg.MQTTTopicRoot,
	})
}

// handleAdminTenantCreate processes the create-tenant form; app-side slug validation mirrors the db CHECK for a friendly error.
// in: writer, POST form (slug, display_name). out: 302 to /admin/tenants or inline error.
func (s *Server) handleAdminTenantCreate(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	slug := strings.ToLower(strings.TrimSpace(r.PostFormValue("slug")))
	displayName := strings.TrimSpace(r.PostFormValue("display_name"))
	if _, err := s.services.Tenants.Create(slug, displayName); err != nil {
		switch {
		case errors.Is(err, service.ErrInvalidSlug),
			errors.Is(err, service.ErrReservedSlug),
			errors.Is(err, service.ErrSlugTaken):
			s.renderAdminTenantsWithError(w, r, err.Error())
			return
		default:
			slog.Error("admin tenant create failed", "slug", slug, "err", err)
			http.Error(w, "create failed", http.StatusInternalServerError)
			return
		}
	}
	s.audit(r.Context(), authmw.CurrentUser(r), authz.TenantCreate, service.AuditEntry{
		TargetType: "tenant", TargetID: slug, TenantID: slug,
		Detail: map[string]any{"display_name": displayName},
	})
	http.Redirect(w, r, "/admin/tenants", http.StatusFound)
}

// handleAdminTenantDelete walks every device of the tenant through the device
// delete cascade (revoke, dynsec teardown, tombstone, enrollment reset), then
// deletes the tenant. The walk runs as a job, because it can outlast the edge
// proxy. A refused or failed device keeps the tenant. A broker client that may
// survive is flagged on its device.delete audit row and shown.
// in: writer, POST to /admin/tenants/{slug}/delete. out: 302 to the job page.
func (s *Server) handleAdminTenantDelete(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	effective := authmw.EffectiveTenantID(r)
	user := authmw.CurrentUser(r)
	if err := service.DeleteAllowed(slug, effective, user.TenantID); err != nil {
		s.renderAdminTenantsWithError(w, r, tenantProtectedMsg)
		return
	}
	// The uuid comes first, so a tenant replaced during the reads below
	// fails the delete with ErrTenantChanged instead of being deleted.
	tenant, err := s.services.Tenants.Get(slug)
	if errors.Is(err, service.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		slog.Error("admin tenant delete: tenant lookup failed", "slug", slug, "err", err)
		http.Error(w, "delete failed", http.StatusInternalServerError)
		return
	}
	hasSuper, err := s.services.Tenants.HasSuperAdmins(slug)
	if err != nil {
		slog.Error("admin tenant delete: super-admin check failed", "slug", slug, "err", err)
		http.Error(w, "delete failed", http.StatusInternalServerError)
		return
	}
	if hasSuper {
		s.renderAdminTenantsWithError(w, r, tenantSuperAdminMsg)
		return
	}
	devices, err := s.services.Devices.ListByTenant(slug)
	if err != nil {
		slog.Error("admin tenant delete: device list failed", "slug", slug, "err", err)
		http.Error(w, "delete failed", http.StatusInternalServerError)
		return
	}
	afterTenantDeviceList(slug)
	// The list is by slug: a tenant created again under it since the uuid read
	// must not have its devices walked through the cascade.
	if now, err := s.services.Tenants.Get(slug); err != nil || now.UUID != tenant.UUID {
		slog.Warn("tenant.delete.skipped", "reason", "tenant_changed", "slug", slug, "user", user.Email, "err", err)
		http.Redirect(w, r, flashTenantChanged.on("/admin/tenants"), http.StatusFound)
		return
	}
	override := acceptSerialRecovery(r)
	s.startJob(w, r, len(devices), flashTenantDeleteFailed.on("/admin/tenants"), func(ctx context.Context, progress func(int)) string {
		return s.deleteTenant(ctx, user, tenant.UUID, slug, effective, devices, override, progress)
	})
}

// deleteTenant is the tenant delete job body. A device whose teardown left a
// live broker client or a sealed enrollment is shown on every outcome.
// in: ctx, operator, tenant uuid read with the request, slug, operator's
// effective tenant, devices, override, progress. out: redirect target with registered flash codes.
func (s *Server) deleteTenant(ctx context.Context, user *service.User, tenantUUID uuid.UUID, slug, effective string, devices []service.Device, override bool, progress func(int)) string {
	res := s.deleteTenantDevices(ctx, user, devices, override, progress)
	incomplete := len(res.brokerLive) > 0 || len(res.sealed) > 0
	if incomplete {
		slog.Error("admin tenant delete: device teardown incomplete", "slug", slug,
			"broker_teardown_failed", res.brokerLive, "enroll_reset_failed", res.sealed)
	}
	out := func(f adminFlashCode) string {
		if incomplete {
			return f.on("/admin/tenants") + "&" + flashTenantIncomplete.query()
		}
		return f.on("/admin/tenants")
	}
	if res.notDeleted > 0 {
		slog.Warn("admin tenant delete: kept, devices left", "slug", slug,
			"devices", len(devices), "not_deleted", res.notDeleted)
		if res.notStarted > 0 || len(res.revokedKept) > 0 {
			s.auditStoppedJob(ctx, user, authz.TenantDelete, service.AuditEntry{
				TargetType: "tenant", TargetID: slug, TenantID: slug,
				Detail: map[string]any{"kept": true, "not_deleted": res.notDeleted,
					"not_started": res.notStarted, "revoked_not_deleted": res.revokedKept},
			})
		}
		return out(flashTenantKept)
	}
	ctx = context.WithoutCancel(ctx)
	delCtx, delCancel := context.WithTimeout(ctx, stepTimeout)
	err := s.services.Tenants.Delete(delCtx, tenantUUID, slug, effective, user.TenantID)
	delCancel()
	if err != nil {
		switch {
		case errors.Is(err, service.ErrTenantProtected):
			return out(flashTenantProtected)
		case errors.Is(err, service.ErrTenantHasSuperAdmins):
			return out(flashTenantSuperAdmin)
		case errors.Is(err, service.ErrTenantHasDevices):
			return out(flashTenantRaced)
		case errors.Is(err, service.ErrTenantChanged):
			slog.Warn("tenant.delete.skipped", "reason", "tenant_changed", "slug", slug, "user", user.Email)
			return out(flashTenantChanged)
		default:
			slog.Error("admin tenant delete failed", "slug", slug, "err", err)
			return out(flashTenantDeleteFailed)
		}
	}
	// A surviving broker client is flagged on its device.delete row, not here.
	detail := map[string]any{"devices": len(devices)}
	if len(res.sealed) > 0 {
		detail["enroll_reset_failed"] = res.sealed
	}
	auditCtx, auditCancel := context.WithTimeout(ctx, auditTimeout)
	defer auditCancel()
	s.audit(auditCtx, user, authz.TenantDelete, service.AuditEntry{
		TargetType: "tenant", TargetID: slug, TenantID: slug, Detail: detail,
	})
	return out(flashTenantDeleted)
}

// afterTenantDeviceList runs between the device list and the uuid recheck. Tests only.
var afterTenantDeviceList = func(string) {}

const tenantProtectedMsg = "That tenant cannot be deleted (default or your current tenant)."

const tenantSuperAdminMsg = "That tenant holds a super-admin account, so it cannot be deleted."

// tenantDeviceResult is what the per-device cascade left behind.
type tenantDeviceResult struct {
	notDeleted  int      // refused by the recovery gate or a running write, revoke or DB delete failed, or stopped
	notStarted  int      // never started, shutdown came first
	revokedKept []string // device ids revoked, then stopped before the DB delete
	brokerLive  []string // device ids whose broker client may still be live
	sealed      []string // device ids whose enrollment reset failed
}

// deleteTenantDevices runs cascadeDeleteOne per device, the bulk delete loop
// with one recovery probe and an audit row per deleted device.
// in: ctx, operator, devices, override, progress. out: result.
func (s *Server) deleteTenantDevices(ctx context.Context, user *service.User, devices []service.Device, override bool, progress func(int)) tenantDeviceResult {
	var res tenantDeviceResult
	if len(devices) == 0 {
		return res
	}
	v := s.recoveryPath(ctx)
	for i := range devices {
		if ctx.Err() != nil {
			res.notDeleted += len(devices) - i
			res.notStarted = len(devices) - i
			slog.Warn("admin tenant delete: stopped for shutdown", "user", user.Email, "not_started", len(devices)-i)
			break
		}
		d := &devices[i]
		progress(i)
		verdict, brokerClean := s.cascadeDeleteOne(ctx, "tenant delete", user.Email, d, v, override)
		if verdict == cascadeNotStarted {
			res.notDeleted += len(devices) - i
			res.notStarted = len(devices) - i
			slog.Warn("admin tenant delete: stopped for shutdown", "user", user.Email, "not_started", len(devices)-i)
			break
		}
		if !brokerClean {
			res.brokerLive = append(res.brokerLive, d.DeviceID)
		}
		switch verdict {
		case cascadeMoved:
			// Left the tenant or is gone. Tenants.Delete re-checks what is left.
			continue
		case cascadeRefused, cascadeFailed, cascadeBusy:
			res.notDeleted++
			continue
		case cascadeStopped:
			res.notDeleted++
			res.revokedKept = append(res.revokedKept, d.DeviceID)
			continue
		case cascadeOKSealed:
			res.sealed = append(res.sealed, d.DeviceID)
		}
		rowCtx, rowCancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
		s.audit(rowCtx, user, authz.DeviceDelete, service.AuditEntry{
			TargetType: "device", TargetID: d.ID.String(), TenantID: d.TenantID,
			Detail: deviceDeleteDetail(map[string]any{"device_id": d.DeviceID, "tenant_delete": true},
				serialRecoveryAccepted(d.PairedAt != nil, v, override), brokerClean, verdict == cascadeOKSealed),
		})
		rowCancel()
	}
	progress(len(devices))
	return res
}

// handleAdminImpersonate scopes the session to the target tenant; caller is super-admin by middleware contract.
// in: writer, POST to /admin/impersonate/{slug}. out: 302 to /devices.
func (s *Server) handleAdminImpersonate(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	if !s.services.Tenants.ExistsBySlug(slug) {
		http.NotFound(w, r)
		return
	}
	sess := authmw.CurrentSession(r)
	if sess == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if err := s.services.Auth.SetImpersonation(sess.ID, slug); err != nil {
		// RequireSuperAdmin should make these unreachable; the service guard is
		// the backstop if a future route forgets the wrapper.
		if errors.Is(err, service.ErrNotSuperAdmin) {
			slog.Warn("auth.impersonation.denied", "session", sess.ID, "slug", slug)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if errors.Is(err, service.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		slog.Error("set impersonation failed", "session", sess.ID, "slug", slug, "err", err)
		http.Error(w, "impersonate failed", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/devices", http.StatusFound)
}

// handleAdminImpersonateClear drops any impersonation on the caller's
// session, returning their view to their own tenant.
// in: writer, POST /admin/impersonate. out: 302 to /admin.
func (s *Server) handleAdminImpersonateClear(w http.ResponseWriter, r *http.Request) {
	sess := authmw.CurrentSession(r)
	if sess == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if err := s.services.Auth.ClearImpersonation(sess.ID); err != nil {
		slog.Error("clear impersonation failed", "session", sess.ID, "err", err)
		http.Error(w, "clear failed", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/admin", http.StatusFound)
}

// renderAdminTenantsWithError re-renders the tenant list with an inline error banner instead of a 500.
// in: writer, request, error message. out: HTML page.
func (s *Server) renderAdminTenantsWithError(w http.ResponseWriter, r *http.Request, msg string) {
	tenants, err := s.services.Tenants.List()
	if err != nil {
		slog.Error("admin tenant list (error path) failed", "err", err)
		http.Error(w, "list failed", http.StatusInternalServerError)
		return
	}
	rows := s.adminTenantRows(r, tenants)
	s.render(w, r, "admin-tenants.html", map[string]any{
		"Rows":            rows,
		"Error":           msg,
		"QuotaUsers":      s.quotaUsers(),
		"QuotaDevices":    s.quotaDevices(),
		"QuotaEvents":     s.quotaEvents(),
		"MultiTenantMode": s.services.Settings.GetBool("default", "multi_tenant_mode", false),
		"TopicRoot":       s.cfg.MQTTTopicRoot,
	})
}

// ---------------------------------------------------------------------------
// Waitlist -> user conversion
// ---------------------------------------------------------------------------

// adminWaitlistRow is the view-model for one pending waitlist entry with
// the full tenant list pre-attached so the template can render the target
// picker without an extra service call per row.
type adminWaitlistRow struct {
	Entry   service.WaitlistEntry
	Tenants []service.Tenant
}

// handleAdminWaitlist renders pending waitlist entries with a target-tenant picker and convert button.
// in: writer, request. out: HTML page.
func (s *Server) handleAdminWaitlist(w http.ResponseWriter, r *http.Request) {
	pending, err := s.services.Auth.ListPendingWaitlist()
	if err != nil {
		slog.Error("admin waitlist list failed", "err", err)
		http.Error(w, "waitlist list failed", http.StatusInternalServerError)
		return
	}
	tenants, err := s.services.Tenants.List()
	if err != nil {
		slog.Error("admin waitlist tenants load failed", "err", err)
		http.Error(w, "tenants list failed", http.StatusInternalServerError)
		return
	}
	rows := make([]adminWaitlistRow, 0, len(pending))
	for _, e := range pending {
		rows = append(rows, adminWaitlistRow{Entry: e, Tenants: tenants})
	}
	ok, bad := adminFlash(r.URL.Query())
	s.render(w, r, "admin-waitlist.html", map[string]any{
		"Rows":     rows,
		"Pending":  len(pending),
		"Flash":    ok,
		"FlashErr": bad,
	})
}

// handleAdminWaitlistConvert creates a user from a waitlist entry, marks
// the row converted, and fires a password-reset link email so the user can
// set their initial password via the existing reset flow.
// in: writer, POST form (target_tenant, is_admin). out: 302 back to list.
func (s *Server) handleAdminWaitlistConvert(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	target := strings.TrimSpace(r.PostFormValue("target_tenant"))
	isAdmin := r.PostFormValue("is_admin") == "on"
	u, err := s.services.Auth.ConvertWaitlistEntry(id, target, isAdmin)
	if err != nil {
		if errors.Is(err, service.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		if errors.Is(err, service.ErrQuotaUsers) {
			http.Redirect(w, r, flashAdminUserCap.on("/admin/waitlist"), http.StatusFound)
			return
		}
		slog.Error("admin waitlist convert failed", "waitlist_id", id, "err", err)
		http.Redirect(w, r, flashWaitlistConvert.on("/admin/waitlist"), http.StatusFound)
		return
	}
	// Best-effort reset email; admin can re-send from /admin if SMTP fails.
	token, _, err := s.services.Auth.CreateResetLink(u.ID)
	if err != nil {
		slog.Warn("admin waitlist reset link create failed", "user_id", u.ID, "err", err)
	} else {
		link := s.cfg.BaseURL + "/reset-password?token=" + token
		if serr := s.notes.SendResetLink(u.Email, link); serr != nil {
			slog.Warn("admin waitlist reset email send failed", "user_id", u.ID, "err", serr)
		}
	}
	slog.Info("admin waitlist convert ok", "user_id", u.ID, "email", u.Email, "tenant", u.TenantID)
	s.audit(r.Context(), authmw.CurrentUser(r), authz.WaitlistConvert, service.AuditEntry{
		TargetType: "user", TargetID: u.ID.String(), TenantID: u.TenantID,
		Detail: map[string]any{"email": u.Email, "waitlist_id": id.String(), "is_admin": isAdmin},
	})
	http.Redirect(w, r, flashWaitlistConverted.on("/admin/waitlist"), http.StatusFound)
}

// handleAdminWaitlistDelete removes a pending waitlist entry.
// in: writer, request with {id} path param + csrf. out: redirect to waitlist.
func (s *Server) handleAdminWaitlistDelete(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := s.services.Auth.DeleteWaitlistEntry(id); err != nil {
		if errors.Is(err, service.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		slog.Error("admin waitlist delete failed", "waitlist_id", id, "err", err)
		http.Redirect(w, r, flashWaitlistDelete.on("/admin/waitlist"), http.StatusFound)
		return
	}
	slog.Info("admin waitlist delete ok", "waitlist_id", id)
	s.audit(r.Context(), authmw.CurrentUser(r), authz.WaitlistDelete, service.AuditEntry{
		TargetType: "waitlist", TargetID: id.String(),
	})
	http.Redirect(w, r, flashWaitlistDeleted.on("/admin/waitlist"), http.StatusFound)
}

// tenantUsage returns every tenant's usage counts. A failed count logs and leaves
// the counts at zero, so the page still renders.
// in: request. out: usage by tenant slug.
func (s *Server) tenantUsage(r *http.Request) map[string]service.TenantUsage {
	usage, err := s.services.Tenants.UsageAny(r.Context())
	if err != nil {
		slog.Warn("tenant usage count failed", "err", err)
	}
	return usage
}

// adminTenantRows builds the tenants list rows with their usage counts.
// in: request, tenants. out: rows.
func (s *Server) adminTenantRows(r *http.Request, tenants []service.Tenant) []adminTenantRow {
	effective := authmw.EffectiveTenantID(r)
	usage := s.tenantUsage(r)
	rows := make([]adminTenantRow, 0, len(tenants))
	for _, t := range tenants {
		u := usage[t.ID]
		rows = append(rows, adminTenantRow{
			Tenant:          t,
			UserCount:       u.Users,
			DeviceCount:     u.Devices,
			EventCount:      u.RecentAlerts,
			SubscriberCount: u.Subscribers,
			IsDefault:       t.ID == "default",
			IsCurrent:       t.ID == effective,
			CrossTenantRead: s.services.Settings.GetBool(t.ID, "mqtt_cross_tenant_read", t.ID == "default"),
		})
	}
	return rows
}

func (s *Server) quotaUsers() int {
	if s.cfg == nil {
		return 0
	}
	return s.cfg.QuotaUsers
}

func (s *Server) quotaDevices() int {
	if s.cfg == nil {
		return 0
	}
	return s.cfg.QuotaDevices
}

func (s *Server) quotaEvents() int {
	if s.cfg == nil {
		return 0
	}
	return s.cfg.QuotaEventsPerDay
}

// ---------------------------------------------------------------------------
// Tenant user management
// ---------------------------------------------------------------------------

// handleAdminTenantUsers lists users within one tenant + a create form.
// in: writer, request with path {slug}. out: HTML page.
func (s *Server) handleAdminTenantUsers(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	tenant, err := s.services.Tenants.Get(slug)
	if err != nil {
		if errors.Is(err, service.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		slog.Error("admin tenant lookup failed", "slug", slug, "err", err)
		http.Error(w, "tenant lookup failed", http.StatusInternalServerError)
		return
	}
	users, err := s.services.Auth.ListUsersByTenant(slug)
	if err != nil {
		slog.Error("admin tenant users list failed", "slug", slug, "err", err)
		http.Error(w, "users list failed", http.StatusInternalServerError)
		return
	}
	ok, bad := adminFlash(r.URL.Query())
	s.render(w, r, "admin-tenant-users.html", map[string]any{
		"Tenant":          tenant,
		"Users":           users,
		"Me":              authmw.CurrentUser(r),
		"Flash":           ok,
		"FlashErr":        bad,
		"CrossTenantRead": s.services.Settings.GetBool(slug, "mqtt_cross_tenant_read", slug == "default"),
	})
}

// handleAdminTenantUserCreate inserts a new user into the given tenant.
// in: writer, POST form (email, display_name, is_admin). out: 302 back.
func (s *Server) handleAdminTenantUserCreate(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	email := strings.TrimSpace(r.PostFormValue("email"))
	displayName := strings.TrimSpace(r.PostFormValue("display_name"))
	isAdmin := r.PostFormValue("is_admin") == "on"
	if email == "" {
		http.Redirect(w, r, flashUserEmailRequired.on("/admin/tenants/"+slug+"/users"), http.StatusFound)
		return
	}
	created, err := s.services.Auth.CreateUser(slug, email, displayName, isAdmin)
	if err != nil {
		if errors.Is(err, service.ErrQuotaUsers) {
			http.Redirect(w, r, flashAdminUserCap.on("/admin/tenants/"+slug+"/users"), http.StatusFound)
			return
		}
		slog.Error("admin user create failed", "slug", slug, "email", email, "err", err)
		http.Redirect(w, r, flashUserCreateFailed.on("/admin/tenants/"+slug+"/users"), http.StatusFound)
		return
	}
	s.audit(r.Context(), authmw.CurrentUser(r), authz.UserCreate, service.AuditEntry{
		TargetType: "user", TargetID: created.ID.String(), TenantID: slug,
		Detail: map[string]any{"email": email, "is_admin": isAdmin},
	})
	http.Redirect(w, r, "/admin/tenants/"+slug+"/users", http.StatusFound)
}

// handleAdminTenantUserToggle flips is_admin on a user in a tenant.
// in: writer, POST to /admin/tenants/{slug}/users/{user_id}/toggle-admin. out: 302.
func (s *Server) handleAdminTenantUserToggle(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	uid, err := uuid.Parse(r.PathValue("user_id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	nowAdmin, err := s.services.Auth.ToggleAdmin(slug, uid)
	if err != nil {
		slog.Error("admin user toggle failed", "user", uid, "err", err)
		http.Error(w, "toggle failed", http.StatusInternalServerError)
		return
	}
	s.audit(r.Context(), authmw.CurrentUser(r), authz.UserToggleAdmin, service.AuditEntry{
		TargetType: "user", TargetID: uid.String(), TenantID: slug,
		Detail: map[string]any{"is_admin": nowAdmin},
	})
	http.Redirect(w, r, "/admin/tenants/"+slug+"/users", http.StatusFound)
}

// handleAdminTenantUserDelete removes a user. Guards: cannot delete self,
// cannot delete another super-admin (super rows are platform-critical).
// in: writer, POST to .../delete. out: 302.
func (s *Server) handleAdminTenantUserDelete(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	uid, err := uuid.Parse(r.PathValue("user_id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	me := authmw.CurrentUser(r)
	if me != nil && me.ID == uid {
		http.Redirect(w, r, flashUserDeleteSelf.on("/admin/tenants/"+slug+"/users"), http.StatusFound)
		return
	}
	if err := s.services.Auth.DeleteUser(slug, uid); err != nil {
		if errors.Is(err, service.ErrSuperAdminProtected) {
			http.Redirect(w, r, flashUserDeleteSuper.on("/admin/tenants/"+slug+"/users"), http.StatusFound)
			return
		}
		slog.Error("admin user delete failed", "user", uid, "err", err)
		http.Error(w, "delete failed", http.StatusInternalServerError)
		return
	}
	s.audit(r.Context(), authmw.CurrentUser(r), authz.UserDelete, service.AuditEntry{
		TargetType: "user", TargetID: uid.String(), TenantID: slug,
	})
	http.Redirect(w, r, "/admin/tenants/"+slug+"/users", http.StatusFound)
}

// handleAdminTenantUserEdit renders the edit form for a single user.
// in: writer, GET /admin/tenants/{slug}/users/{user_id}/edit. out: HTML page.
func (s *Server) handleAdminTenantUserEdit(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	uid, err := uuid.Parse(r.PathValue("user_id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	tenant, err := s.services.Tenants.Get(slug)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	u, err := s.services.Auth.GetUserByID(slug, uid)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ok, bad := adminFlash(r.URL.Query())
	s.render(w, r, "admin-tenant-user-edit.html", map[string]any{
		"Tenant":   tenant,
		"EditUser": u,
		"Me":       authmw.CurrentUser(r),
		"Flash":    ok,
		"FlashErr": bad,
	})
}

// handleAdminTenantUserUpdate saves display_name + is_admin changes.
// in: writer, POST /admin/tenants/{slug}/users/{user_id}/edit. out: 302.
func (s *Server) handleAdminTenantUserUpdate(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	uid, err := uuid.Parse(r.PathValue("user_id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	displayName := strings.TrimSpace(r.PostFormValue("display_name"))
	isAdmin := r.PostFormValue("is_admin") == "on"
	if err := s.services.Auth.UpdateUser(slug, uid, displayName, isAdmin); err != nil {
		slog.Error("admin user update failed", "user", uid, "err", err)
		http.Error(w, "update failed", http.StatusInternalServerError)
		return
	}
	slog.Info("admin user updated", "user_id", uid, "display_name", displayName, "is_admin", isAdmin)
	s.audit(r.Context(), authmw.CurrentUser(r), authz.UserUpdate, service.AuditEntry{
		TargetType: "user", TargetID: uid.String(), TenantID: slug,
		Detail: map[string]any{"display_name": displayName, "is_admin": isAdmin},
	})
	http.Redirect(w, r, "/admin/tenants/"+slug+"/users", http.StatusFound)
}

// handleAdminTenantUserSendReset creates a reset link and emails it to the user.
// in: writer, POST /admin/tenants/{slug}/users/{user_id}/send-reset. out: 302.
func (s *Server) handleAdminTenantUserSendReset(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	uid, err := uuid.Parse(r.PathValue("user_id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	u, err := s.services.Auth.GetUserByID(slug, uid)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	token, _, err := s.services.Auth.CreateResetLink(uid)
	if err != nil {
		slog.Error("admin send-reset link create failed", "user_id", uid, "err", err)
		http.Redirect(w, r, flashUserResetLink.on("/admin/tenants/"+slug+"/users/"+uid.String()+"/edit"), http.StatusFound)
		return
	}
	link := s.cfg.BaseURL + "/reset-password?token=" + token
	if serr := s.notes.SendResetLink(u.Email, link); serr != nil {
		slog.Error("admin send-reset email send failed", "user_id", uid, "email", u.Email, "err", serr)
		http.Redirect(w, r, flashUserResetSMTP.on("/admin/tenants/"+slug+"/users/"+uid.String()+"/edit"), http.StatusFound)
		return
	}
	slog.Info("admin send-reset ok", "user_id", uid, "email", u.Email)
	s.audit(r.Context(), authmw.CurrentUser(r), authz.UserSendReset, service.AuditEntry{
		TargetType: "user", TargetID: uid.String(), TenantID: slug,
		Detail: map[string]any{"email": u.Email},
	})
	http.Redirect(w, r, flashUserResetSent.on("/admin/tenants/"+slug+"/users/"+uid.String()+"/edit"), http.StatusFound)
}

// handleAdminTenantUserClearSecondFactor turns TOTP off and removes every passkey
// of a locked-out user, with an audit row. The password and sessions stay.
// in: writer, POST /admin/tenants/{slug}/users/{user_id}/clear-2fa. out: 302.
func (s *Server) handleAdminTenantUserClearSecondFactor(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	uid, err := uuid.Parse(r.PathValue("user_id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	cleared, err := s.services.Auth.ClearSecondFactors(slug, uid)
	if errors.Is(err, service.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		slog.Error("admin user second factor clear failed", "user_id", uid, "err", err)
		http.Error(w, "clear failed", http.StatusInternalServerError)
		return
	}
	slog.Info("auth.second_factor.state_change", "from", secondFactorFrom(cleared), "to", "cleared",
		"user_id", uid, "tenant", slug, "totp", cleared.TOTP, "passkeys", cleared.Passkeys)
	s.audit(r.Context(), authmw.CurrentUser(r), authz.UserClearSecondFactor, service.AuditEntry{
		TargetType: "user", TargetID: uid.String(), TenantID: slug,
		Detail: map[string]any{"totp": cleared.TOTP, "passkeys": cleared.Passkeys},
	})
	http.Redirect(w, r, flashUserFactorsCleared.on("/admin/tenants/"+slug+"/users/"+uid.String()+"/edit"), http.StatusFound)
}

// secondFactorFrom is the state a second-factor clear started from.
// in: what the clear removed. out: "enrolled", or "off" when it removed nothing.
func secondFactorFrom(c service.ClearedFactors) string {
	if c.TOTP || c.Passkeys > 0 {
		return "enrolled"
	}
	return "off"
}

// ---------------------------------------------------------------------------
// Device reassignment
// ---------------------------------------------------------------------------

// handleAdminDevices lists every device across every tenant with a
// tenant-reassign dropdown. Super-admin only.
// in: writer, request. out: HTML page.
func (s *Server) handleAdminDevices(w http.ResponseWriter, r *http.Request) {
	devices, err := s.services.Devices.ListAllForAdmin(r.Context())
	if err != nil {
		slog.Error("admin device list failed", "err", err)
		http.Error(w, "device list failed", http.StatusInternalServerError)
		return
	}
	tenants, err := s.services.Tenants.List()
	if err != nil {
		slog.Error("admin tenant list failed", "err", err)
		http.Error(w, "tenant list failed", http.StatusInternalServerError)
		return
	}
	ok, bad := adminFlash(r.URL.Query())
	s.render(w, r, "admin-devices.html", map[string]any{
		"Devices":  devices,
		"Tenants":  tenants,
		"Flash":    ok,
		"FlashErr": bad,
	})
}

// handleAdminDeviceReassign moves a device to a different tenant. The
// on-device mqtt.topic_prefix still needs to be updated out-of-band - this
// handler only touches the app-side row.
// in: writer, POST to /admin/devices/{id}/reassign with target_tenant form field.
func (s *Server) handleAdminDeviceReassign(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	target := r.PostFormValue("target_tenant")
	if !s.services.Tenants.ExistsBySlug(target) {
		http.Redirect(w, r, flashAdminUnknownTenant.on("/admin/devices"), http.StatusFound)
		return
	}
	if err := s.reassignDevice(r.Context(), id, target); err != nil {
		if errors.Is(err, service.ErrQuotaDevices) {
			http.Redirect(w, r, flashAdminDeviceCap.on("/admin/devices"), http.StatusFound)
			return
		}
		slog.Error("admin device reassign failed", "device", id, "target", target, "err", err)
		http.Redirect(w, r, flashAdminReassignFailed.on("/admin/devices"), http.StatusFound)
		return
	}
	s.audit(r.Context(), authmw.CurrentUser(r), authz.DeviceReassign, service.AuditEntry{
		TargetType: "device", TargetID: id.String(), TenantID: target,
		Detail: map[string]any{"target_tenant": target},
	})
	http.Redirect(w, r, flashAdminReassigned.on("/admin/devices"), http.StatusFound)
}
