// Package web serves the HTMX-driven dashboard. Pages are Go html/template
// rendered server-side and call pkg/service directly (not /api/v1 over HTTP).
// Tailwind CSS is delivered as a static asset built by the standalone CLI.
package web

import (
	"bytes"
	"context"
	"embed"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"thesada.app/app/pkg/authmw"
	"thesada.app/app/pkg/buildinfo"
	"thesada.app/app/pkg/config"
	"thesada.app/app/pkg/csrf"
	"thesada.app/app/pkg/httpsec"
	"thesada.app/app/pkg/mailer"
	"thesada.app/app/pkg/mqtt"
	"thesada.app/app/pkg/notify"
	"thesada.app/app/pkg/pki"
	"thesada.app/app/pkg/ratelimit"
	"thesada.app/app/pkg/service"
)

// bootstrapTenantID is the tenant used for pre-auth flows (login, signup,
// forgot-password) before a session exists. Today it is always "default";
// when multi-tenant mode lands it will be resolved from request host or path.
const bootstrapTenantID = "default"

// passwordFloorMsg is the form-level too-short message, kept in sync with service.MinPasswordLen.
var passwordFloorMsg = fmt.Sprintf("Password must be at least %d characters.", service.MinPasswordLen)

//go:embed templates
var templatesFS embed.FS

//go:embed all:static
var staticFS embed.FS

// Server holds the HTMX page handlers, parsed templates, and the static asset filesystem.
type Server struct {
	cfg            *config.Config
	services       *service.Services
	mailer         *mailer.Mailer
	mqtt           *mqtt.Client
	ca             *pki.CA
	mux            *http.ServeMux
	handler        http.Handler
	templates      map[string]*template.Template
	notes          *notify.Mail
	waitlistNotify *ratelimit.Limiter
	// claimLimits bounds self-service device claim attempts per user.
	claimLimits *ratelimit.Limiter
	// channelConfirms bounds email channel confirm mails per user.
	channelConfirms *ratelimit.Limiter
	cliRequests     *cliRequestStore
	// rulePushes are tenant rule pushes, each entry owned by its device.
	rulePushes *requestStore[*rulePushResult]
	jobs       *requestStore[jobResult]
	// deviceWrites holds the device ids with a staged file write in flight.
	deviceWrites sync.Map
	// deviceOwners serializes delete and reassign per device id.
	deviceOwners ownerLocks
	runner       jobRunner
}

// New constructs the HTMX server with all page routes wired up.
// The auth-resolver middleware wraps every request so CurrentUser works
// inside any handler; individual routes opt into authmw.RequireAuth.
// in: cfg, services bundle, mailer. out: ready *Server.
func New(cfg *config.Config, services *service.Services, mail *mailer.Mailer, mqttClient *mqtt.Client, ca *pki.CA, notes *notify.Mail) *Server {
	s := &Server{
		cfg:             cfg,
		services:        services,
		mailer:          mail,
		notes:           notes,
		mqtt:            mqttClient,
		ca:              ca,
		mux:             http.NewServeMux(),
		waitlistNotify:  ratelimit.New(24*time.Hour, 1),
		claimLimits:     newClaimLimiter(cfg),
		channelConfirms: ratelimit.New(channelConfirmWindow, channelConfirmMax),
		cliRequests:     newCLIRequestStore(cfg.CLIRequestTimeout+60*time.Second, nil),
		jobs:            newRequestStore[jobResult](10*time.Minute, nil),
		rulePushes:      newRequestStore[*rulePushResult](cfg.CLIRequestTimeout+10*time.Minute, nil),
	}
	s.parseTemplates()
	s.routes()
	s.handler = limitFormBody(csrf.Middleware([]byte(cfg.CookieSecret), cfg.TrustedProxies)(authmw.Middleware(services.Auth, cfg.TrustedProxies)(s.mux)))

	// Sweep residual keys left by expired windows; without this the maps grow
	// unbounded. context.Background: sweepers live for the process lifetime.
	s.waitlistNotify.StartSweeper(context.Background())
	s.claimLimits.StartSweeper(context.Background())
	s.channelConfirms.StartSweeper(context.Background())

	return s
}

// ClaimLimiter returns the per-user claim cap shared with the JSON endpoint.
// in: none. out: limiter.
func (s *Server) ClaimLimiter() *ratelimit.Limiter {
	return s.claimLimits
}

// ProvisionClaimDynsec creates the broker role and client for a claimed device.
// in: ctx, tenant, device, topic prefix, cert CN. out: failing step, error.
func (s *Server) ProvisionClaimDynsec(ctx context.Context, tenantID, deviceID, topicPrefix, cn string) (string, error) {
	return s.provisionDeviceDynsec(ctx, tenantID, deviceID, topicPrefix, cn)
}

// ServeHTTP dispatches to the auth-wrapped internal mux.
// in: writer, request. out: response from matched handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handler.ServeHTTP(w, r)
}

// parseTemplates loads each page template paired with the shared layout.
// in: receiver. out: none (mutates s.templates).
func (s *Server) parseTemplates() {
	pages := []string{
		"login.html", "login-totp.html", "login-verify.html", "devices.html", "device-detail.html", "device-rules.html", "alerts.html",
		"device-claim.html",
		"signup.html", "settings.html", "forgot.html", "reset.html", "channel-confirm.html",
		"admin-index.html", "admin-tenants.html", "admin-job.html",
		"admin-tenant-users.html", "admin-tenant-user-edit.html",
		"admin-devices.html",
		"admin-mqtt.html", "admin-waitlist.html",
		"admin-device-config.html",
		"admin-device-rules.html",
		"admin-device-secrets.html",
		"admin-tenant-secrets.html",
		"admin-devices-pair.html",
		"admin-debug.html",
		"admin-audit.html",
		"admin-observability.html",
	}
	s.templates = make(map[string]*template.Template, len(pages))
	for _, page := range pages {
		t := template.New("layout.html").Funcs(funcMap)
		t = template.Must(t.ParseFS(templatesFS, "templates/layout.html", "templates/"+page))
		s.templates[page] = t
	}
}

// routes registers every page URL the HTMX dashboard handles.
// Protected routes are wrapped in authmw.RequireAuth; everything else is open.
// in: receiver. out: none (mutates s.mux).
func (s *Server) routes() {
	s.mux.Handle("GET /static/", http.FileServer(http.FS(staticFS)))
	s.mux.HandleFunc("GET /sw.js", s.handleServiceWorker)
	s.mux.HandleFunc("GET /robots.txt", s.handleRobots)
	s.mux.HandleFunc("GET /", s.handleIndex)
	s.mux.HandleFunc("GET /login", s.handleLoginForm)
	s.mux.HandleFunc("POST /login", s.handleLoginSubmit)
	s.mux.HandleFunc("GET /login/totp", s.handleTOTPForm)
	s.mux.HandleFunc("POST /login/totp", s.handleTOTPSubmit)
	s.mux.HandleFunc("POST /login/passkey/begin", s.handlePasskeyLoginBegin)
	s.mux.HandleFunc("POST /login/passkey/finish", s.handlePasskeyLoginFinish)
	s.mux.HandleFunc("GET /login/verify", s.handleMagicLinkForm)
	s.mux.HandleFunc("POST /login/verify", s.handleMagicLinkVerify)
	s.mux.HandleFunc("GET /forgot-password", s.handleForgotForm)
	s.mux.HandleFunc("POST /forgot-password", s.handleForgotSubmit)
	s.mux.HandleFunc("GET /reset-password", s.handleResetForm)
	s.mux.HandleFunc("POST /reset-password", s.handleResetSubmit)
	s.mux.HandleFunc("POST /logout", s.handleLogout)
	s.mux.HandleFunc("GET /signup", s.handleSignupForm)
	s.mux.HandleFunc("POST /signup", s.handleSignupSubmit)
	s.mux.HandleFunc("GET /devices", authmw.RequireAuth(s.handleDeviceList))
	// Self-service claim. Authenticated, but the real authorisation is the
	// claim token from the device's own QR - see device_claim.go.
	s.mux.HandleFunc("GET /devices/claim", authmw.RequireAuth(s.handleDeviceClaimForm))
	s.mux.HandleFunc("POST /devices/claim", authmw.RequireAuth(s.handleDeviceClaimSubmit))
	s.mux.HandleFunc("GET /devices/{id}", authmw.RequireAuth(s.handleDeviceDetail))
	s.mux.HandleFunc("GET /devices/{id}/chart.json", authmw.RequireAuth(s.handleDeviceChartJSON))
	s.mux.HandleFunc("POST /devices/{id}/sensors/delete", authmw.RequireAuth(s.handleDeviceSensorDelete))
	s.mux.HandleFunc("POST /devices/{id}/revoke", authmw.RequireAuth(s.handleDeviceRevoke))
	s.mux.HandleFunc("GET /devices/{id}/rules", authmw.RequireAuth(s.handleDeviceRules))
	s.mux.HandleFunc("GET /devices/{id}/rules/workspace", authmw.RequireAuth(s.handleDeviceRulesWorkspaceGET))
	s.mux.HandleFunc("POST /devices/{id}/rules/preview", authmw.RequireAuth(s.handleDeviceRulesPreview))
	s.mux.HandleFunc("POST /devices/{id}/rules/workspace", authmw.RequireAuth(s.handleDeviceRulesSave))
	s.mux.HandleFunc("POST /devices/{id}/rules/push", authmw.RequireAuth(s.handleDeviceRulesPush))
	s.mux.HandleFunc("GET /devices/{id}/rules/push/result", authmw.RequireAuth(s.handleDeviceRulesPushResult))
	s.mux.HandleFunc("GET /alerts", authmw.RequireAuth(s.handleAlertList))
	s.mux.HandleFunc("POST /alerts/rules/add", authmw.RequireAuth(s.handleTrendRuleAdd))
	s.mux.HandleFunc("POST /alerts/rules/{id}/toggle", authmw.RequireAuth(s.handleTrendRuleToggle))
	s.mux.HandleFunc("POST /alerts/rules/{id}/delete", authmw.RequireAuth(s.handleTrendRuleDelete))
	s.mux.HandleFunc("GET /settings", authmw.RequireAuth(s.handleSettingsForm))
	s.mux.HandleFunc("POST /settings/profile", authmw.RequireAuth(s.handleSettingsProfile))
	s.mux.HandleFunc("POST /settings/password", authmw.RequireAuth(s.handleSettingsPassword))
	s.mux.HandleFunc("POST /settings/totp/begin", authmw.RequireAuth(s.handleTOTPBegin))
	s.mux.HandleFunc("POST /settings/totp/confirm", authmw.RequireAuth(s.handleTOTPConfirm))
	s.mux.HandleFunc("POST /settings/totp/disable", authmw.RequireAuth(s.handleTOTPDisable))
	s.mux.HandleFunc("POST /settings/passkeys/begin", authmw.RequireAuth(s.handlePasskeyRegisterBegin))
	s.mux.HandleFunc("POST /settings/passkeys/finish", authmw.RequireAuth(s.handlePasskeyRegisterFinish))
	s.mux.HandleFunc("POST /settings/passkeys/{id}/delete", authmw.RequireAuth(s.handlePasskeyDelete))
	s.mux.HandleFunc("POST /settings/channels/add", authmw.RequireAuth(s.handleSettingsChannelAdd))
	s.mux.HandleFunc("POST /settings/channels/{id}/update", authmw.RequireAuth(s.handleSettingsChannelUpdate))
	s.mux.HandleFunc("POST /settings/channels/{id}/toggle", authmw.RequireAuth(s.handleSettingsChannelToggle))
	s.mux.HandleFunc("POST /settings/channels/{id}/delete", authmw.RequireAuth(s.handleSettingsChannelDelete))
	s.mux.HandleFunc("POST /settings/channels/{id}/resend", authmw.RequireAuth(s.handleSettingsChannelResend))
	s.mux.HandleFunc("GET /alerts/channels/confirm", s.handleChannelConfirmForm)
	s.mux.HandleFunc("POST /alerts/channels/confirm", s.handleChannelConfirm)
	s.mux.HandleFunc("POST /settings/notifications/add", authmw.RequireAuth(s.handleSettingsNotificationAdd))
	s.mux.HandleFunc("POST /settings/notifications/delete", authmw.RequireAuth(s.handleSettingsNotificationDelete))
	s.mux.HandleFunc("GET /auth/oidc/{slug}/start", s.handleOIDCStart)
	s.mux.HandleFunc("GET /auth/oidc/{slug}/callback", s.handleOIDCCallback)
	s.mux.HandleFunc("POST /settings/oauth/{id}/unlink", authmw.RequireAuth(s.handleIdentityUnlink))

	// Super-admin only. RequireSuperAdmin returns 404 for non-super users so
	// the route tree is not discoverable from the outside.
	s.mux.HandleFunc("GET /admin", authmw.RequireSuperAdmin(s.handleAdminIndex))
	s.mux.HandleFunc("GET /admin/tenants", authmw.RequireSuperAdmin(s.handleAdminTenants))
	s.mux.HandleFunc("POST /admin/tenants", authmw.RequireSuperAdmin(s.handleAdminTenantCreate))
	s.mux.HandleFunc("POST /admin/tenants/{slug}/delete", authmw.RequireSuperAdmin(s.handleAdminTenantDelete))
	s.mux.HandleFunc("GET /admin/jobs/{id}", authmw.RequireSuperAdmin(s.handleAdminJob))
	s.mux.HandleFunc("GET /admin/tenants/{slug}/users", authmw.RequireSuperAdmin(s.handleAdminTenantUsers))
	s.mux.HandleFunc("POST /admin/tenants/{slug}/users", authmw.RequireSuperAdmin(s.handleAdminTenantUserCreate))
	s.mux.HandleFunc("GET /admin/tenants/{slug}/users/{user_id}/edit", authmw.RequireSuperAdmin(s.handleAdminTenantUserEdit))
	s.mux.HandleFunc("POST /admin/tenants/{slug}/users/{user_id}/edit", authmw.RequireSuperAdmin(s.handleAdminTenantUserUpdate))
	s.mux.HandleFunc("POST /admin/tenants/{slug}/users/{user_id}/send-reset", authmw.RequireSuperAdmin(s.handleAdminTenantUserSendReset))
	s.mux.HandleFunc("POST /admin/tenants/{slug}/users/{user_id}/clear-2fa", authmw.RequireSuperAdmin(s.handleAdminTenantUserClearSecondFactor))
	s.mux.HandleFunc("POST /admin/tenants/{slug}/users/{user_id}/toggle-admin", authmw.RequireSuperAdmin(s.handleAdminTenantUserToggle))
	s.mux.HandleFunc("POST /admin/tenants/{slug}/users/{user_id}/delete", authmw.RequireSuperAdmin(s.handleAdminTenantUserDelete))
	s.mux.HandleFunc("GET /admin/devices", authmw.RequireSuperAdmin(s.handleAdminDevices))
	s.mux.HandleFunc("POST /admin/devices/bulk", authmw.RequireSuperAdmin(s.handleAdminDevicesBulk))
	s.mux.HandleFunc("POST /admin/devices/{id}/reassign", authmw.RequireSuperAdmin(s.handleAdminDeviceReassign))
	s.mux.HandleFunc("POST /admin/devices/{id}/delete", authmw.RequireSuperAdmin(s.handleAdminDeviceDelete))
	s.mux.HandleFunc("GET /admin/devices/pair", authmw.RequireSuperAdmin(s.handleAdminDevicePairIndex))
	s.mux.HandleFunc("POST /admin/devices/{id}/pair/issue", authmw.RequireSuperAdmin(s.handleAdminDevicePairIssue))
	s.mux.HandleFunc("POST /admin/devices/{id}/pair/revoke", authmw.RequireSuperAdmin(s.handleAdminDevicePairRevoke))
	s.mux.HandleFunc("GET /admin/ca.crt", authmw.RequireSuperAdmin(s.handleAdminCACert))
	s.mux.HandleFunc("GET /admin/mqtt", authmw.RequireSuperAdmin(s.handleAdminMqttShell))
	s.mux.HandleFunc("GET /admin/mqtt/ws", authmw.RequireSuperAdmin(s.handleAdminMqttWS))
	s.mux.HandleFunc("GET /admin/waitlist", authmw.RequireSuperAdmin(s.handleAdminWaitlist))
	s.mux.HandleFunc("POST /admin/waitlist/{id}/convert", authmw.RequireSuperAdmin(s.handleAdminWaitlistConvert))
	s.mux.HandleFunc("POST /admin/waitlist/{id}/delete", authmw.RequireSuperAdmin(s.handleAdminWaitlistDelete))
	s.mux.HandleFunc("GET /admin/devices/{id}/config", authmw.RequireSuperAdmin(s.handleAdminDeviceConfig))
	s.mux.HandleFunc("POST /admin/devices/{id}/config/cmd", authmw.RequireSuperAdmin(s.handleAdminDeviceConfigCmd))
	s.mux.HandleFunc("GET /admin/devices/{id}/config/cmd/result", authmw.RequireSuperAdmin(s.handleAdminDeviceConfigCmdResult))
	s.mux.HandleFunc("POST /admin/devices/{id}/config/write", authmw.RequireSuperAdmin(s.handleAdminDeviceConfigWrite))
	s.mux.HandleFunc("POST /admin/devices/{id}/config/load", authmw.RequireSuperAdmin(s.handleAdminDeviceConfigLoad))
	s.mux.HandleFunc("GET /admin/devices/{id}/config/history", authmw.RequireSuperAdmin(s.handleAdminDeviceConfigHistory))
	s.mux.HandleFunc("GET /admin/devices/{id}/rules", authmw.RequireSuperAdmin(s.handleAdminDeviceRules))
	s.mux.HandleFunc("GET /admin/devices/{id}/rules/workspace", authmw.RequireSuperAdmin(s.handleAdminDeviceRulesWorkspaceGET))
	s.mux.HandleFunc("POST /admin/devices/{id}/rules/workspace", authmw.RequireSuperAdmin(s.handleAdminDeviceRulesWorkspacePOST))
	s.mux.HandleFunc("GET /admin/devices/{id}/rules/templates", authmw.RequireSuperAdmin(s.handleAdminRuleTemplatesGET))
	s.mux.HandleFunc("POST /admin/devices/{id}/rules/templates", authmw.RequireSuperAdmin(s.handleAdminRuleTemplatesPOST))
	s.mux.HandleFunc("DELETE /admin/devices/{id}/rules/templates", authmw.RequireSuperAdmin(s.handleAdminRuleTemplatesDELETE))
	s.mux.HandleFunc("GET /admin/devices/{id}/secrets", authmw.RequireSuperAdmin(s.handleAdminDeviceSecrets))
	s.mux.HandleFunc("POST /admin/devices/{id}/secrets/set", authmw.RequireSuperAdmin(s.handleAdminDeviceSecretsSet))
	s.mux.HandleFunc("POST /admin/devices/{id}/secrets/clear", authmw.RequireSuperAdmin(s.handleAdminDeviceSecretsClear))
	s.mux.HandleFunc("POST /admin/devices/{id}/secrets/clear-device", authmw.RequireSuperAdmin(s.handleAdminDeviceSecretsClearDevice))
	s.mux.HandleFunc("POST /admin/devices/{id}/secrets/provision", authmw.RequireSuperAdmin(s.handleAdminDeviceSecretsProvision))
	s.mux.HandleFunc("GET /admin/tenants/{slug}/secrets", authmw.RequireSuperAdmin(s.handleAdminTenantSecrets))
	s.mux.HandleFunc("POST /admin/tenants/{slug}/secrets/set", authmw.RequireSuperAdmin(s.handleAdminTenantSecretsSet))
	s.mux.HandleFunc("POST /admin/tenants/{slug}/secrets/set-wifi", authmw.RequireSuperAdmin(s.handleAdminTenantSecretsSetWifi))
	s.mux.HandleFunc("POST /admin/tenants/{slug}/secrets/clear", authmw.RequireSuperAdmin(s.handleAdminTenantSecretsClear))
	s.mux.HandleFunc("POST /admin/tenants/{slug}/secrets/provision", authmw.RequireSuperAdmin(s.handleAdminTenantSecretsProvision))
	s.mux.HandleFunc("POST /admin/impersonate/{slug}", authmw.RequireSuperAdmin(s.handleAdminImpersonate))
	s.mux.HandleFunc("POST /admin/impersonate", authmw.RequireSuperAdmin(s.handleAdminImpersonateClear))
	s.mux.HandleFunc("GET /admin/debug", authmw.RequireSuperAdmin(s.handleAdminDebug))
	s.mux.HandleFunc("GET /admin/audit", authmw.RequireSuperAdmin(s.handleAdminAudit))
	s.mux.HandleFunc("GET /admin/observability", authmw.RequireSuperAdmin(s.handleAdminObservability))
}

// render executes a page with 200. See renderStatus.
// in: writer, request, page, data. out: HTML response.
func (s *Server) render(w http.ResponseWriter, r *http.Request, page string, data map[string]interface{}) {
	s.renderStatus(w, r, http.StatusOK, page, data)
}

// renderStatus executes a parsed page template, injecting auth context into
// data. in: writer, request, status, page filename, template data. out: HTML response.
func (s *Server) renderStatus(w http.ResponseWriter, r *http.Request, status int, page string, data map[string]interface{}) {
	t, ok := s.templates[page]
	if !ok {
		http.Error(w, "template not found: "+page, http.StatusInternalServerError)
		return
	}
	if data == nil {
		data = map[string]interface{}{}
	}
	if _, set := data["AppVersion"]; !set {
		data["AppVersion"] = buildinfo.Version
	}
	if _, set := data["User"]; !set {
		data["User"] = authmw.CurrentUser(r)
	}
	if _, set := data["EffectiveTenantID"]; !set {
		data["EffectiveTenantID"] = authmw.EffectiveTenantID(r)
	}
	if _, set := data["CSRFToken"]; !set {
		data["CSRFToken"] = csrf.Token(r)
	}
	if _, set := data["CSPNonce"]; !set {
		data["CSPNonce"] = httpsec.Nonce(r.Context())
	}
	// Render into a buffer so a template error mid-page answers a clean 500.
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout", data); err != nil {
		slog.Error("template execute failed", "page", page, "err", err)
		http.Error(w, "render error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

// handleIndex sends / to the device list and answers 404 for any other unmatched path.
// in: writer, request. out: 302 to /devices, or 404.
func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, "/devices", http.StatusFound)
}

// handleRobots tells crawlers to skip the whole app.
// in: writer, request. out: text/plain Disallow-all.
func (s *Server) handleRobots(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("User-agent: *\nDisallow: /\n"))
}
