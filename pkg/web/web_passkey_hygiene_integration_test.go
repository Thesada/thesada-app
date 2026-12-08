//go:build integration

package web

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"thesada.app/app/pkg/authmw"
	"thesada.app/app/pkg/service"
	"thesada.app/app/pkg/service/servicetest"
	"thesada.app/app/pkg/webauthntest"
)

// passkeyWebAccount seeds a password user with one key and a password session.
// in: t, env, tenant, email. out: user, key, session cookie.
func passkeyWebAccount(t *testing.T, env *servicetest.Env, tenant, email string) (*service.User, *webauthntest.Authenticator, *http.Cookie) {
	t.Helper()
	env.SeedTenant(t, tenant)
	auth := env.Services.Auth
	uid := mustWebUser(t, env, tenant, email, "correct-horse")
	u, err := auth.GetUserByID(tenant, uid)
	if err != nil {
		t.Fatal(err)
	}
	key, err := webauthntest.New(servicetest.PasskeyRPID, servicetest.PasskeyOrigin)
	if err != nil {
		t.Fatal(err)
	}
	opts, token, _, err := auth.BeginPasskeyRegistration(tenant, u)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := key.Register(opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.FinishPasskeyRegistration(tenant, u, token, "key", resp); err != nil {
		t.Fatal(err)
	}
	tok, _, err := auth.CreateSession(tenant, uid, "password", "go-test", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	return u, key, &http.Cookie{Name: authmw.CookieName, Value: tok}
}

// captureLog swaps the default logger for the test. in: t. out: buffer.
func captureLog(t *testing.T) *syncBuffer {
	t.Helper()
	var logs syncBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &logs
}

// The login ceremony endpoints refuse a POST without a CSRF token.
func TestPasskeyWeb_LoginCeremonyNeedsCSRF(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	srv := New(env.Cfg, env.Services, nil, nil, nil, nil)
	passkeyWebAccount(t, env, "pkw-csrf", "csrf@a.test")
	login := postLogin(t, srv, "csrf@a.test", "correct-horse")
	pending := cookieNamed(t, login, totpPendingCookie)
	for _, path := range []string{"/login/passkey/begin", "/login/passkey/finish"} {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(pending)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s without CSRF = %d, want 403", path, rec.Code)
		}
	}
	if rec := postPasskeyJSON(t, srv, "/login/passkey/begin", nil, pending); rec.Code != http.StatusOK {
		t.Fatalf("control: begin with CSRF = %d %s", rec.Code, rec.Body.String())
	}
}

// Begin and finish share the per-IP second-factor cap and answer 429 past it.
func TestPasskeyWeb_LoginCeremonyPerIPCap(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"/login/passkey/begin", "/login/passkey/finish"} {
		t.Run(path, func(t *testing.T) {
			env := servicetest.Start(t)
			srv := New(env.Cfg, env.Services, nil, nil, nil, nil)
			passkeyWebAccount(t, env, "pkw-cap", "cap@a.test")
			pending := cookieNamed(t, postLogin(t, srv, "cap@a.test", "correct-horse"), totpPendingCookie)
			limited := false
			for i := 0; i < 40 && !limited; i++ {
				limited = postPasskeyJSON(t, srv, path, []byte(`{}`), pending).Code == http.StatusTooManyRequests
			}
			if !limited {
				t.Fatalf("%s never answered 429 in 40 tries", path)
			}
		})
	}
}

// A finish that finds no ceremony (a double click) keeps the pending cookie
// and the challenge, so the next try works.
func TestPasskeyWeb_DoubleFinishKeepsTheChallenge(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	srv := New(env.Cfg, env.Services, nil, nil, nil, nil)
	_, key, _ := passkeyWebAccount(t, env, "pkw-dbl", "dbl@a.test")
	pending := cookieNamed(t, postLogin(t, srv, "dbl@a.test", "correct-horse"), totpPendingCookie)

	begin := postPasskeyJSON(t, srv, "/login/passkey/begin", nil, pending)
	if begin.Code != http.StatusOK {
		t.Fatalf("begin = %d", begin.Code)
	}
	stranger, err := webauthntest.New(servicetest.PasskeyRPID, servicetest.PasskeyOrigin)
	if err != nil {
		t.Fatal(err)
	}
	bad, _ := stranger.Login(begin.Body.Bytes())
	if rec := postPasskeyJSON(t, srv, "/login/passkey/finish", bad, pending); rec.Code != http.StatusUnauthorized {
		t.Fatalf("refused assertion = %d %s, want 401", rec.Code, rec.Body.String())
	}
	second := postPasskeyJSON(t, srv, "/login/passkey/finish", bad, pending)
	if second.Code != http.StatusConflict {
		t.Fatalf("finish with the ceremony spent = %d %s, want 409", second.Code, second.Body.String())
	}
	for _, c := range second.Result().Cookies() {
		if c.Name == totpPendingCookie && c.MaxAge < 0 {
			t.Fatal("a spent ceremony dropped the pending cookie")
		}
	}
	again := postPasskeyJSON(t, srv, "/login/passkey/begin", nil, pending)
	good, _ := key.Login(again.Body.Bytes())
	if rec := postPasskeyJSON(t, srv, "/login/passkey/finish", good, pending); rec.Code != http.StatusOK {
		t.Fatalf("retry after the double click = %d %s", rec.Code, rec.Body.String())
	}
}

// A rate-limited key removal says so, not "password not right".
func TestPasskeyWeb_RateLimitedRemoval(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	srv := New(env.Cfg, env.Services, nil, nil, nil, nil)
	u, _, session := passkeyWebAccount(t, env, "pkw-rl", "rl@a.test")
	keys, err := env.Services.Auth.ListPasskeys(u.TenantID, u.ID)
	if err != nil || len(keys) != 1 {
		t.Fatal(keys, err)
	}
	path := "/settings/passkeys/" + strconv.FormatInt(keys[0].ID, 10) + "/delete"
	var loc string
	for i := 0; i < 40 && loc != "/settings?err=passkey-ratelimited"; i++ {
		loc = postAuthed(t, srv, path, url.Values{"password": {"wrong"}}, session, "").Header().Get("Location")
	}
	if loc != "/settings?err=passkey-ratelimited" {
		t.Fatalf("rate-limited removal redirects to %q", loc)
	}
	page := getAs(srv, loc, session).Body.String()
	if !strings.Contains(page, "Too many attempts") || strings.Contains(page, "That password is not right") {
		t.Fatal("settings does not say the removal was rate limited")
	}
}

// Enrolling a second key logs from=added, the first from=off.
func TestPasskeyWeb_BeginLogsTheRealFromState(t *testing.T) {
	env := servicetest.Start(t)
	srv := New(env.Cfg, env.Services, nil, nil, nil, nil)
	_, _, session := passkeyWebAccount(t, env, "pkw-from", "from@a.test")
	logs := captureLog(t)
	if rec := postPasskeyJSON(t, srv, "/settings/passkeys/begin", []byte(`{"password":"correct-horse"}`), session); rec.Code != http.StatusOK {
		t.Fatalf("begin = %d %s", rec.Code, rec.Body.String())
	}
	var line string
	for _, l := range strings.Split(logs.String(), "\n") {
		if strings.Contains(l, "auth.passkey.state_change") && strings.Contains(l, "to=pending") {
			line = l
		}
	}
	if !strings.Contains(line, "from=added") {
		t.Fatalf("second key begin logged %q, want from=added", line)
	}
}

// With passkeys off the settings begin answers 503 before it checks the password.
func TestPasskeyWeb_OffAnswers503BeforeThePassword(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	env.SeedTenant(t, "pkw-off")
	cfg := *env.Cfg
	cfg.WebAuthnRPID = ""
	services, err := service.New(&cfg, env.Pools)
	if err != nil {
		t.Fatal(err)
	}
	srv := New(&cfg, services, nil, nil, nil, nil)
	uid := mustWebUser(t, env, "pkw-off", "off@a.test", "correct-horse")
	tok, _, err := services.Auth.CreateSession("pkw-off", uid, "password", "go-test", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	session := &http.Cookie{Name: authmw.CookieName, Value: tok}
	rec := postPasskeyJSON(t, srv, "/settings/passkeys/begin", []byte(`{"password":"wrong"}`), session)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("begin with passkeys off = %d %s, want 503", rec.Code, rec.Body.String())
	}
}

// A capped /login/totp POST answers 429 without the factor lookup on the admin pool.
func TestTOTPWeb_RateLimitedSubmitSkipsTheLookup(t *testing.T) {
	env := servicetest.Start(t)
	srv := New(env.Cfg, env.Services, nil, nil, nil, nil)
	passkeyWebAccount(t, env, "pkw-429", "cap429@a.test")
	pending := cookieNamed(t, postLogin(t, srv, "cap429@a.test", "correct-horse"), totpPendingCookie)
	var last *httptest.ResponseRecorder
	for i := 0; i < 40; i++ {
		last = postTOTP(t, srv, pending, "000000", "")
		if last.Code == http.StatusTooManyRequests {
			break
		}
	}
	if last.Code != http.StatusTooManyRequests {
		t.Fatalf("never capped: %d", last.Code)
	}
	logs := captureLog(t)
	if rec := postTOTP(t, srv, pending, "000000", ""); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("capped submit = %d", rec.Code)
	}
	if strings.Contains(logs.String(), "reason=auth.pending_factors") {
		t.Fatal("a capped submit still ran the factor lookup")
	}
}

// The super-admin clear removes TOTP and keys, writes an audit row, and only
// a super-admin reaches it.
func TestAdminClearSecondFactor(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	srv := New(env.Cfg, env.Services, nil, nil, nil, nil)
	ctx := context.Background()
	u, _, userSession := passkeyWebAccount(t, env, "pkw-clr", "locked@a.test")
	if err := env.Services.Auth.SetTOTPSecret(u.TenantID, u.ID, "JBSWY3DPEHPK3PXP"); err != nil {
		t.Fatal(err)
	}
	path := "/admin/tenants/pkw-clr/users/" + u.ID.String() + "/clear-2fa"
	if rec := postAuthed(t, srv, path, url.Values{}, userSession, ""); rec.Code == http.StatusFound {
		t.Fatal("a tenant user reached the clear action")
	}

	env.SeedTenant(t, "pkw-root")
	root := mustWebUser(t, env, "pkw-root", "root@a.test", "")
	if _, err := env.Super.Exec(ctx, `UPDATE users SET is_super_admin = true WHERE id = $1`, root); err != nil {
		t.Fatal(err)
	}
	tok, _, err := env.Services.Auth.CreateSession("pkw-root", root, "magic_link", "go-test", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	rootSession := &http.Cookie{Name: authmw.CookieName, Value: tok}
	edit := getAs(srv, "/admin/tenants/pkw-clr/users/"+u.ID.String()+"/edit", rootSession).Body.String()
	if !strings.Contains(edit, `action="`+path+`"`) {
		t.Fatal("the user edit page has no clear action")
	}
	rec := postAuthed(t, srv, path, url.Values{}, rootSession, "")
	if rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "second_factor_cleared") {
		t.Fatalf("clear = %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if secret, keys, err := env.Services.Auth.SecondFactors(u.TenantID, u.ID); err != nil || secret != "" || keys {
		t.Fatalf("after clear secret=%q keys=%v err=%v", secret, keys, err)
	}
	row := lastAudit(t, env, "user.clear_second_factor")
	if row.actor != "root@a.test" || row.target != u.ID.String() || row.tenant != "pkw-clr" {
		t.Fatalf("audit row = %+v", row)
	}
	if row.detail["totp"] != true || row.detail["passkeys"] != float64(1) {
		t.Fatalf("audit detail = %v, want totp true and one key", row.detail)
	}
	if login := postLogin(t, srv, "locked@a.test", "correct-horse"); login.Header().Get("Location") != "/devices" {
		t.Fatalf("password login after clear goes to %q, want /devices", login.Header().Get("Location"))
	}
}
