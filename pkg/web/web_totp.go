package web

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"thesada.app/app/pkg/authmw"
	"thesada.app/app/pkg/service"
	"thesada.app/app/pkg/totp"
)

const (
	totpPendingCookie = "totp_pending"
	totpSetupCookie   = "totp_setup"
	loginReturnCookie = "login_rt"
)

// continueLocalLogin opens a session, or a second-factor challenge when the
// account enrolled TOTP or a passkey. A vetted rt rides the challenge in a cookie.
// in: writer, request, user, session method, rt ("" for /devices). out: redirect or 500.
func (s *Server) continueLocalLogin(w http.ResponseWriter, r *http.Request, u *service.User, method, rt string) {
	secret, keys, err := s.services.Auth.SecondFactors(u.TenantID, u.ID)
	if err != nil {
		slog.Error("auth.totp.lookup_failed", "user_id", u.ID, "err", err)
		http.Error(w, "login failed", http.StatusInternalServerError)
		return
	}
	if secret == "" && !keys {
		s.startSessionAndRedirect(w, r, u, method, safeReturn(rt, "/devices"))
		return
	}
	token, expires, err := s.services.Auth.BeginTOTPLogin(u.TenantID, u.ID, method)
	if err != nil {
		slog.Error("auth.totp.challenge_failed", "user_id", u.ID, "err", err)
		http.Error(w, "login failed", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: totpPendingCookie, Value: token, Path: "/login",
		Expires: expires, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
	if rt != "" {
		http.SetCookie(w, &http.Cookie{
			Name: loginReturnCookie, Value: url.QueryEscape(rt), Path: "/login",
			Expires: expires, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
		})
	} else {
		// An abandoned challenge's target must not ride this one.
		clearCookie(w, loginReturnCookie, "/login", http.SameSiteLaxMode)
	}
	slog.Info("auth.totp.state_change",
		"from", method, "to", "challenged",
		"user_id", u.ID, "tenant", u.TenantID)
	http.Redirect(w, r, "/login/totp", http.StatusFound)
}

// handleTOTPForm renders the second-factor page when a challenge cookie is present.
// It offers the code form, the passkey button, or both, per what the account enrolled.
// in: writer, GET /login/totp. out: HTML or redirect to /login.
func (s *Server) handleTOTPForm(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(totpPendingCookie)
	if err != nil || c.Value == "" {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	s.render(w, r, "login-totp.html", s.secondFactorData(c.Value, nil))
}

// secondFactorData tells the second-factor page which methods to show.
// An unknown or expired challenge shows the code form, the submit then sends the user back to /login.
// in: challenge token, extra fields. out: template data.
func (s *Server) secondFactorData(token string, extra map[string]interface{}) map[string]interface{} {
	totpOn, keys, err := s.services.Auth.PendingFactorsAny(token)
	if err != nil && !errors.Is(err, service.ErrExpired) {
		slog.Error("auth.totp.factors_failed", "err", err)
	}
	hasTOTP, hasPasskey, msg := secondFactorOffer(totpOn, keys, s.services.Auth.PasskeysEnabled(), err != nil)
	return secondFactorPage(hasTOTP, hasPasskey, msg, extra)
}

// secondFactorPage builds the page data. With no factor to offer, its message beats
// an error from extra, as there is no form left to retry. in: offers, message, extra. out: data.
func secondFactorPage(hasTOTP, hasPasskey bool, msg string, extra map[string]interface{}) map[string]interface{} {
	data := map[string]interface{}{"HasTOTP": hasTOTP, "HasPasskey": hasPasskey}
	for k, v := range extra {
		data[k] = v
	}
	if msg != "" {
		data["Error"] = msg
	}
	return data
}

// secondFactorOffer picks what the second-factor page offers. A failed lookup
// shows the code form and a passkey-only account with passkeys off gets an
// error, so the page never skips a factor and never renders empty.
// in: totp on, has passkeys, passkeys enabled, lookup failed. out: offers, error text.
func secondFactorOffer(totpOn, keys, passkeysOn, lookupFailed bool) (hasTOTP, hasPasskey bool, msg string) {
	hasTOTP, hasPasskey = totpOn || lookupFailed, keys && passkeysOn
	if !hasTOTP && !hasPasskey && keys {
		msg = "This account signs in with a passkey, and passkeys are turned off on this server. Ask an administrator."
	} else if !hasTOTP && !hasPasskey {
		// The last factor was removed in another session while this challenge was open.
		msg = "This sign-in step is no longer available. Sign in again."
	}
	return hasTOTP, hasPasskey, msg
}

// handleTOTPSubmit checks the challenge cookie and opens the session.
// A bad code redisplays the form. A decode or lookup failure is HTTP 500.
// in: writer, POST /login/totp. out: redirect, the code form, or 500.
func (s *Server) handleTOTPSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	ip := s.clientIP(r)
	if !s.services.Auth.AllowTOTPAttempt(ip) {
		// No factor lookup: a capped caller gets no database work on the admin pool.
		data := map[string]interface{}{"Error": "Too many attempts. Wait a few minutes and try again.", "HasTOTP": true}
		s.renderStatus(w, r, http.StatusTooManyRequests, "login-totp.html", data)
		return
	}
	c, err := r.Cookie(totpPendingCookie)
	if err != nil || c.Value == "" {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	u, method, err := s.services.Auth.FinishTOTPLoginAny(c.Value, r.PostFormValue("code"))
	if err != nil {
		if errors.Is(err, service.ErrBadCredentials) {
			s.render(w, r, "login-totp.html", s.secondFactorData(c.Value, map[string]interface{}{"Error": "That code is not valid."}))
			return
		}
		if errors.Is(err, service.ErrExpired) {
			clearCookie(w, totpPendingCookie, "/login", http.SameSiteLaxMode)
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		slog.Error("auth.totp.finish_failed", "err", err)
		clearCookie(w, totpPendingCookie, "/login", http.SameSiteLaxMode)
		http.Error(w, "login failed", http.StatusInternalServerError)
		return
	}
	clearCookie(w, totpPendingCookie, "/login", http.SameSiteLaxMode)
	slog.Info("auth.totp.state_change",
		"from", "challenged", "to", "passed",
		"user_id", u.ID, "tenant", u.TenantID, "method", method)
	s.startSessionAndRedirect(w, r, u, method, s.takeLoginReturn(w, r))
}

// handleTOTPBegin starts authenticator enrollment for a password account.
// in: writer, POST /settings/totp/begin. out: redirect.
func (s *Server) handleTOTPBegin(w http.ResponseWriter, r *http.Request) {
	u := authmw.CurrentUser(r)
	if !s.localAccount(w, u) {
		return
	}
	secret, on, err := s.services.Auth.TOTPSecret(u.TenantID, u.ID)
	if err != nil {
		slog.Error("auth.totp.lookup_failed", "user_id", u.ID, "err", err)
		http.Error(w, "settings failed", http.StatusInternalServerError)
		return
	}
	if on && secret != "" {
		http.Redirect(w, r, "/settings?saved=totp", http.StatusSeeOther)
		return
	}
	_, encoded, err := totp.NewKey()
	if err != nil {
		http.Error(w, "could not start authenticator setup", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: totpSetupCookie, Value: encoded, Path: "/settings",
		Expires:  time.Now().Add(10 * time.Minute),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
	slog.Info("auth.totp.state_change",
		"from", "off", "to", "pending",
		"user_id", u.ID, "tenant", u.TenantID)
	http.Redirect(w, r, "/settings?saved=totp-setup", http.StatusSeeOther)
}

// handleTOTPConfirm stores the secret after the setup code matches.
// in: writer, POST /settings/totp/confirm. out: redirect or 500.
func (s *Server) handleTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	u := authmw.CurrentUser(r)
	if !s.localAccount(w, u) {
		return
	}
	c, err := r.Cookie(totpSetupCookie)
	if err != nil || c.Value == "" {
		http.Redirect(w, r, "/settings", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	rawOK, err := totp.Check(c.Value, r.PostFormValue("code"), time.Now())
	if err != nil {
		slog.Error("auth.totp.setup_code_failed", "user_id", u.ID, "err", err)
		http.Error(w, "could not check authenticator code", http.StatusInternalServerError)
		return
	}
	if !rawOK {
		http.Redirect(w, r, "/settings?err=totp", http.StatusSeeOther)
		return
	}
	if err := s.services.Auth.SetTOTPSecret(u.TenantID, u.ID, c.Value); err != nil {
		slog.Error("auth.totp.save_failed", "user_id", u.ID, "err", err)
		http.Error(w, "could not save authenticator", http.StatusInternalServerError)
		return
	}
	clearCookie(w, totpSetupCookie, "/settings", http.SameSiteLaxMode)
	slog.Info("auth.totp.state_change",
		"from", "pending", "to", "on",
		"user_id", u.ID, "tenant", u.TenantID)
	http.Redirect(w, r, "/settings?saved=totp", http.StatusSeeOther)
}

// handleTOTPDisable clears the secret after a valid code.
// in: writer, POST /settings/totp/disable. out: redirect or 500.
func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request) {
	u := authmw.CurrentUser(r)
	if !s.localAccount(w, u) {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	secret, on, err := s.services.Auth.TOTPSecret(u.TenantID, u.ID)
	if err != nil {
		slog.Error("auth.totp.lookup_failed", "user_id", u.ID, "err", err)
		http.Error(w, "settings failed", http.StatusInternalServerError)
		return
	}
	if !on || secret == "" {
		http.Redirect(w, r, "/settings", http.StatusSeeOther)
		return
	}
	ok, err := totp.Check(secret, r.PostFormValue("code"), time.Now())
	if err != nil {
		slog.Error("auth.totp.disable_code_failed", "user_id", u.ID, "err", err)
		http.Error(w, "could not check authenticator code", http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Redirect(w, r, "/settings?err=totp", http.StatusSeeOther)
		return
	}
	if err := s.services.Auth.SetTOTPSecret(u.TenantID, u.ID, ""); err != nil {
		slog.Error("auth.totp.clear_failed", "user_id", u.ID, "err", err)
		http.Error(w, "could not turn off authenticator", http.StatusInternalServerError)
		return
	}
	slog.Info("auth.totp.state_change",
		"from", "on", "to", "off",
		"user_id", u.ID, "tenant", u.TenantID)
	http.Redirect(w, r, "/settings?saved=totp", http.StatusSeeOther)
}

// localAccount reports whether this user has a password. SSO-only accounts get 403.
// in: writer, user. out: true when authenticator setup may continue.
func (s *Server) localAccount(w http.ResponseWriter, u *service.User) bool {
	has, err := s.services.Auth.HasPassword(u.TenantID, u.ID)
	if err != nil {
		slog.Error("auth.password.lookup_failed", "user_id", u.ID, "err", err)
		http.Error(w, "settings failed", http.StatusInternalServerError)
		return false
	}
	if !has {
		http.Error(w, "authenticator is for password accounts", http.StatusForbidden)
		return false
	}
	return true
}

// clearCookie expires a cookie set with the same name, path and SameSite.
// in: writer, name, path, SameSite. out: Set-Cookie.
func clearCookie(w http.ResponseWriter, name, path string, sameSite http.SameSite) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: "", Path: path, MaxAge: -1,
		HttpOnly: true, Secure: true, SameSite: sameSite,
	})
}

// takeLoginReturn reads and clears the challenge's return target, vetted again.
// in: writer, request. out: rt or /devices.
func (s *Server) takeLoginReturn(w http.ResponseWriter, r *http.Request) string {
	c, err := r.Cookie(loginReturnCookie)
	if err != nil || c.Value == "" {
		return "/devices"
	}
	clearCookie(w, loginReturnCookie, "/login", http.SameSiteLaxMode)
	rt, err := url.QueryUnescape(c.Value)
	if err != nil {
		return "/devices"
	}
	return safeReturn(rt, "/devices")
}

// totpAuthURL is the otpauth link shown while enrollment is pending.
// in: email, base32 secret. out: otpauth URL.
func totpAuthURL(email, secret string) string {
	return "otpauth://totp/thesada:" + url.PathEscape(email) + "?secret=" + url.QueryEscape(secret) + "&issuer=thesada&period=30&digits=6"
}
