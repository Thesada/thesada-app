//go:build integration

package web

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"thesada.app/app/pkg/authmw"
	"thesada.app/app/pkg/service/servicetest"
)

// A part of /alerts that fails to load shows a warning, never an empty,
// healthy-looking rule list.
func TestAlertList_FailedPartShowsWarning(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	srv := New(env.Cfg, env.Services, nil, nil, nil, nil)
	ctx := context.Background()
	const tenant = "alerts-fail"
	env.SeedTenant(t, tenant)
	uid := mustWebUser(t, env, tenant, "alerts@a.test", "")
	tok, _, err := env.Services.Auth.CreateSession(tenant, uid, "magic_link", "go-test", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	session := &http.Cookie{Name: authmw.CookieName, Value: tok}
	page := func() string {
		t.Helper()
		rec := getAs(srv, "/alerts", session)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /alerts = %d", rec.Code)
		}
		return rec.Body.String()
	}
	const warning = "Some of this page could not be loaded."
	if strings.Contains(page(), warning) {
		t.Fatal("healthy alerts page shows the load warning")
	}

	if _, err := env.Super.Exec(ctx, `ALTER TABLE alert_rules RENAME TO alert_rules_gone`); err != nil {
		t.Fatal(err)
	}
	body := page()
	if !strings.Contains(body, warning) {
		t.Fatal("alerts page hid a failed trend rule list")
	}
	if strings.Contains(body, "No trend rules yet") {
		t.Fatal("alerts page claims no trend rules while the list failed to load")
	}
}
