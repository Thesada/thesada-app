//go:build integration

// The API logout and pair issue log the same state_change edges as the web.
//
//	go test -tags integration -run TestAPIStateChangeLogs ./pkg/api/v1/...
package v1_test

import (
	"bytes"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	apiv1 "thesada.app/app/pkg/api/v1"
	"thesada.app/app/pkg/authmw"
	"thesada.app/app/pkg/pki"
	"thesada.app/app/pkg/service/servicetest"
)

// TestAPIStateChangeLogs swaps slog.Default, so it must not run in parallel.
// in: t. out: none.
func TestAPIStateChangeLogs(t *testing.T) {
	env := servicetest.Start(t)
	ca, _, err := pki.Bootstrap(t.TempDir(), "test-passphrase")
	if err != nil {
		t.Fatalf("bootstrap CA: %v", err)
	}
	srv := authmw.APIMiddleware(env.Services.Auth, env.Services.ApiTokens, authmw.APICSRFGuard{}, nil)(apiv1.New(env.Cfg, env.Services, ca, nil))

	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	const tenant = "apistate-a"
	env.SeedTenant(t, tenant)
	admin, err := env.Services.Auth.CreateUser(tenant, "admin@example.com", "Admin", false)
	if err != nil {
		t.Fatalf("seed admin: %v", err)
	}
	if err := env.Services.Auth.PromoteSuperAdmin(admin.ID); err != nil {
		t.Fatalf("promote: %v", err)
	}
	tok, _, err := env.Services.ApiTokens.IssueToken(tenant, admin.ID, "admin")
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	auth := map[string]string{"Authorization": "Bearer " + tok}

	devPK, err := env.Services.Devices.Upsert(tenant, "dev-state", "Sensor", "1.0.0", "esp32", "thesada/dev-state")
	if err != nil {
		t.Fatalf("seed device: %v", err)
	}
	logs.Reset()
	if rec := post(srv, "/devices/"+devPK.String()+"/pair", "", auth); rec.Code != http.StatusOK {
		t.Fatalf("pair: got %d (%s)", rec.Code, rec.Body.String())
	}
	if !hasLogLine(logs.String(), "msg=device.pair.state_change", "from=unpaired", "to=paired",
		"device=dev-state", "tenant="+tenant, "surface=api") {
		t.Fatalf("pair issue logged no device.pair.state_change:\n%s", logs.String())
	}

	// Control: a logout with no credentials has no user, so no edge.
	logs.Reset()
	if rec := post(srv, "/auth/logout", "", nil); rec.Code != http.StatusOK {
		t.Fatalf("anon logout: got %d", rec.Code)
	}
	if strings.Contains(logs.String(), "auth.session.state_change") {
		t.Fatalf("anon logout logged a session edge:\n%s", logs.String())
	}

	logs.Reset()
	if rec := post(srv, "/auth/logout", "", auth); rec.Code != http.StatusOK {
		t.Fatalf("logout: got %d", rec.Code)
	}
	if !hasLogLine(logs.String(), "msg=auth.session.state_change", "from=authenticated", "to=anonymous",
		"user_id="+admin.ID.String(), "tenant="+tenant, "surface=api") {
		t.Fatalf("logout logged no auth.session.state_change:\n%s", logs.String())
	}
}

// hasLogLine reports whether one line of logs carries every key=value in want.
// in: text-handler output, wanted fragments. out: true on a match.
func hasLogLine(logs string, want ...string) bool {
	for line := range strings.SplitSeq(logs, "\n") {
		ok := true
		for _, w := range want {
			if !strings.Contains(line, w) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}
