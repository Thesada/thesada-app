//go:build integration

package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"

	"thesada.app/app/pkg/authmw"
	"thesada.app/app/pkg/db"
	"thesada.app/app/pkg/service"
	"thesada.app/app/pkg/service/servicetest"
)

// stmtTracer records the statements a pool sends.
type stmtTracer struct {
	mu   sync.Mutex
	sqls []string
}

func (c *stmtTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	c.mu.Lock()
	c.sqls = append(c.sqls, d.SQL)
	c.mu.Unlock()
	return ctx
}

func (c *stmtTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (c *stmtTracer) reset() {
	c.mu.Lock()
	c.sqls = nil
	c.mu.Unlock()
}

// matching returns the recorded statements that contain sub.
func (c *stmtTracer) matching(sub string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, s := range c.sqls {
		if strings.Contains(s, sub) {
			out = append(out, s)
		}
	}
	return out
}

func getWithHeader(srv http.Handler, path string, session *http.Cookie, header map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.AddCookie(session)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec
}

// The live refresh of /devices and /alerts swaps only the list, so it does not
// pay for the alert coverage check the banner above the list needs.
func TestLiveRefresh_SkipsTheAlertCoverageCheck(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	tr := &stmtTracer{}
	traced := servicetest.OpenAsTraced(t, env.BaseURL, "thesada_app", tr)
	svcs, err := service.New(env.Cfg, db.Pools{App: traced, Admin: env.Pools.Admin})
	if err != nil {
		t.Fatal(err)
	}
	srv := New(env.Cfg, svcs, nil, nil, nil, nil)
	const tenant = "cov-poll"
	env.SeedTenant(t, tenant)
	uid := mustWebUser(t, env, tenant, "poll@web.test", "")
	tok, _, err := svcs.Auth.CreateSession(tenant, uid, "magic_link", "go-test", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	session := &http.Cookie{Name: authmw.CookieName, Value: tok}
	pk, err := svcs.Devices.Upsert(tenant, "cov-poll-dev", "", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.Super.Exec(context.Background(), `UPDATE devices SET paired_at = now() WHERE id = $1`, pk); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{"/devices", "/alerts"} {
		for _, c := range []struct {
			name   string
			header map[string]string
			checks int
			banner bool
		}{
			{"page load", nil, 1, true},
			{"live refresh", map[string]string{"HX-Request": "true"}, 0, false},
		} {
			tr.reset()
			rec := getWithHeader(srv, path, session, c.header)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s %s = %d", c.name, path, rec.Code)
			}
			if got := tr.matching("alert_subscriptions"); len(got) != c.checks {
				t.Errorf("%s %s ran the coverage check %d times, want %d", c.name, path, len(got), c.checks)
			}
			if got := strings.Contains(rec.Body.String(), unheardBanner); got != c.banner {
				t.Errorf("%s %s banner = %v, want %v", c.name, path, got, c.banner)
			}
		}
	}
}

// The admin tenants list and the admin dashboard cost the same statements for one
// tenant or many: the usage counts are one grouped query, not a round per tenant.
func TestAdminTenantPages_CostDoesNotGrowWithTenants(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	tr := &stmtTracer{}
	traced := servicetest.OpenAsTraced(t, env.BaseURL, "thesada_app_admin", tr)
	svcs, err := service.New(env.Cfg, db.Pools{App: env.Pools.App, Admin: traced})
	if err != nil {
		t.Fatal(err)
	}
	srv := New(env.Cfg, svcs, nil, nil, nil, nil)
	const home = "cost-home"
	env.SeedTenant(t, home)
	root := mustWebUser(t, env, home, "root@cost.test", "")
	if _, err := env.Super.Exec(context.Background(), `UPDATE users SET is_super_admin = true WHERE id = $1`, root); err != nil {
		t.Fatal(err)
	}
	tok, _, err := svcs.Auth.CreateSession(home, root, "magic_link", "go-test", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	session := &http.Cookie{Name: authmw.CookieName, Value: tok}
	cost := func(path string) []string {
		t.Helper()
		tr.reset()
		if rec := getWithHeader(srv, path, session, nil); rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d", path, rec.Code)
		}
		return tr.matching("count(")
	}
	for _, p := range []string{"/admin", "/admin/tenants"} {
		cost(p)
	}
	before := map[string][]string{}
	for _, p := range []string{"/admin", "/admin/tenants"} {
		before[p] = cost(p)
	}
	for i := range 4 {
		slug := fmt.Sprintf("cost-t%d", i)
		env.SeedTenant(t, slug)
		mustWebUser(t, env, slug, slug+"@cost.test", "")
		if _, err := svcs.Devices.Upsert(slug, slug+"-dev", "", "", "", ""); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{"/admin", "/admin/tenants"} {
		if after := cost(p); len(after) != len(before[p]) {
			t.Errorf("%s: %d count statements for 1 tenant, %d for 5:\n%s", p, len(before[p]), len(after), strings.Join(after, "\n---\n"))
		}
	}
}
