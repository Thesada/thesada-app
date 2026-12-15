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

// The config cmd endpoint refuses a config.set that reuses a stored SSID or
// carries a URL password before anything is queued for the device.
func TestConfigCmd_RefusesDuplicateSSIDAndURLPassword(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	srv := New(env.Cfg, env.Services, nil, nil, nil, nil)
	ctx := context.Background()
	const tenant = "cfgset"
	env.SeedTenant(t, tenant)
	root := mustWebUser(t, env, tenant, "root@cfgset.test", "")
	if _, err := env.Super.Exec(ctx, `UPDATE users SET is_super_admin = true WHERE id = $1`, root); err != nil {
		t.Fatal(err)
	}
	tok, _, err := env.Services.Auth.CreateSession(tenant, root, "magic_link", "go-test", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	session := &http.Cookie{Name: authmw.CookieName, Value: tok}
	pk, err := env.Services.Devices.Upsert(tenant, "dev1", "", "", "", "thesada/"+tenant+"/dev1")
	if err != nil {
		t.Fatal(err)
	}
	cfg := `{"wifi":{"networks":[{"ssid":"home","password":"a"},{"ssid":"cafe","password":"b"}]}}`
	if err := env.Services.DeviceFiles.Upsert(ctx, tenant, pk, "config.json", cfg, "h", "read", nil); err != nil {
		t.Fatal(err)
	}
	path := "/admin/devices/" + pk.String() + "/config/cmd"
	for _, body := range []string{
		`{"command":"config.set","payload":"wifi.networks.1.ssid \"home\""}`,
		`{"command":"config.set","payload":"ota.url \"https://u:p@ota.example.org/fw.bin\""}`,
	} {
		rec := postPasskeyJSON(t, srv, path, []byte(body), session)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "nothing was sent") {
			t.Fatalf("%s = %d %s, want 400", body, rec.Code, rec.Body.String())
		}
	}
	if n := countWhere(t, env, `SELECT count(*) FROM admin_audit WHERE action = 'device.command'`); n != 0 {
		t.Fatalf("%d device.command rows for refused commands, want 0", n)
	}
}

// countWhere runs one count query as the superuser. in: t, env, query. out: count.
func countWhere(t *testing.T, env *servicetest.Env, q string) int {
	t.Helper()
	var n int
	if err := env.Super.QueryRow(context.Background(), q).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
