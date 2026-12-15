//go:build integration

package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"thesada.app/app/pkg/authmw"
	"thesada.app/app/pkg/mqtt/mqtttest"
	"thesada.app/app/pkg/pki"
	"thesada.app/app/pkg/service/servicetest"
)

// TestAdminPairIssue_ClaimsTheDeviceAndStampsConfig: a pair issue is refused
// while a write holds the device, and its mqtt.port set stamps config_changed_at.
func TestAdminPairIssue_ClaimsTheDeviceAndStampsConfig(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	broker := mqtttest.StartMosquitto(t)
	s := startWebBrokerServer(t, env, broker)
	ca, _, err := pki.Bootstrap(t.TempDir(), "test-passphrase")
	if err != nil {
		t.Fatalf("bootstrap CA: %v", err)
	}
	s.ca = ca

	const tenant = "pair-claim"
	env.SeedTenant(t, tenant)
	prefix := "thesada/" + tenant + "/pc1"
	device := seedDevice(t, env, tenant, "pc1", prefix)
	user, err := env.Services.Auth.CreateUser(tenant, "pair@example.com", "Op", false)
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := env.Services.Auth.CreateSession(tenant, user.ID, "magic_link", "go-test", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	fd := mqtttest.NewFakeDevice(t, broker, prefix)
	for _, cmd := range []string{"cert.set", "config.set", "restart"} {
		fd.Handle(cmd, func(string, []byte) []mqtttest.Response { return mqtttest.OK("ok") })
	}

	chain := authmw.Middleware(env.Services.Auth, nil)(http.HandlerFunc(s.handleAdminDevicePairIssue))
	post := func() string {
		req := httptest.NewRequest(http.MethodPost, "/admin/devices/"+device.ID.String()+"/pair/issue", nil)
		req.SetPathValue("id", device.ID.String())
		req.AddCookie(&http.Cookie{Name: authmw.CookieName, Value: token})
		rec := httptest.NewRecorder()
		chain.ServeHTTP(rec, req)
		if rec.Code != http.StatusFound {
			t.Fatalf("pair issue = %d %s", rec.Code, rec.Body.String())
		}
		return rec.Header().Get("Location")
	}

	claim, ok := s.claimDeviceWrite(device.ID, time.Minute)
	if !ok {
		t.Fatal("claim refused")
	}
	if loc := post(); !strings.Contains(loc, "pair_busy") {
		t.Fatalf("pair while a write runs redirected to %q, want pair_busy", loc)
	}
	time.Sleep(500 * time.Millisecond)
	if n := fd.Calls("cert.set"); n != 0 || configChangedAt(t, env, device) != nil {
		t.Fatalf("pair while a write runs: device saw %d cert.set, config_changed_at %v", n, configChangedAt(t, env, device))
	}
	s.releaseDeviceWrite(device.ID, claim)

	// The test broker has no dynsec, so the issue may stop after config.set.
	// The stamp and the claim release are what this checks.
	before := time.Now()
	post()
	if n := fd.Calls("config.set"); n != 1 {
		t.Fatalf("config.set calls = %d, want 1", n)
	}
	if at := configChangedAt(t, env, device); at == nil || at.Before(before.Add(-time.Second)) {
		t.Fatalf("config_changed_at = %v, want a stamp at or after %v", at, before)
	}
	if _, ok := s.claimDeviceWrite(device.ID, time.Minute); !ok {
		t.Fatal("the pair issue kept the device write claim")
	}
}

// TestPreemptiveCertClear_StampsConfig: the port flip of a delete or revoke
// stamps config_changed_at before it is sent.
func TestPreemptiveCertClear_StampsConfig(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	broker := mqtttest.StartMosquitto(t)
	s := startWebBrokerServer(t, env, broker)

	const tenant = "preempt-stamp"
	env.SeedTenant(t, tenant)
	prefix := "thesada/" + tenant + "/ps1"
	device := seedDevice(t, env, tenant, "ps1", prefix)
	fd := mqtttest.NewFakeDevice(t, broker, prefix)
	for _, cmd := range []string{"config.set", "cert.clear", "restart"} {
		fd.Handle(cmd, func(string, []byte) []mqtttest.Response { return mqtttest.OK("ok") })
	}

	before := time.Now()
	preemptiveCertClear(context.Background(), s, device, "test", true)
	at := configChangedAt(t, env, device)
	if at == nil || !at.After(before) {
		t.Fatalf("config_changed_at = %v, want a window past %v", at, before)
	}
	deadline := time.Now().Add(5 * time.Second)
	for fd.Calls("restart") == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("sequence did not reach restart: config.set %d cert.clear %d",
				fd.Calls("config.set"), fd.Calls("cert.clear"))
		}
		time.Sleep(50 * time.Millisecond)
	}
}
