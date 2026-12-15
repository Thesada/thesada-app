//go:build integration

package mqtt

import (
	"context"
	"testing"
	"time"

	"thesada.app/app/pkg/service"
	"thesada.app/app/pkg/service/servicetest"
	"thesada.app/app/pkg/ws"
)

// A stalled database holds a reading's trend check only until its deadline.
func TestHandleSensor_TrendCheckStopsAtItsDeadline(t *testing.T) {
	env := servicetest.Start(t)
	ctx := context.Background()
	const tenant, dev = "sens-trend", "dev-trend"
	env.SeedTenant(t, tenant)
	if _, err := env.Services.Devices.Upsert(tenant, dev, "", "", "", "thesada/"+tenant+"/"+dev); err != nil {
		t.Fatalf("seed device: %v", err)
	}
	if _, err := env.Services.Alerts.CreateTrendRule(ctx, tenant, service.TrendRule{
		Metric: "temp", Direction: "either", Delta: 5, WindowS: 600, Severity: "warn",
	}); err != nil {
		t.Fatal(err)
	}
	orig := trendEvalTimeout
	trendEvalTimeout = 200 * time.Millisecond
	t.Cleanup(func() { trendEvalTimeout = orig })

	lock, err := env.Super.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lock.Rollback(ctx) })
	if _, err := lock.Exec(ctx, `LOCK TABLE alert_rules IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}

	c := &Client{services: env.Services, hub: ws.New(env.Cfg)}
	done := make(chan struct{})
	go func() {
		c.handleSensor(tenant, dev, "temp", []byte("21.5"), false)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handleSensor still waits on the stalled trend check after 5 s")
	}
	var rows int
	if err := env.Super.QueryRow(ctx, `SELECT count(*) FROM device_telemetry t
		JOIN devices d ON d.id = t.device_pk WHERE d.tenant_id = $1`, tenant).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("reading stored = %d, %v, want 1", rows, err)
	}
}
