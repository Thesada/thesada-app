//go:build integration

package service_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"thesada.app/app/pkg/service"
	"thesada.app/app/pkg/service/servicetest"
)

// trendRuleIDs lists a tenant's trend rule ids through the service.
func trendRuleIDs(t *testing.T, env *servicetest.Env, tenant string) map[uuid.UUID]bool {
	t.Helper()
	list, err := env.Services.Alerts.ListTrendRules(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	out := map[uuid.UUID]bool{}
	for _, r := range list {
		out[r.ID] = true
	}
	return out
}

// TestTrendRules_ReassignDropsDeviceRules checks a reassign deletes the rules that
// name the device and clears its open trend alerts, and keeps the old tenant's other rules.
func TestTrendRules_ReassignDropsDeviceRules(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	ctx := context.Background()
	alerts := env.Services.Alerts
	env.SeedTenant(t, "trend-old")
	env.SeedTenant(t, "trend-new")
	moved := trendDevice(t, env, "trend-old", "thesada-trend-moved")
	stays := trendDevice(t, env, "trend-old", "thesada-trend-stays")

	rule := func(pk *uuid.UUID) uuid.UUID {
		t.Helper()
		id, err := alerts.CreateTrendRule(ctx, "trend-old", service.TrendRule{
			DevicePK: pk, Metric: "temp.boiler", Direction: "fall", Delta: 5, WindowS: 600, Severity: "warn",
		})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	onMoved, onStays, wide := rule(&moved), rule(&stays), rule(nil)

	seedReading(t, env, moved, "temp.boiler", 60, 12*time.Minute)
	if ids, err := alerts.EvaluateTrends(ctx, "trend-old", moved, "temp.boiler", 50); err != nil || len(ids) != 2 {
		t.Fatalf("before the move: ids=%v err=%v, want one alert per matching rule", ids, err)
	}

	if err := env.Services.Devices.Reassign(ctx, moved, "trend-old"); err != nil {
		t.Fatalf("same-tenant Reassign: %v", err)
	}
	if got := trendRuleIDs(t, env, "trend-old"); len(got) != 3 || !got[onMoved] {
		t.Fatalf("a same-tenant reassign changed the rules: %v", got)
	}
	if _, open := trendAlerts(t, env, moved); open != 2 {
		t.Fatalf("a same-tenant reassign left %d open trend alerts, want 2", open)
	}

	if err := env.Services.Devices.Reassign(ctx, moved, "trend-new"); err != nil {
		t.Fatalf("Reassign: %v", err)
	}
	got := trendRuleIDs(t, env, "trend-old")
	if len(got) != 2 || !got[onStays] || !got[wide] {
		t.Fatalf("old tenant rules after the move = %v, want only %s and %s", got, onStays, wide)
	}
	var left int
	if err := env.Super.QueryRow(ctx, `SELECT count(*) FROM alert_rules WHERE device_pk = $1`, moved).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != 0 {
		t.Fatalf("%d rules still name the moved device", left)
	}
	if total, open := trendAlerts(t, env, moved); total != 2 || open != 0 {
		t.Fatalf("after the move total=%d open=%d, want 2/0: history stays, nothing open", total, open)
	}
	if got := trendRuleIDs(t, env, "trend-new"); len(got) != 0 {
		t.Fatalf("new tenant lists %d rules, want none", len(got))
	}
}
