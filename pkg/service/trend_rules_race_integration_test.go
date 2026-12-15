//go:build integration

package service_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"thesada.app/app/pkg/db"
	"thesada.app/app/pkg/service"
	"thesada.app/app/pkg/service/servicetest"
)

type hookKey struct{}

// hookTracer runs fn once, right after the first statement whose SQL holds match.
type hookTracer struct {
	match string
	once  sync.Once
	fired bool
	fn    func()
}

func (h *hookTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	if strings.Contains(d.SQL, h.match) {
		return context.WithValue(ctx, hookKey{}, true)
	}
	return ctx
}

func (h *hookTracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	if ctx.Value(hookKey{}) != true || h.fn == nil {
		return
	}
	h.once.Do(func() {
		h.fired = true
		h.fn()
	})
}

// tracedAlerts is an AlertService whose app pool runs tr.
func tracedAlerts(t *testing.T, env *servicetest.Env, tr pgx.QueryTracer) *service.AlertService {
	t.Helper()
	traced := servicetest.OpenAsTraced(t, env.BaseURL, "thesada_app", tr)
	svcs, err := service.New(env.Cfg, db.Pools{App: traced, Admin: env.Pools.Admin})
	if err != nil {
		t.Fatal(err)
	}
	return svcs.Alerts
}

// TestTrendRules_ReadingBetweenReadAndRaiseRaisesOnce lets a second reading raise
// the alert after the first one read the rule state, before it raises.
func TestTrendRules_ReadingBetweenReadAndRaiseRaisesOnce(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	ctx := context.Background()
	env.SeedTenant(t, "trend-race")
	if _, err := env.Services.Alerts.CreateTrendRule(ctx, "trend-race", service.TrendRule{
		Metric: "temp.race", Direction: "fall", Delta: 5, WindowS: 600, Severity: "warn",
	}); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name                string
		other               bool // a second reading lands between read and raise
		refire              bool // an open alert past the window already exists
		wantIDs             int
		wantTotal, wantOpen int
	}{
		{name: "control_alone_raises", wantIDs: 1, wantTotal: 1, wantOpen: 1},
		{name: "raise", other: true, wantIDs: 0, wantTotal: 1, wantOpen: 1},
		{name: "refire", other: true, refire: true, wantIDs: 0, wantTotal: 2, wantOpen: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dev := trendDevice(t, env, "trend-race", "thesada-race-"+tc.name)
			seedReading(t, env, dev, "temp.race", 60, 12*time.Minute)
			if tc.refire {
				ids, err := env.Services.Alerts.EvaluateTrends(ctx, "trend-race", dev, "temp.race", 54)
				if err != nil || len(ids) != 1 {
					t.Fatalf("first episode: ids=%v err=%v", ids, err)
				}
				if _, err := env.Super.Exec(ctx, `UPDATE device_alerts SET received_at = now() - interval '11 minutes' WHERE id = $1`, ids[0]); err != nil {
					t.Fatal(err)
				}
			}
			var otherIDs []int64
			var otherErr error
			tr := &hookTracer{match: "LEFT JOIN LATERAL"}
			if tc.other {
				tr.fn = func() {
					otherIDs, otherErr = env.Services.Alerts.EvaluateTrends(ctx, "trend-race", dev, "temp.race", 53)
				}
			}
			ids, err := tracedAlerts(t, env, tr).EvaluateTrends(ctx, "trend-race", dev, "temp.race", 53)
			if err != nil {
				t.Fatal(err)
			}
			if tc.other && (!tr.fired || otherErr != nil || len(otherIDs) != 1) {
				t.Fatalf("second reading: fired=%v ids=%v err=%v, want one alert", tr.fired, otherIDs, otherErr)
			}
			if len(ids) != tc.wantIDs {
				t.Fatalf("first reading raised %v, want %d", ids, tc.wantIDs)
			}
			if total, open := trendAlerts(t, env, dev); total != tc.wantTotal || open != tc.wantOpen {
				t.Fatalf("total=%d open=%d, want %d/%d", total, open, tc.wantTotal, tc.wantOpen)
			}
		})
	}
}

// TestTrendRules_SimultaneousRaisesSerialize starts a second raise while the first
// one has checked for an open alert and not yet inserted. The second must wait
// for the first and then see its row.
func TestTrendRules_SimultaneousRaisesSerialize(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	ctx := context.Background()
	env.SeedTenant(t, "trend-sim")
	if _, err := env.Services.Alerts.CreateTrendRule(ctx, "trend-sim", service.TrendRule{
		Metric: "temp.sim", Direction: "fall", Delta: 5, WindowS: 600, Severity: "warn",
	}); err != nil {
		t.Fatal(err)
	}
	dev := trendDevice(t, env, "trend-sim", "thesada-sim")
	seedReading(t, env, dev, "temp.sim", 60, 12*time.Minute)

	const openCheck = "cleared_at IS NULL AND raw->>'rule' = $2"
	checked := make(chan struct{})
	var checkedOnce sync.Once
	second := tracedAlerts(t, env, &hookTracer{match: openCheck, fn: func() {
		checkedOnce.Do(func() { close(checked) })
	}})

	type result struct {
		ids []int64
		err error
	}
	done := make(chan result, 1)
	first := &hookTracer{match: openCheck}
	first.fn = func() {
		go func() {
			ids, err := second.EvaluateTrends(ctx, "trend-sim", dev, "temp.sim", 53)
			done <- result{ids, err}
		}()
		// Hold the first raise until the second one waits on a lock or has
		// passed its own check.
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			select {
			case <-checked:
				return
			default:
			}
			var waiting bool
			if err := env.Super.QueryRow(ctx,
				`SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
				   AND database = (SELECT oid FROM pg_database WHERE datname = current_database()))`).Scan(&waiting); err != nil {
				t.Error(err)
				return
			}
			if waiting {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Error("second raise neither waited nor checked within 10 s")
	}
	ids, err := tracedAlerts(t, env, first).EvaluateTrends(ctx, "trend-sim", dev, "temp.sim", 54)
	if err != nil {
		t.Fatal(err)
	}
	if !first.fired {
		t.Fatal("the open alert check never ran")
	}
	var other result
	select {
	case other = <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("second reading never finished")
	}
	if other.err != nil {
		t.Fatal(other.err)
	}
	if n := len(ids) + len(other.ids); n != 1 {
		t.Fatalf("raised %v and %v, want one alert", ids, other.ids)
	}
	if total, open := trendAlerts(t, env, dev); total != 1 || open != 1 {
		t.Fatalf("total=%d open=%d, want 1/1", total, open)
	}
}
