//go:build integration

// Real-Postgres contracts for alert dispatch under RLS, plus the delivery
// retry / dead-letter / redispatch lifecycle. These drive Dispatch and Sweep
// against a testcontainers TimescaleDB with RLS enabled, on the same App and
// Admin pools main.go wires in; sends are stubbed via the Notifier seams.
//
//	go test -tags integration -run TestDispatch ./pkg/alerts/...
package alerts

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"thesada.app/app/pkg/db"
	"thesada.app/app/pkg/safego/safegotest"
	"thesada.app/app/pkg/service/servicetest"
)

// seedAlert inserts tenant -> device -> alert via the superuser pool and
// returns the device pk and alert id.
func seedAlert(t *testing.T, env *servicetest.Env, tenant string) (string, int64) {
	t.Helper()
	ctx := context.Background()
	env.SeedTenant(t, tenant)
	var devicePk string
	if err := env.Super.QueryRow(ctx,
		`INSERT INTO devices (tenant_id, device_id, display_name)
		 VALUES ($1, $2, $3) RETURNING id`,
		tenant, "owb-test-1", "Test OWB").Scan(&devicePk); err != nil {
		t.Fatalf("seed device: %v", err)
	}
	var alertID int64
	if err := env.Super.QueryRow(ctx,
		`INSERT INTO device_alerts (device_pk, severity, code, message)
		 VALUES ($1, 'crit', 'TEST', 'boiler over temperature') RETURNING id`,
		devicePk).Scan(&alertID); err != nil {
		t.Fatalf("seed alert: %v", err)
	}
	return devicePk, alertID
}

// seedEmailSub subscribes a fresh user to the device via the email channel.
func seedEmailSub(t *testing.T, env *servicetest.Env, tenant, devicePk, email string) {
	t.Helper()
	ctx := context.Background()
	var userID string
	if err := env.Super.QueryRow(ctx,
		`INSERT INTO users (tenant_id, email) VALUES ($1, $2) RETURNING id`,
		tenant, email).Scan(&userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	seedSub(t, env, userID, devicePk, "email", email, "warn")
}

// seedSub subscribes userID through a kind/target channel, creating the channel
// when missing. devicePk "" means all devices.
func seedSub(t *testing.T, env *servicetest.Env, userID, devicePk, kind, target, severity string) {
	t.Helper()
	ctx := context.Background()
	var chID string
	if err := env.Super.QueryRow(ctx, `
		INSERT INTO notification_channels (user_id, kind, target, confirmed_at) VALUES ($1, $2, $3, now())
		ON CONFLICT (user_id, kind, target) DO UPDATE SET target = EXCLUDED.target
		RETURNING id`, userID, kind, target).Scan(&chID); err != nil {
		t.Fatalf("seed channel: %v", err)
	}
	var dev, dest any
	if devicePk != "" {
		dev = devicePk
	}
	if kind == "webhook" {
		dest = target
	}
	if _, err := env.Super.Exec(ctx, `
		INSERT INTO alert_subscriptions (user_id, device_pk, channel, min_severity, destination, channel_id)
		VALUES ($1, $2, $3, $4, $5, $6)`, userID, dev, kind, severity, dest, chID); err != nil {
		t.Fatalf("seed subscription: %v", err)
	}
}

// deliveryRow reads the lifecycle columns out-of-band via the superuser pool.
func deliveryRow(t *testing.T, env *servicetest.Env, alertID int64) (status string, attempts int, email, tg bool, next time.Time) {
	t.Helper()
	if err := env.Super.QueryRow(context.Background(),
		`SELECT delivery_status, delivery_attempts, delivered_email, delivered_telegram, next_attempt_at
		 FROM device_alerts WHERE id = $1`, alertID).Scan(&status, &attempts, &email, &tg, &next); err != nil {
		t.Fatalf("read delivery row: %v", err)
	}
	return status, attempts, email, tg, next
}

// makeDue rewinds next_attempt_at so the sweeper considers the alert due now.
func makeDue(t *testing.T, env *servicetest.Env, alertID int64) {
	t.Helper()
	if _, err := env.Super.Exec(context.Background(),
		`UPDATE device_alerts SET next_attempt_at = now() - interval '1 minute' WHERE id = $1`,
		alertID); err != nil {
		t.Fatalf("rewind next_attempt_at: %v", err)
	}
}

// TestDispatch_WebhookRetrySkipsTheDestinationThatSucceeded checks a failed
// subscription is the only one posted on the next attempt.
// in: t. out: none.
func TestDispatch_WebhookRetrySkipsTheDestinationThatSucceeded(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	ctx := context.Background()
	const tenant = "hook-retry"
	devicePk, alertID := seedAlert(t, env, tenant)
	seedWebhookSub(t, env, tenant, devicePk, "ok-hook@a.test", "https://ok.example/hook")
	seedWebhookSub(t, env, tenant, devicePk, "bad-hook@a.test", "https://bad.example/hook")

	badLeft := 1
	var calls []string
	env.Cfg.AlertMaxAttempts = 5
	n := New(env.Cfg, env.Pools, nil)
	n.webhookHTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls = append(calls, r.URL.Host)
		code := 204
		if r.URL.Host == "bad.example" && badLeft > 0 {
			badLeft--
			code = 500
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
	})}

	if err := n.Dispatch(ctx, tenant, alertID); err != nil {
		t.Fatal(err)
	}
	status, _, _, _, _ := deliveryRow(t, env, alertID)
	if status == "delivered" {
		t.Fatal("one failed webhook marked the alert delivered")
	}
	if n := countHost(calls, "ok.example"); n != 1 {
		t.Fatalf("first pass ok.example calls = %d, want 1", n)
	}

	calls = nil
	if err := n.Dispatch(ctx, tenant, alertID); err != nil {
		t.Fatal(err)
	}
	if n := countHost(calls, "ok.example"); n != 0 {
		t.Fatalf("retry posted the destination that already succeeded (%d)", n)
	}
	if n := countHost(calls, "bad.example"); n != 1 {
		t.Fatalf("retry bad.example calls = %d, want 1", n)
	}
	var hook bool
	if err := env.Super.QueryRow(ctx, `SELECT delivered_webhook FROM device_alerts WHERE id = $1`, alertID).Scan(&hook); err != nil {
		t.Fatal(err)
	}
	if !hook {
		t.Fatal("both destinations succeeded and the webhook flag stayed false")
	}
}

// seedWebhookSub inserts one webhook subscription for the device.
// in: t, env, tenant, device pk, email, destination. out: none.
func seedWebhookSub(t *testing.T, env *servicetest.Env, tenant, devicePk, email, dest string) {
	t.Helper()
	ctx := context.Background()
	var userID string
	if err := env.Super.QueryRow(ctx,
		`INSERT INTO users (tenant_id, email) VALUES ($1, $2) RETURNING id`,
		tenant, email).Scan(&userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	seedSub(t, env, userID, devicePk, "webhook", dest, "warn")
}

// countHost counts request hosts in a dispatch's webhook calls.
// in: hosts, wanted host. out: count.
func countHost(hosts []string, want string) int {
	n := 0
	for _, h := range hosts {
		if h == want {
			n++
		}
	}
	return n
}

func TestDispatch_TenantScope(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	ctx := context.Background()
	devicePk, alertID := seedAlert(t, env, "acme")
	n := New(env.Cfg, env.Pools, nil)

	// No subscribers: Dispatch must still see the alert row through RLS,
	// mark it 'none', and return nil. Pre-fix this failed with "alert
	// lookup: no rows in result set" because app.tenant_id was never set
	// on the App pool.
	if err := n.Dispatch(ctx, "acme", alertID); err != nil {
		t.Fatalf("Dispatch with tenant GUC: %v", err)
	}
	if status, _, _, _, _ := deliveryRow(t, env, alertID); status != "none" {
		t.Fatalf("delivery_status = %q, want none (no matching subscription)", status)
	}

	// A different tenant must NOT see the row - proves the queries really
	// run under the RLS policy rather than some bypass.
	env.SeedTenant(t, "intruder")
	if err := n.Dispatch(ctx, "intruder", alertID); err == nil {
		t.Fatal("Dispatch under wrong tenant should fail the alert lookup")
	}

	// Empty tenant is rejected outright (db.ErrNoTenant), never a silent
	// zero-row read.
	if err := n.Dispatch(ctx, "", alertID); err == nil {
		t.Fatal("Dispatch with empty tenant should be rejected")
	}

	// Seed a matching email subscription and check the tx-scoped helpers see
	// alert + recipient, all under the tenant GUC.
	seedEmailSub(t, env, "acme", devicePk, "ops@example.com")
	err := db.WithTenant(ctx, n.db, "acme", func(tx pgx.Tx) error {
		row, err := n.loadAlert(ctx, tx, alertID)
		if err != nil {
			return err
		}
		if row.severity != "crit" || row.message != "boiler over temperature" {
			t.Errorf("loadAlert row mismatch: %+v", row)
		}
		recipients, err := n.loadRecipients(ctx, tx, alertID)
		if err != nil {
			return err
		}
		if len(recipients) != 1 || recipients[0].target != "ops@example.com" {
			t.Errorf("loadRecipients = %+v, want one ops@example.com", recipients)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("tenant-scoped helpers: %v", err)
	}

	// recordOutcome ORs the per-channel flags and stamps the lifecycle.
	if err := n.recordOutcome(ctx, "acme", alertID, deliveryFlags{email: true}, "delivered", 1, time.Time{}); err != nil {
		t.Fatalf("recordOutcome: %v", err)
	}
	status, attempts, email, tg, _ := deliveryRow(t, env, alertID)
	if status != "delivered" || attempts != 1 || !email || tg {
		t.Fatalf("delivery row = %s/%d email:%v tg:%v, want delivered/1 email:true tg:false",
			status, attempts, email, tg)
	}
}

func TestDispatch_FailedSendSchedulesRetry_ThenDeadLetters(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	ctx := context.Background()
	devicePk, alertID := seedAlert(t, env, "acme")
	seedEmailSub(t, env, "acme", devicePk, "ops@example.com")

	env.Cfg.AlertMaxAttempts = 2
	env.Cfg.AlertRetryBase = time.Minute
	n := New(env.Cfg, env.Pools, nil)
	sends := 0
	n.sendEmail = func(_, _, _, _ string) error { sends++; return errors.New("smtp down") }

	// Attempt 1: send fails -> row stays pending with a future next_attempt_at.
	if err := n.Dispatch(ctx, "acme", alertID); err != nil {
		t.Fatalf("Dispatch attempt 1: %v", err)
	}
	status, attempts, email, _, next := deliveryRow(t, env, alertID)
	if status != "pending" || attempts != 1 || email {
		t.Fatalf("after attempt 1: %s/%d email:%v, want pending/1 email:false", status, attempts, email)
	}
	if !next.After(time.Now().Add(30 * time.Second)) {
		t.Fatalf("next_attempt_at = %v, want backed off ~1m into the future", next)
	}

	// Attempt 2 exhausts the budget -> dead, and no further dispatch sends.
	if err := n.Dispatch(ctx, "acme", alertID); err != nil {
		t.Fatalf("Dispatch attempt 2: %v", err)
	}
	if status, attempts, _, _, _ = deliveryRow(t, env, alertID); status != "dead" || attempts != 2 {
		t.Fatalf("after attempt 2: %s/%d, want dead/2", status, attempts)
	}
	if err := n.Dispatch(ctx, "acme", alertID); err != nil {
		t.Fatalf("Dispatch on dead row: %v", err)
	}
	if sends != 2 {
		t.Fatalf("sends = %d, want 2 (dead row must not re-send)", sends)
	}
}

func TestSweep_RedeliversPendingAcrossTenants(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	ctx := context.Background()
	pkA, alertA := seedAlert(t, env, "acme")
	seedEmailSub(t, env, "acme", pkA, "ops@acme.example")
	pkB, alertB := seedAlert(t, env, "globex")
	seedEmailSub(t, env, "globex", pkB, "ops@globex.example")

	env.Cfg.AlertMaxAttempts = 5
	env.Cfg.AlertRetryBase = time.Minute
	n := New(env.Cfg, env.Pools, nil)
	n.sendEmail = func(_, _, _, _ string) error { return errors.New("smtp down") }

	for _, pair := range []struct {
		tenant string
		id     int64
	}{{"acme", alertA}, {"globex", alertB}} {
		if err := n.Dispatch(ctx, pair.tenant, pair.id); err != nil {
			t.Fatalf("Dispatch %s: %v", pair.tenant, err)
		}
	}

	// Not yet due: a sweep must not touch either row.
	n.sendEmail = func(_, _, _, _ string) error { return nil }
	n.Sweep(ctx)
	if status, attempts, _, _, _ := deliveryRow(t, env, alertA); status != "pending" || attempts != 1 {
		t.Fatalf("sweep before due: %s/%d, want pending/1", status, attempts)
	}

	// Due: one sweep pass redelivers both tenants' alerts through the
	// admin scan + tenant-scoped dispatch path.
	makeDue(t, env, alertA)
	makeDue(t, env, alertB)
	n.Sweep(ctx)
	for _, id := range []int64{alertA, alertB} {
		status, attempts, email, _, _ := deliveryRow(t, env, id)
		if status != "delivered" || attempts != 2 || !email {
			t.Fatalf("after sweep, alert %d: %s/%d email:%v, want delivered/2 email:true", id, status, attempts, email)
		}
	}

	// Startup-shaped case: a row that never got its inline dispatch (process
	// death) is picked up by a sweep with zero prior attempts.
	pkC, alertC := seedAlert(t, env, "initech")
	seedEmailSub(t, env, "initech", pkC, "ops@initech.example")
	makeDue(t, env, alertC)
	n.Sweep(ctx)
	if status, attempts, _, _, _ := deliveryRow(t, env, alertC); status != "delivered" || attempts != 1 {
		t.Fatalf("startup redispatch: %s/%d, want delivered/1", status, attempts)
	}
}

// panicInSender is a named frame that only a stack taken before unwinding holds.
func panicInSender() { panic("alert text broke the sender") }

func TestSweep_PanickingRowDoesNotStopThePass(t *testing.T) {
	env := servicetest.Start(t)
	ctx := context.Background()
	pkA, alertA := seedAlert(t, env, "acme")
	seedEmailSub(t, env, "acme", pkA, "ops@acme.example")
	pkB, alertB := seedAlert(t, env, "globex")
	seedEmailSub(t, env, "globex", pkB, "ops@globex.example")
	seedTelegramSub(t, env, "acme", pkA, "12345")
	makeDue(t, env, alertA)
	makeDue(t, env, alertB)

	env.Cfg.AlertMaxAttempts = 2
	env.Cfg.AlertRetryBase = time.Hour
	log := safegotest.Capture(t)
	n := New(env.Cfg, env.Pools, nil)
	// The sweep runs in id order, so acme's row panics before globex's is read.
	// acme's first send lands and every later one panics, in either channel order.
	var acme []string
	send := func(channel string) {
		acme = append(acme, channel)
		if len(acme) > 1 {
			panicInSender()
		}
	}
	n.sendEmail = func(to, _, _, _ string) error {
		if to == "ops@acme.example" {
			send("email")
		}
		return nil
	}
	n.sendTG = func(_ context.Context, _, _ string) error { send("telegram"); return nil }
	n.Sweep(ctx)
	rec := log.Find("goroutine.panic", "alerts.redispatch")
	if rec == nil || rec["alert_id"] != float64(alertA) {
		t.Fatalf("panic record = %v, want alerts.redispatch for alert %d", rec, alertA)
	}
	if stack, _ := rec["stack"].(string); !strings.Contains(stack, "alerts.panicInSender") {
		t.Fatalf("stack lost the panicking frame: %q", stack)
	}
	if status, _, _, _, _ := deliveryRow(t, env, alertB); status != "delivered" {
		t.Fatalf("row after the panicking one: %s, want delivered", status)
	}

	// The panic counts as an attempt: backoff pushes the row out of the due
	// set, and the channel that sent before it is kept.
	if len(acme) != 2 {
		t.Fatalf("acme sends %v, want one landed and one panicked", acme)
	}
	status, attempts, email, tg, next := deliveryRow(t, env, alertA)
	if status != "pending" || attempts != 1 || time.Until(next) < 30*time.Minute ||
		email != (acme[0] == "email") || tg != (acme[0] == "telegram") {
		t.Fatalf("panicked row = %s/%d email:%v tg:%v next:%v, want pending/1, only %s kept, next an hour out",
			status, attempts, email, tg, next, acme[0])
	}
	n.Sweep(ctx)
	if len(acme) != 2 {
		t.Fatalf("acme sends %v on a pass inside the backoff, want none", acme)
	}

	// A row that panics every time goes dead at the attempt budget, and the
	// kept channel is not sent again.
	makeDue(t, env, alertA)
	n.Sweep(ctx)
	if status, attempts, _, _, _ := deliveryRow(t, env, alertA); status != "dead" || attempts != 2 {
		t.Fatalf("panicked row at the budget = %s/%d, want dead/2", status, attempts)
	}
	if len(acme) != 3 || acme[2] != acme[1] {
		t.Fatalf("acme sends %v, want the kept %s sent once", acme, acme[0])
	}
}

func seedTelegramSub(t *testing.T, env *servicetest.Env, tenant, devicePk, chatID string) {
	t.Helper()
	ctx := context.Background()
	var userID string
	if err := env.Super.QueryRow(ctx,
		`INSERT INTO users (tenant_id, email, telegram_chat_id) VALUES ($1, $2, $3) RETURNING id`,
		tenant, "tg-"+chatID+"@"+tenant+".example", chatID).Scan(&userID); err != nil {
		t.Fatalf("seed tg user: %v", err)
	}
	seedSub(t, env, userID, devicePk, "telegram", chatID, "warn")
}

func TestDispatch_UnconfiguredSMTP_NeverMarksDelivered(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	ctx := context.Background()
	devicePk, alertID := seedAlert(t, env, "acme")
	seedEmailSub(t, env, "acme", devicePk, "ops@example.com")

	// Default send seam, no SMTP host: the send must fail (mailer.SendMIME
	// would silently no-op and return nil), leaving the row pending on its
	// way to a loud dead-letter - never delivered-with-nothing-sent.
	env.Cfg.SMTPHost = ""
	env.Cfg.AlertMaxAttempts = 5
	env.Cfg.AlertRetryBase = time.Minute
	n := New(env.Cfg, env.Pools, nil)
	if err := n.Dispatch(ctx, "acme", alertID); err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	status, attempts, email, _, _ := deliveryRow(t, env, alertID)
	if status != "pending" || attempts != 1 || email {
		t.Fatalf("delivery row = %s/%d email:%v, want pending/1 email:false", status, attempts, email)
	}
}

func TestDispatch_PartialChannelFailure_RetriesOnlyFailedChannel(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	ctx := context.Background()
	devicePk, alertID := seedAlert(t, env, "acme")
	seedEmailSub(t, env, "acme", devicePk, "ops@example.com")
	var userID string
	if err := env.Super.QueryRow(ctx,
		`INSERT INTO users (tenant_id, email, telegram_chat_id) VALUES ($1, $2, $3) RETURNING id`,
		"acme", "tg@example.com", "12345").Scan(&userID); err != nil {
		t.Fatalf("seed tg user: %v", err)
	}
	seedSub(t, env, userID, devicePk, "telegram", "12345", "warn")

	env.Cfg.AlertMaxAttempts = 5
	env.Cfg.AlertRetryBase = time.Minute
	n := New(env.Cfg, env.Pools, nil)
	emailSends, tgSends := 0, 0
	n.sendEmail = func(_, _, _, _ string) error { emailSends++; return nil }
	n.sendTG = func(_ context.Context, _, _ string) error { tgSends++; return errors.New("telegram 502") }

	// Email lands, telegram fails -> pending with delivered_email already set.
	if err := n.Dispatch(ctx, "acme", alertID); err != nil {
		t.Fatalf("Dispatch attempt 1: %v", err)
	}
	status, attempts, email, tg, _ := deliveryRow(t, env, alertID)
	if status != "pending" || attempts != 1 || !email || tg {
		t.Fatalf("after attempt 1: %s/%d email:%v tg:%v, want pending/1 email:true tg:false",
			status, attempts, email, tg)
	}

	// Retry succeeds on telegram and must not re-send the email.
	n.sendTG = func(_ context.Context, _, _ string) error { tgSends++; return nil }
	if err := n.Dispatch(ctx, "acme", alertID); err != nil {
		t.Fatalf("Dispatch attempt 2: %v", err)
	}
	status, attempts, email, tg, _ = deliveryRow(t, env, alertID)
	if status != "delivered" || attempts != 2 || !email || !tg {
		t.Fatalf("after attempt 2: %s/%d email:%v tg:%v, want delivered/2 both true",
			status, attempts, email, tg)
	}
	if emailSends != 1 || tgSends != 2 {
		t.Fatalf("sends email:%d tg:%d, want email:1 tg:2", emailSends, tgSends)
	}
}

// A shutdown that lands during the send must not lose the record of it, or
// the next sweep sends the email again.
func TestDispatch_ShutdownDuringSendStillRecordsTheOutcome(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	devicePk, alertID := seedAlert(t, env, "acme")
	seedEmailSub(t, env, "acme", devicePk, "ops@example.com")

	n := New(env.Cfg, env.Pools, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n.sendEmail = func(_, _, _, _ string) error { cancel(); return nil }
	if err := n.Dispatch(ctx, "acme", alertID); err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	if status, attempts, email, _, _ := deliveryRow(t, env, alertID); status != "delivered" || attempts != 1 || !email {
		t.Fatalf("after a cancelled send: %s/%d email:%v, want delivered/1 email:true", status, attempts, email)
	}
}

// A user subscribed to the device and to all devices on one channel gets one
// email. Two webhook destinations of one user stay two.
func TestDispatch_OverlappingSubscriptionsSendOnce(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	ctx := context.Background()
	devicePk, alertID := seedAlert(t, env, "acme")
	seedEmailSub(t, env, "acme", devicePk, "ops@example.com")
	var userID string
	if err := env.Super.QueryRow(ctx, `SELECT id FROM users WHERE email = 'ops@example.com'`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	seedSub(t, env, userID, "", "email", "ops@example.com", "info")
	seedSub(t, env, userID, devicePk, "webhook", "https://a.example/hook", "warn")
	seedSub(t, env, userID, "", "webhook", "https://b.example/hook", "warn")
	n := New(env.Cfg, env.Pools, nil)
	err := db.WithTenant(ctx, n.db, "acme", func(tx pgx.Tx) error {
		recipients, err := n.loadRecipients(ctx, tx, alertID)
		if err != nil {
			return err
		}
		emails, hooks := 0, 0
		for _, r := range recipients {
			switch r.channel {
			case "email":
				emails++
			case "webhook":
				hooks++
			}
		}
		if emails != 1 || hooks != 2 {
			t.Errorf("recipients = %d email, %d webhook, want 1 and 2: %+v", emails, hooks, recipients)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
