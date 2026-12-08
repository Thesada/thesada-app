// Auto-extracted from service.go on 2026-05-05.
// Lives in package service. Imports cleaned by goimports.
package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"thesada.app/app/pkg/config"
	"thesada.app/app/pkg/db"
)

// AlertSubscription maps to the alert_subscriptions table.
type AlertSubscription struct {
	ID          uuid.UUID  `json:"id"`
	UserID      uuid.UUID  `json:"user_id"`
	DevicePK    *uuid.UUID `json:"device_pk"`
	Channel     string     `json:"channel"`
	Destination *string    `json:"destination,omitempty"`
	ChannelID   *uuid.UUID `json:"channel_id,omitempty"`
	Target      string     `json:"target,omitempty"`
	Enabled     bool       `json:"enabled"`
	Confirmed   bool       `json:"confirmed"`
	MinSeverity string     `json:"min_severity"`
	CreatedAt   time.Time  `json:"created_at"`
}

// AlertService handles device_alerts ingest and alert_subscriptions CRUD.
type AlertService struct {
	cfg          *config.Config
	pools        db.Pools
	trendMetrics trendMetricCache
}

// ErrDuplicateAlert: the device already stored the same JSON payload inside
// alertDedupWindow. Carries the existing row id alongside.
var ErrDuplicateAlert = errors.New("duplicate alert within window")

// alertDedupWindow sits under the 15 minute rule cooldown the firmware
// examples ship, so at-least-once redelivery collapses and a repeat does not.
const alertDedupWindow = 10 * time.Minute

// InsertAlert inserts a new alert and returns its id, or the existing id with
// ErrDuplicateAlert when the same payload from this device is inside the
// window. A nil raw never dedups (nothing to compare).
// Tenant-scoped through WithTenant: device_alerts is RLS-policed transitive
// via device_pk -> devices.tenant_id. Called from the MQTT ingest path with
// the tenant pinned from the topic.
// in: ctx, tenantID, device_pk, severity, code, message, raw JSON.
// out: alert id, or existing id + ErrDuplicateAlert, or error.
func (s *AlertService) InsertAlert(ctx context.Context, tenantID string, devicePk uuid.UUID, severity, code, message string, rawJSON []byte) (int64, error) {
	var id int64
	err := db.WithTenant(ctx, s.pools.App, tenantID, func(tx pgx.Tx) error {
		var err error
		id, err = s.insertAlertTx(ctx, tx, tenantID, devicePk, severity, code, message, rawJSON)
		return err
	})
	return id, err
}

// insertAlertTx is InsertAlert inside the caller's tenant transaction.
// in: ctx, tx, tenantID, device_pk, severity, code, message, raw JSON.
// out: alert id, or existing id + ErrDuplicateAlert, or error.
func (s *AlertService) insertAlertTx(ctx context.Context, tx pgx.Tx, tenantID string, devicePk uuid.UUID, severity, code, message string, rawJSON []byte) (int64, error) {
	const dupQuery = `
		SELECT id FROM device_alerts
		WHERE device_pk = $1 AND raw = $2::jsonb
		  AND received_at > now() - $3::interval
		LIMIT 1`
	const query = `
		INSERT INTO device_alerts (device_pk, received_at, severity, code, message, raw, delivered_email, delivered_telegram)
		VALUES ($1, NOW(), $2, $3, $4, $5, false, false)
		RETURNING id`

	var id int64
	switch err := tx.QueryRow(ctx, dupQuery, devicePk, rawJSON, alertDedupWindow.String()).Scan(&id); {
	case err == nil:
		return id, ErrDuplicateAlert
	case !errors.Is(err, pgx.ErrNoRows):
		return 0, err
	}
	max := 0
	if s.cfg != nil {
		max = s.cfg.QuotaEventsPerDay
	}
	if err := quotaAllowEvent(ctx, tx, tenantID, max); err != nil {
		return 0, err
	}
	err := tx.QueryRow(ctx, query, devicePk, severity, code, message, rawJSON).Scan(&id)
	return id, err
}

// RecentAlerts returns the last N alerts for a device, filtered by optional severity.
// Tenant-scoped through WithTenant.
// in: ctx, tenantID, device_pk, severity (optional), limit. out: []device_alerts rows.
func (s *AlertService) RecentAlerts(ctx context.Context, tenantID string, devicePk uuid.UUID, severity string, limit int) ([]device_alerts, error) {
	query := `
		SELECT id, device_pk, received_at, severity, code, message, raw, delivered_email, delivered_telegram, delivered_webhook
		FROM device_alerts WHERE device_pk = $1`
	args := []interface{}{devicePk}
	if severity != "" {
		args = append(args, severity)
		query += fmt.Sprintf(" AND severity = $%d", len(args))
	}
	args = append(args, limit)
	query += fmt.Sprintf(" ORDER BY received_at DESC LIMIT $%d", len(args))

	var alerts []device_alerts
	err := db.WithTenant(ctx, s.pools.App, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a device_alerts
			if err := rows.Scan(&a.ID, &a.DevicePK, &a.ReceivedAt, &a.Severity, &a.Code, &a.Message, &a.Raw, &a.DeliveredEmail, &a.DeliveredTelegram, &a.DeliveredWebhook); err != nil {
				return err
			}
			alerts = append(alerts, a)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return alerts, nil
}

// RecentByTenant returns the latest N alerts across all devices in a tenant,
// joined with the device_id text for display. Tenant-scoped through WithTenant.
// in: ctx, tenant_id, limit. out: rows with embedded device_id and device_pk.
func (s *AlertService) RecentByTenant(ctx context.Context, tenantID string, limit int) ([]TenantAlertRow, error) {
	const query = `
		SELECT a.id, a.device_pk, d.device_id, a.received_at, a.severity, a.code, a.message, a.cleared_at
		FROM device_alerts a
		JOIN devices d ON d.id = a.device_pk
		WHERE d.tenant_id = $1
		ORDER BY a.received_at DESC
		LIMIT $2`

	var out []TenantAlertRow
	err := db.WithTenant(ctx, s.pools.App, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, query, tenantID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r TenantAlertRow
			if err := rows.Scan(&r.ID, &r.DevicePK, &r.DeviceID, &r.ReceivedAt, &r.Severity, &r.Code, &r.Message, &r.ClearedAt); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ListSubscriptions returns all alert subscriptions for a user.
// Tenant-scoped through WithTenant: alert_subscriptions is RLS-policed
// transitive via user_id -> users.tenant_id.
// in: ctx, tenantID, user_id. out: []AlertSubscription.
func (s *AlertService) ListSubscriptions(ctx context.Context, tenantID string, userID uuid.UUID) ([]AlertSubscription, error) {
	const query = `
		SELECT s.id, s.user_id, s.device_pk, s.channel, s.destination, s.channel_id,
		       coalesce(` + ChannelTargetSQL + `, ''), coalesce(c.enabled, false),
		       coalesce(` + channelConfirmedSQL + `, false), s.min_severity, s.created_at
		FROM alert_subscriptions s
		LEFT JOIN notification_channels c ON c.id = s.channel_id
		LEFT JOIN users u ON u.id = c.user_id
		WHERE s.user_id = $1 ORDER BY s.created_at`
	var out []AlertSubscription
	err := db.WithTenant(ctx, s.pools.App, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, query, userID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var sub AlertSubscription
			if err := rows.Scan(&sub.ID, &sub.UserID, &sub.DevicePK, &sub.Channel,
				&sub.Destination, &sub.ChannelID, &sub.Target, &sub.Enabled, &sub.Confirmed, &sub.MinSeverity, &sub.CreatedAt); err != nil {
				return err
			}
			out = append(out, sub)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// CreateSubscription subscribes by kind, as the API does: email goes to the
// account address, telegram to the oldest telegram channel, webhook to the URL.
// The channel is created when missing (telegram needs one already).
// in: ctx, tenantID, user id, device pk, channel kind, min severity, webhook URL. out: error.
func (s *AlertService) CreateSubscription(ctx context.Context, tenantID string, userID uuid.UUID, devicePK *uuid.UUID, channel, minSeverity, destination string) error {
	if err := WebhookDestinationError(channel, destination, s.webhookAllow()); err != nil {
		return err
	}
	err := db.WithTenant(ctx, s.pools.App, tenantID, func(tx pgx.Tx) error {
		chID, err := channelForKindTx(ctx, tx, userID, channel, destination)
		if err != nil {
			return err
		}
		return insertSubscriptionTx(ctx, tx, userID, devicePK, chID, minSeverity)
	})
	if err != nil {
		return fmt.Errorf("create subscription: %w", err)
	}
	return nil
}

// DeleteSubscription removes an alert subscription owned by a user.
// Tenant-scoped via WithTenant.
// in: ctx, tenantID, subscription id, user_id (ownership check). out: error.
func (s *AlertService) DeleteSubscription(ctx context.Context, tenantID string, subID, userID uuid.UUID) error {
	return db.WithTenant(ctx, s.pools.App, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`DELETE FROM alert_subscriptions WHERE id = $1 AND user_id = $2`, subID, userID)
		return err
	})
}
