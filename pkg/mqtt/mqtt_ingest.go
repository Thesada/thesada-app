package mqtt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"

	"thesada.app/app/pkg/safego"
	"thesada.app/app/pkg/service"
)

// parseTopic splits an MQTT topic into tenant, device, kind, sub.
// Supports two shapes:
//   - 4-tier: thesada/<tenant>/<device>/<kind>[/<sub-path>]
//   - 3-tier legacy: thesada/<device>/<kind>[/<sub-path>] (tenant defaulted to "default")
//
// Legacy is detected when parts[2] is a known kind ("status"/"alert"/"sensor").
// sub-path is joined with "/" so multi-level sensor metrics survive (e.g. "current/house_pump").
// in: full topic string. out: tenant, device, kind, sub (may be ""), ok=false if too short or unknown kind.
func parseTopic(topic string) (tenant, device, kind, sub, topicPrefix string, ok bool) {
	parts := strings.Split(topic, "/")
	if len(parts) < 3 {
		return "", "", "", "", "", false
	}
	isKind := func(s string) bool {
		return s == "status" || s == "alert" || s == "sensor" || s == "info"
	}
	// Legacy 3-tier: thesada/<device>/<kind>[/<sub>]
	if len(parts) >= 3 && isKind(parts[2]) {
		tenant = "default"
		device = parts[1]
		kind = parts[2]
		topicPrefix = parts[0] + "/" + parts[1]
		if len(parts) > 3 {
			sub = strings.Join(parts[3:], "/")
		}
		return tenant, device, kind, sub, topicPrefix, true
	}
	// 4-tier: thesada/<tenant>/<device>/<kind>[/<sub>]
	if len(parts) >= 4 && isKind(parts[3]) {
		tenant = parts[1]
		device = parts[2]
		kind = parts[3]
		topicPrefix = parts[0] + "/" + parts[1] + "/" + parts[2]
		if len(parts) > 4 {
			sub = strings.Join(parts[4:], "/")
		}
		return tenant, device, kind, sub, topicPrefix, true
	}
	return "", "", "", "", "", false
}

// handleStatus persists a heartbeat from a thesada/<tenant>/<device>/status message.
// Tolerates two payload shapes:
//   - JSON object with firmware_version/rssi/heap_free/uptime_s/hardware_type fields (full heartbeat)
//   - bare string "online"/"offline" presence
//
// last_seen_at is only bumped on a non-retained "online" presence (live event).
// "offline" never bumps - "I'm gone" is not "I was just here". Retained replays
// at app reconnect never bump either.
// in: tenant id, device id, raw payload, retained flag. out: none.
func (c *Client) handleStatus(tenant, device, topicPrefix string, payload []byte, retained bool) {
	trimmed := strings.TrimSpace(string(payload))
	if trimmed == "online" || trimmed == "offline" || trimmed == `"online"` || trimmed == `"offline"` {
		state := strings.Trim(trimmed, `"`)
		// Presence-only: update existing device row. Do NOT create on bare
		// online/offline - ESPHome and other non-thesada clients publish
		// status too, and we only want thesada-fw devices (which always
		// publish an info payload with firmware_version) in the db.
		if state == "online" && !retained {
			if _, found, err := c.services.Devices.BumpSeenIfExists(tenant, device); err != nil {
				slog.Error("presence bump failed", "tenant", tenant, "device", device, "err", err)
				return
			} else if !found {
				slog.Debug("presence for unknown device ignored (no info published)",
					"tenant", tenant, "device", device)
				return
			}
		}
		// Retained replays + "offline" never bump; we also don't create rows
		// for them. If the device doesn't exist, we have nothing to do.
		c.hub.Publish(tenant, device, map[string]string{"type": "presence", "device": device, "state": state})
		return
	}

	var status map[string]interface{}
	if err := json.Unmarshal(payload, &status); err != nil {
		slog.Error("status parse failed", "tenant", tenant, "device", device, "err", err)
		return
	}

	fwVersion, _ := status["firmware_version"].(string)
	hardwareType, _ := status["hardware_type"].(string)

	devicePk, err := c.upsertDevice(tenant, device, "", fwVersion, hardwareType, topicPrefix, retained)
	if err != nil {
		slog.Error("device upsert failed", "tenant", tenant, "device", device, "err", err)
		return
	}

	c.hub.Publish(tenant, device, map[string]string{"type": "status", "device": device})
	slog.Debug("status processed", "tenant", tenant, "device", device, "device_pk", devicePk)
}

// upsertDevice picks the live (Upsert) or no-bump (UpsertSeen) variant of
// the device upsert based on the retained flag of the source MQTT message.
// Retained messages are broker replays at subscriber reconnect, not live
// activity, so they must not advance last_seen_at.
// in: tenant_id, device_id, display_name, firmware_version, hardware_type, retained.
// out: device pk, error.
func (c *Client) upsertDevice(tenant, device, displayName, fwVersion, hardwareType, topicPrefix string, retained bool) (uuid.UUID, error) {
	if retained {
		return c.services.Devices.UpsertSeen(tenant, device, displayName, fwVersion, hardwareType, topicPrefix)
	}
	return c.services.Devices.Upsert(tenant, device, displayName, fwVersion, hardwareType, topicPrefix)
}

// errAlertSeverity: the alert is JSON but its severity misses the db CHECK.
var errAlertSeverity = errors.New("bad or missing severity")

// parseAlert reads the device alert contract: JSON with severity info, warn or crit.
// in: raw payload. out: severity, code, message, or a decode error or errAlertSeverity.
func parseAlert(payload []byte) (severity, code, message string, err error) {
	var alert map[string]interface{}
	if err := json.Unmarshal(payload, &alert); err != nil {
		return "", "", "", err
	}
	severity, _ = alert["severity"].(string)
	code, _ = alert["code"].(string)
	message, _ = alert["message"].(string)
	if severity != "info" && severity != "warn" && severity != "crit" {
		return severity, "", "", errAlertSeverity
	}
	return severity, code, message, nil
}

// handleAlert persists a device alert and triggers the notifier fan-out.
// Accepts only full-shape JSON alerts with a valid severity. Messages that
// are plain-text or missing fields are dropped at warn level - this is a
// firmware contract mismatch, not a user-visible problem, so it should not
// pollute device_alerts with half-formed rows that fail the db CHECK.
// in: tenant id, device id, raw JSON payload, retained flag. out: none (logs on error).
func (c *Client) handleAlert(tenant, device string, payload []byte, retained bool) {
	// Retained = the broker replaying the last publish to a fresh subscriber
	// (every app restart). Not a new event: neither stored nor notified.
	if retained {
		slog.Debug("alert ignored, retained replay", "tenant", tenant, "device", device)
		return
	}
	severity, code, message, err := parseAlert(payload)
	if errors.Is(err, errAlertSeverity) {
		slog.Warn("alert dropped: bad or missing severity",
			"tenant", tenant, "device", device, "severity", severity,
			"payload", string(payload))
		return
	}
	if err != nil {
		slog.Warn("alert parse failed (non-JSON payload - firmware contract mismatch)",
			"tenant", tenant, "device", device, "payload", string(payload), "err", err)
		return
	}

	devicePk, found, err := c.services.Devices.BumpSeenIfExists(tenant, device)
	if err != nil {
		slog.Error("alert: device bump failed", "tenant", tenant, "device", device, "err", err)
		return
	}
	if !found {
		slog.Debug("alert from unknown device ignored (no info published)",
			"tenant", tenant, "device", device)
		return
	}

	alertID, err := c.services.Alerts.InsertAlert(context.Background(), tenant, devicePk, severity, code, message, payload)
	if errors.Is(err, service.ErrDuplicateAlert) {
		// At-least-once redelivery: already stored, already notified.
		slog.Debug("alert dropped, duplicate within window",
			"tenant", tenant, "device", device, "code", code, "alert_id", alertID)
		return
	}
	if err != nil {
		c.retryAlertInsert(tenant, device, devicePk, severity, code, message, payload, err)
		return
	}
	c.finishAlert(tenant, device, devicePk, alertID)
}

// Bounded in-memory retry for failed alert inserts. Delays are generous on
// purpose: the realistic failure is a short DB blip, and MQTT QoS 1 already
// re-delivers on reconnect - this only bridges a blip inside a live session.
const (
	alertInsertRetrySlots = 64
	alertInsertRetries    = 3
)

// alertInsertRetryDelay is the first retry wait, tripled per attempt. A var
// so a test can reach the retry body without sleeping.
var alertInsertRetryDelay = 5 * time.Second

// retryAlertInsert retries a failed alert insert in the background, then
// dead-letters to the log with the full payload so an operator can replay it.
// The alert is only in process memory here - a crash before success loses it,
// which is why the dead-letter line carries everything needed to reconstruct.
// in: topic fields, insert args, the first insert error. out: none (logs).
func (c *Client) retryAlertInsert(tenant, device string, devicePk uuid.UUID, severity, code, message string, payload []byte, firstErr error) {
	select {
	case c.insertRetrySlots <- struct{}{}:
	default:
		slog.Error("alert.ingest.dead_letter",
			"reason", "retry slots exhausted", "tenant", tenant, "device", device,
			"err", firstErr, "payload", string(payload))
		return
	}
	slog.Warn("alert insert failed, retrying in background",
		"tenant", tenant, "device", device, "device_pk", devicePk, "err", firstErr)
	// A panic loses the alert, so the panic line carries the dead-letter fields.
	safego.Go("mqtt.alert_insert_retry", func() {
		defer func() { <-c.insertRetrySlots }()
		delay := alertInsertRetryDelay
		for attempt := 1; attempt <= alertInsertRetries; attempt++ {
			time.Sleep(delay)
			delay *= 3
			alertID, err := c.services.Alerts.InsertAlert(context.Background(), tenant, devicePk, severity, code, message, payload)
			if err == nil {
				slog.Info("alert insert retry succeeded", "tenant", tenant, "device", device, "attempt", attempt)
				c.finishAlert(tenant, device, devicePk, alertID)
				return
			}
			if errors.Is(err, service.ErrDuplicateAlert) {
				// The first insert committed and only its ack was lost. The row
				// exists; delivery is the redispatch sweeper's job, not a retry.
				slog.Info("alert insert retry: row already stored",
					"tenant", tenant, "device", device, "attempt", attempt, "alert_id", alertID)
				return
			}
			slog.Warn("alert insert retry failed",
				"tenant", tenant, "device", device, "attempt", attempt, "max", alertInsertRetries, "err", err)
		}
		slog.Error("alert.ingest.dead_letter",
			"reason", "insert retries exhausted", "tenant", tenant, "device", device,
			"severity", severity, "code", code, "payload", string(payload))
	}, "tenant", tenant, "device", device, "severity", severity, "code", code, "payload", string(payload))
}

// finishAlert runs the post-insert fan-out: ws hub broadcast + notifier dispatch.
// in: tenant, device, device pk, alert id. out: none (logs on dispatch error).
func (c *Client) finishAlert(tenant, device string, devicePk uuid.UUID, alertID int64) {
	c.hub.Publish(tenant, device, map[string]string{"type": "alert", "device": device, "alert_id": fmt.Sprintf("%d", alertID)})
	slog.Debug("alert processed", "tenant", tenant, "device", device, "device_pk", devicePk, "alert_id", alertID)

	if c.notifier != nil {
		safego.Go("mqtt.alert_dispatch", func() {
			if err := c.notifier.Dispatch(context.Background(), tenant, alertID); err != nil {
				slog.Error("alert dispatch failed", "alert_id", alertID, "err", err)
			}
		}, "tenant", tenant, "device", device, "alert_id", alertID)
	}
}

// handleSensor persists a single sensor reading from thesada/<tenant>/<device>/sensor/<metric>.
// Accepts either a bare JSON number or an object like {"value": 23.5, "unit": "C"}.
// in: tenant id, device id, metric name, raw payload, retained flag. out: none (logs on error).
func (c *Client) handleSensor(tenant, device, metric string, payload []byte, retained bool) {
	// Retained = a broker replay at subscribe, not a reading. Acting on it
	// would bump last_seen_at and clear absence for a dead device.
	if retained {
		slog.Debug("sensor ignored, retained replay", "tenant", tenant, "device", device, "metric", metric)
		return
	}
	value, text, ok := parseSensorPayload(payload)
	if !ok {
		slog.Error("sensor parse failed", "tenant", tenant, "device", device, "metric", metric, "payload", string(payload))
		return
	}

	devicePk, found, err := c.services.Devices.BumpSeenIfExists(tenant, device)
	if err != nil {
		slog.Error("sensor: device bump failed", "tenant", tenant, "device", device, "err", err)
		return
	}
	if !found {
		slog.Debug("sensor from unknown device ignored (no info published)",
			"tenant", tenant, "device", device, "metric", metric)
		return
	}

	_, err = c.services.Telemetry.RecordTelemetry(context.Background(), tenant, devicePk, metric, value, text, payload)
	if err != nil {
		slog.Error("telemetry insert failed", "device_pk", devicePk, "metric", metric, "err", err)
		return
	}

	c.hub.Publish(tenant, device, map[string]string{"type": "sensor", "device": device, "metric": metric})
	slog.Debug("sensor processed", "tenant", tenant, "device", device, "device_pk", devicePk, "metric", metric)
	if value != nil {
		c.evaluateTrends(tenant, device, devicePk, metric, *value)
	}
}

// trendEvalTimeout bounds one reading's trend check, so a stalled database cannot pile up handlers.
var trendEvalTimeout = 5 * time.Second

// evaluateTrends runs the trend rules for one numeric reading and dispatches
// what it raised, like handleAlert does for a device alert.
// in: tenant, device id, device pk, metric, value. out: none (logs on error).
func (c *Client) evaluateTrends(tenant, device string, devicePk uuid.UUID, metric string, value float64) {
	ctx, cancel := context.WithTimeout(context.Background(), trendEvalTimeout)
	defer cancel()
	ids, err := c.services.Alerts.EvaluateTrends(ctx, tenant, devicePk, metric, value)
	if err != nil {
		slog.Error("trend evaluate failed", "tenant", tenant, "device", device, "metric", metric, "err", err)
		return
	}
	for _, id := range ids {
		c.hub.Publish(tenant, device, map[string]string{"type": "alert", "device": device, "alert_id": fmt.Sprintf("%d", id)})
		if c.notifier == nil {
			continue
		}
		alertID := id
		safego.Go("mqtt.trend_dispatch", func() {
			if err := c.notifier.Dispatch(context.Background(), tenant, alertID); err != nil {
				slog.Error("alert dispatch failed", "alert_id", alertID, "err", err)
			}
		}, "tenant", tenant, "device", device, "alert_id", alertID)
	}
}

// handleInfo persists device metadata from a retained thesada/<tenant>/<device>/info
// payload. The firmware publishes this once per successful MQTT reconnect with
// firmware_version, hardware_type, board, chip info, mac, psram, build_time.
// Fills the HARDWARE and FIRMWARE columns on /devices that the bare presence
// status path cannot populate.
// in: tenant id, device id, JSON payload, retained flag. out: none.
func (c *Client) handleInfo(tenant, device, topicPrefix string, payload []byte, retained bool) {
	var info map[string]interface{}
	if err := json.Unmarshal(payload, &info); err != nil {
		slog.Error("info parse failed", "tenant", tenant, "device", device, "err", err)
		return
	}
	fwVersion, _ := info["firmware_version"].(string)
	hardwareType, _ := info["hardware_type"].(string)
	devicePk, err := c.upsertDevice(tenant, device, "", fwVersion, hardwareType, topicPrefix, retained)
	if err != nil {
		slog.Error("device upsert failed", "tenant", tenant, "device", device, "err", err)
		return
	}
	c.hub.Publish(tenant, device, map[string]string{"type": "info", "device": device})
	slog.Debug("info processed", "tenant", tenant, "device", device, "fw", fwVersion, "hw", hardwareType)

	// Retained info is a replay, not the device talking. Drift work needs a
	// live device on the CLI, so it waits for the next live publish.
	if retained {
		slog.Debug("drift check skipped, retained info", "tenant", tenant, "device", device)
		return
	}

	// Snapshotting talks to the device over the MQTT CLI, which an unpaired
	// device refuses. Check before doing any drift work at all.
	if !c.devicePaired(tenant, devicePk) {
		slog.Debug("snapshot skipped, device not paired",
			"tenant", tenant, "device", device, "device_pk", devicePk)
		return
	}

	// Drift detection: compare device-reported hashes to latest snapshots.
	// If a hash differs (or no snapshot exists), pull the file in a goroutine.
	hashMap := map[string]string{
		"config.json":        "",
		"/scripts/main.lua":  "",
		"/scripts/rules.lua": "",
	}
	if h, ok := info["config_hash"].(string); ok {
		hashMap["config.json"] = h
	}
	if h, ok := info["scripts_main_hash"].(string); ok {
		hashMap["/scripts/main.lua"] = h
	}
	if h, ok := info["scripts_rules_hash"].(string); ok {
		hashMap["/scripts/rules.lua"] = h
	}

	var driftPaths []string
	for path, deviceHash := range hashMap {
		if deviceHash == "" {
			continue
		}
		storedHash, _ := c.services.DeviceFiles.LatestSHA(context.Background(), tenant, devicePk, path)
		if storedHash == deviceHash {
			continue
		}
		slog.Info("config drift detected", "device", device, "path", path,
			"stored", storedHash, "device_hash", deviceHash)
		driftPaths = append(driftPaths, path)
	}
	if len(driftPaths) > 0 {
		// Every pull below would fail on a reply without req_id, one error per attempt.
		if fw, ok := c.firmwareMeetsFloor(tenant, devicePk); !ok {
			slog.Warn("drift pull skipped, firmware below the supported floor",
				"tenant", tenant, "device", device, "firmware", fw, "min", service.MinFirmwareVersion)
			return
		}
		c.pullDrift(tenant, devicePk, topicPrefix, driftPaths, hashMap)
	}
}

// pullDrift snapshots each drifted path, then any script the firmware hashes
// do not cover, in order on one guarded goroutine. Concurrent CLIRequests to
// one device cross-contaminate responses (all taps match cli_response).
// in: tenant id, device pk, topic prefix, drifted paths, device hashes. out: none.
func (c *Client) pullDrift(tenant string, devicePk uuid.UUID, topicPrefix string, paths []string, hashes map[string]string) {
	safego.Go("mqtt.drift_pull", func() {
		for _, p := range paths {
			c.pullAndSnapshot(tenant, devicePk, topicPrefix, p, "drift", hashes[p])
		}
		c.discoverAndSnapshotScripts(tenant, devicePk, topicPrefix)
	}, "tenant", tenant, "device_pk", devicePk)
}

// parseSensorPayload accepts bare number, bare JSON string, JSON object with
// "value"/"text" keys, or an unquoted raw string (legacy firmware sends
// "Discharging", "On", "Off" without JSON quoting). Numeric value is only
// returned when the payload truly parsed as a number; pure-text payloads get
// a nil *float64 so the caller can store a NULL value_num column.
// in: raw MQTT payload. out: *numeric value (nil if not numeric), text value, parsed-ok flag.
func parseSensorPayload(payload []byte) (*float64, string, bool) {
	var num float64
	if err := json.Unmarshal(payload, &num); err == nil {
		return &num, "", true
	}
	var str string
	if err := json.Unmarshal(payload, &str); err == nil {
		return nil, str, true
	}
	var obj map[string]interface{}
	if err := json.Unmarshal(payload, &obj); err == nil {
		var val *float64
		if v, ok := obj["value"].(float64); ok {
			val = &v
		}
		text, _ := obj["text"].(string)
		return val, text, true
	}
	trimmed := strings.TrimSpace(string(payload))
	if trimmed == "" {
		return nil, "", false
	}
	return nil, trimmed, true
}
