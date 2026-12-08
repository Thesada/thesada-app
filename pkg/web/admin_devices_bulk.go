// Bulk admin actions on /admin/devices. Covers bulk OTA, bulk tenant
// reassign, and bulk delete with a cross-tenant gate. Delete loops the
// single-device pipeline (cert revoke + dynsec teardown + DB cascade)
// per checked device.
// Cross-tenant submissions are rejected unless `confirm_cross_tenant=true`
// is set, to reduce blast radius of a misclick.
package web

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"thesada.app/app/pkg/authmw"
	"thesada.app/app/pkg/authz"
	"thesada.app/app/pkg/mqtt"
	"thesada.app/app/pkg/service"
)

// handleAdminDevicesBulk dispatches POST /admin/devices/bulk to the
// matching action. Form must contain `action` and zero-or-more
// repeated `device_ids` form values. Unknown actions redirect with an
// error query param so the user sees the failure inline.
// in: writer, POST form (action, device_ids[]). out: 302 to /admin/devices.
func (s *Server) handleAdminDevicesBulk(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	switch r.PostFormValue("action") {
	case "ota":
		s.bulkOTACheck(w, r)
	case "reassign":
		s.bulkReassign(w, r)
	case "delete":
		s.bulkDeleteDevices(w, r)
	default:
		http.Redirect(w, r, flashAdminUnknownAction.on("/admin/devices"), http.StatusFound)
	}
}

// bulkDeleteMax caps one bulk delete selection, so resolve and job stay bounded.
const bulkDeleteMax = 500

// errDeviceBusy refuses a reassignment while a delete holds the device.
var errDeviceBusy = errors.New("a delete of this device is running")

// reassignDevice moves a device unless a delete of it is running.
// in: ctx, device id, target tenant slug. out: errDeviceBusy or the reassign error.
func (s *Server) reassignDevice(ctx context.Context, id uuid.UUID, target string) error {
	release, ok := s.deviceOwners.tryLock(id)
	if !ok {
		return errDeviceBusy
	}
	defer release()
	return s.services.Devices.Reassign(ctx, id, target)
}

// bulkReassign moves every checked device into the target tenant via the
// existing single-device DeviceService.Reassign path. Per-device errors
// are counted and surfaced via the redirect query string; a unique-device
// collision in the target tenant fails just that one device, not the rest
// (matches slice 1 fire-and-forget semantics on purpose - operator can see
// the failed count and reconcile manually).
//
// Note: like the single-device reassign handler, this only updates the
// app-side row. The on-device mqtt.topic_prefix must be updated out of
// band so the device starts publishing on the new tenant's prefix.
// in: writer, request (device_ids[] + target_tenant in form). out: 302 to /admin/devices.
func (s *Server) bulkReassign(w http.ResponseWriter, r *http.Request) {
	ids := r.PostForm["device_ids"]
	if len(ids) == 0 {
		http.Redirect(w, r, flashAdminNoneSelected.on("/admin/devices"), http.StatusFound)
		return
	}
	target := r.PostFormValue("target_tenant")
	if target == "" || !s.services.Tenants.ExistsBySlug(target) {
		http.Redirect(w, r, flashAdminUnknownTenant.on("/admin/devices"), http.StatusFound)
		return
	}
	user := authmw.CurrentUser(r)

	var ok, failed int
	for _, raw := range ids {
		id, err := uuid.Parse(raw)
		if err != nil {
			failed++
			continue
		}
		if err := s.reassignDevice(r.Context(), id, target); err != nil {
			slog.Warn("bulk reassign: failed", "id", id, "target", target, "err", err)
			failed++
			continue
		}
		s.audit(r.Context(), user, authz.DeviceReassign, service.AuditEntry{
			TargetType: "device", TargetID: id.String(), TenantID: target,
			Detail: map[string]any{"target_tenant": target, "bulk": true},
		})
		ok++
	}
	slog.Info("admin bulk reassign dispatched",
		"user", user.Email, "target", target, "ok", ok, "failed", failed, "total", len(ids))

	done := flashAdminBulkReassigned
	if failed > 0 {
		done = flashAdminBulkReassignMix
	}
	http.Redirect(w, r, done.on("/admin/devices"), http.StatusFound)
}

// otaConfigWindow is how long after a bulk OTA dispatch device reads count as stale:
// download, flash and reboot happen after the publish, out of the app's sight.
const otaConfigWindow = 15 * time.Minute

// bulkOTACheck publishes `cli/ota.check` with `--force` payload to every
// device whose primary key was checked in the form. Fire-and-forget; we
// do not wait for the device's CLI response because a fleet-wide bulk
// would otherwise block the request indefinitely on offline devices.
// Successes and failures are counted in the log. The redirect carries a
// registered code, not the counts.
// in: writer, request (device_ids[] in form). out: 302 to /admin/devices.
func (s *Server) bulkOTACheck(w http.ResponseWriter, r *http.Request) {
	ids := r.PostForm["device_ids"]
	if len(ids) == 0 {
		http.Redirect(w, r, flashAdminNoneSelected.on("/admin/devices"), http.StatusFound)
		return
	}
	user := authmw.CurrentUser(r)

	var ok, failed, unknown int
	var okIDs, failedIDs, unknownIDs []string
	for _, raw := range ids {
		id, err := uuid.Parse(raw)
		if err != nil {
			failed++
			failedIDs = append(failedIDs, raw)
			continue
		}
		device, err := s.services.Devices.GetByIDAny(r.Context(), id)
		if err != nil {
			slog.Warn("bulk ota: device lookup failed", "id", id, "err", err)
			failed++
			failedIDs = append(failedIDs, raw)
			continue
		}
		if device == nil {
			failed++
			failedIDs = append(failedIDs, raw)
			continue
		}
		// A firmware update can migrate config.json, so it is a config change like ota.* from the CLI box.
		claim, claimed := s.claimDeviceWrite(device.ID, time.Minute)
		if !claimed {
			slog.Warn("bulk ota: a write to the device is running, not sent", "device", device.DeviceID)
			failed++
			failedIDs = append(failedIDs, device.DeviceID)
			continue
		}
		if _, err := s.markConfigChanging(r.Context(), device, otaConfigWindow); err != nil {
			s.releaseDeviceWrite(device.ID, claim)
			slog.Error("bulk ota: could not record the config change, not sent", "device", device.DeviceID, "err", err)
			failed++
			failedIDs = append(failedIDs, device.DeviceID)
			continue
		}
		topicPrefix := s.deviceTopicPrefix(device)
		cmdTopic := mqtt.CLICommandTopic(topicPrefix, "ota.check")
		sendCtx, sendCancel := context.WithTimeout(r.Context(), cliSendTimeout)
		err = s.mqtt.CLISendFor(sendCtx, service.FirmwareMeetsFloor(device.FirmwareVersion), topicPrefix, "ota.check", "--force")
		sendCancel()
		s.releaseDeviceWrite(device.ID, claim)
		if errors.Is(err, mqtt.ErrPublishTimeout) {
			// The write may still go out, so this device is neither ok nor failed.
			slog.Warn("bulk ota: publish unconfirmed", "device", device.DeviceID, "topic", cmdTopic, "err", err)
			unknown++
			unknownIDs = append(unknownIDs, device.DeviceID)
			continue
		}
		if err != nil {
			slog.Warn("bulk ota: publish failed", "device", device.DeviceID, "topic", cmdTopic, "err", err)
			failed++
			failedIDs = append(failedIDs, device.DeviceID)
			continue
		}
		ok++
		okIDs = append(okIDs, device.DeviceID)
	}
	slog.Info("admin bulk ota dispatched",
		"user", user.Email, "ok", ok, "failed", failed, "unknown", unknown, "total", len(ids))
	// One row for the whole dispatch, carrying WHICH devices got the command
	// (form selection, so bounded by the device list UI). Fire-and-forget:
	// there is no per-device outcome beyond publish success to record.
	s.audit(r.Context(), user, authz.OTADispatch, service.AuditEntry{
		TargetType: "devices",
		Detail: map[string]any{"ok": ok, "failed": failed, "unknown": unknown, "total": len(ids),
			"ok_ids": okIDs, "failed_ids": failedIDs, "unknown_ids": unknownIDs},
	})

	done := flashAdminOTA
	switch {
	case failed > 0:
		done = flashAdminOTAMix
	case unknown > 0:
		done = flashAdminOTAUnknown
	}
	http.Redirect(w, r, done.on("/admin/devices"), http.StatusFound)
}

// bulkDeleteDevices loops the single-device delete pipeline (cert revoke
// + dynsec teardown + DB CASCADE) over every checked device. Cross-tenant
// gate: if the selection spans more than one tenant, rejects unless the
// form explicitly carries `confirm_cross_tenant=true`. Reduces blast
// radius of a misclick where the operator selects-all across tenants
// without realizing the breadth.
//
// Per-device errors are counted and surfaced via the redirect query
// string (matches the slice 1 / slice 2 fire-and-forget shape). One
// failed device does NOT abort the rest - the operator can re-submit
// the failed subset after diagnosing.
//
// in: writer, request (device_ids[] + optional confirm_cross_tenant in
// form). out: 302 to the job page, or to /admin/devices when nothing runs.
func (s *Server) bulkDeleteDevices(w http.ResponseWriter, r *http.Request) {
	ids := r.PostForm["device_ids"]
	if len(ids) == 0 {
		http.Redirect(w, r, flashAdminNoneSelected.on("/admin/devices"), http.StatusFound)
		return
	}
	if len(ids) > bulkDeleteMax {
		http.Redirect(w, r, flashAdminTooMany.on("/admin/devices"), http.StatusFound)
		return
	}
	confirmCrossTenant := r.PostFormValue("confirm_cross_tenant") == "true"
	user := authmw.CurrentUser(r)

	// First pass: resolve devices in one query, detect cross-tenant span.
	pks := make([]uuid.UUID, 0, len(ids))
	seen := make(map[uuid.UUID]struct{}, len(ids))
	var lookupFailed int
	for _, raw := range ids {
		id, err := uuid.Parse(raw)
		if err != nil {
			lookupFailed++
			continue
		}
		if _, dup := seen[id]; !dup {
			seen[id] = struct{}{}
			pks = append(pks, id)
		}
	}
	found, err := s.services.Devices.GetByIDsAny(r.Context(), pks)
	if err != nil {
		slog.Error("bulk resolve: device lookup failed", "ids", len(pks), "err", err)
		http.Redirect(w, r, flashAdminDeleteFailed.on("/admin/devices"), http.StatusFound)
		return
	}
	lookupFailed += len(pks) - len(found)
	resolved := make([]*service.Device, 0, len(found))
	tenants := make(map[string]struct{})
	for i := range found {
		resolved = append(resolved, &found[i])
		tenants[found[i].TenantID] = struct{}{}
	}
	if len(resolved) == 0 {
		http.Redirect(w, r,
			flashAdminNoneResolvable.on("/admin/devices"),
			http.StatusFound)
		return
	}
	if len(tenants) > 1 && !confirmCrossTenant {
		http.Redirect(w, r,
			flashAdminCrossTenant.on("/admin/devices"),
			http.StatusFound)
		return
	}

	// Second pass, as a job: about 2 s per paired online device and up to
	// 30 s per broker timeout would outlast the edge proxy.
	override := acceptSerialRecovery(r)
	s.startJob(w, r, len(resolved), flashAdminDeleteFailed.on("/admin/devices"), func(ctx context.Context, progress func(int)) string {
		return s.bulkDeleteRun(ctx, user, resolved, len(tenants), lookupFailed, len(ids), override, progress)
	})
}

// bulkDeleteRun is the bulk delete job body: cascade per device, each step
// bounded so one broker hiccup or DB hang does not pin the batch. One
// recovery probe covers the batch, the gate is per device.
// in: ctx, operator, devices, tenant count, lookup failures, ids submitted,
// override, progress. out: redirect target with registered flash codes.
func (s *Server) bulkDeleteRun(ctx context.Context, user *service.User, devices []*service.Device, tenants, lookupFailed, total int, override bool, progress func(int)) string {
	v := s.recoveryPath(ctx)
	var ok, failed, refused, sealed, brokerLive, notStarted, moved, busy int
	var revokedKept []string
	failed = lookupFailed
	for i, device := range devices {
		if ctx.Err() != nil {
			failed += len(devices) - i
			notStarted = len(devices) - i
			slog.Warn("admin bulk delete: stopped for shutdown", "user", user.Email, "not_started", len(devices)-i)
			break
		}
		progress(i)
		verdict, brokerClean := s.cascadeDeleteOne(ctx, "bulk delete", user.Email, device, v, override)
		if verdict == cascadeNotStarted {
			failed += len(devices) - i
			notStarted = len(devices) - i
			slog.Warn("admin bulk delete: stopped for shutdown", "user", user.Email, "not_started", len(devices)-i)
			break
		}
		if !brokerClean {
			brokerLive++
		}
		switch verdict {
		case cascadeRefused:
			refused++
			continue
		case cascadeMoved:
			// Not what the operator selected any more, so it counts as not deleted.
			moved++
			failed++
			continue
		case cascadeBusy:
			busy++
			failed++
			continue
		case cascadeFailed, cascadeStopped:
			failed++
			if verdict == cascadeStopped {
				revokedKept = append(revokedKept, device.DeviceID)
			}
			continue
		case cascadeOKSealed:
			sealed++
		}
		rowCtx, rowCancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
		s.audit(rowCtx, user, authz.DeviceDelete, service.AuditEntry{
			TargetType: "device", TargetID: device.ID.String(), TenantID: device.TenantID,
			Detail: deviceDeleteDetail(map[string]any{"device_id": device.DeviceID, "bulk": true},
				serialRecoveryAccepted(device.PairedAt != nil, v, override), brokerClean, verdict == cascadeOKSealed),
		})
		rowCancel()
		ok++
	}
	progress(len(devices))
	if notStarted > 0 || len(revokedKept) > 0 {
		s.auditStoppedJob(ctx, user, authz.DeviceDelete, service.AuditEntry{
			TargetType: "devices",
			Detail: map[string]any{"ok": ok, "total": total,
				"not_started": notStarted, "revoked_not_deleted": revokedKept},
		})
	}
	slog.Info("admin bulk delete dispatched",
		"user", user.Email,
		"tenants", tenants,
		"cross_tenant", tenants > 1,
		"ok", ok, "failed", failed, "refused", refused, "sealed", sealed, "moved", moved, "busy", busy,
		"broker_teardown_failed", brokerLive, "total", total)

	done := flashAdminBulkDeleted
	if failed > 0 {
		done = flashAdminBulkDeletedMix
	}
	target := done.on("/admin/devices")
	switch {
	case refused > 0 && sealed > 0:
		target += "&" + flashAdminBulkBoth.query()
	case refused > 0:
		target += "&" + flashAdminBulkRefused.query()
	case sealed > 0:
		target += "&" + flashAdminBulkSealed.query()
	}
	if brokerLive > 0 {
		target += "&" + flashAdminBrokerLive.query()
	}
	return target
}

// recoveryVerdict is one probe of the shared fallback credential.
type recoveryVerdict struct {
	usable bool
	reason string // operator-facing, set when not usable
}

// recoveryPath probes whether a device walked off mTLS could get back onto
// the broker on the shared fallback credential. One probe per request.
// in: ctx. out: verdict.
func (s *Server) recoveryPath(ctx context.Context) recoveryVerdict {
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	enabled, err := s.mqtt.DynsecClientEnabled(probeCtx, s.cfg.MQTTDeviceFallbackUser)
	if mqtt.RecoveryPathUsable(enabled, err) {
		return recoveryVerdict{usable: true}
	}
	if err != nil {
		return recoveryVerdict{reason: "fallback credential " + s.cfg.MQTTDeviceFallbackUser + " unreachable: " + err.Error()}
	}
	return recoveryVerdict{reason: "fallback credential " + s.cfg.MQTTDeviceFallbackUser + " is disabled at the broker"}
}

// destructiveAllowed refuses exactly one shape: a paired device, no usable
// path back onto the broker, no operator override.
// in: device is paired, recovery path usable, operator override. out: proceed.
func destructiveAllowed(paired, usable, override bool) bool {
	return !paired || usable || override
}

// acceptSerialRecovery reads the operator override from the form.
// in: request. out: override set.
func acceptSerialRecovery(r *http.Request) bool {
	return r.PostFormValue("accept_serial_recovery") == "true"
}

// serialRecoveryAccepted is true only when the override did the work: a
// paired device, no usable path, and the operator ticked the box. An unpaired
// device passes the gate without any acceptance, so nothing is recorded.
// in: device is paired, verdict, override. out: accepted.
func serialRecoveryAccepted(paired bool, v recoveryVerdict, override bool) bool {
	return paired && !v.usable && override
}

// recoveryGate runs the probe and the gate for one device on a single-device
// handler, writes the refusal redirect itself, and logs an accepted override.
// in: writer, request, device, op ("delete"|"revoke"), redirect base on
// refusal. out: verdict, override accepted, proceed.
func (s *Server) recoveryGate(w http.ResponseWriter, r *http.Request, device *service.Device, op, dest string) (recoveryVerdict, bool, bool) {
	v := s.recoveryPath(r.Context())
	override := acceptSerialRecovery(r)
	user := authmw.CurrentUser(r)
	paired := device.PairedAt != nil
	if !destructiveAllowed(paired, v.usable, override) {
		slog.Warn("device."+op+".refused", "reason", "recovery_path_unusable",
			"user", user.Email, "device", device.ID, "device_id", device.DeviceID, "detail", v.reason)
		http.Redirect(w, r, flashAdminRecoveryRefused.on(dest), http.StatusFound)
		return v, false, false
	}
	accepted := serialRecoveryAccepted(paired, v, override)
	if accepted {
		slog.Warn("device."+op+".serial_recovery_accepted",
			"user", user.Email, "device", device.ID, "device_id", device.DeviceID, "detail", v.reason)
	}
	return v, accepted, true
}

// auditDetail marks an audit row when the override did the work.
// in: base detail, accepted. out: detail.
func auditDetail(detail map[string]any, accepted bool) map[string]any {
	if accepted {
		detail["serial_recovery_accepted"] = true
	}
	return detail
}

// deviceDeleteDetail is the device.delete audit detail on every delete path.
// The row outlives the device, so it carries a broker client that may survive
// and an enrollment left sealed.
// in: base detail, override accepted, broker teardown clean, enrollment sealed. out: detail.
func deviceDeleteDetail(detail map[string]any, accepted, brokerClean, sealed bool) map[string]any {
	if !brokerClean {
		detail["broker_teardown_failed"] = true
	}
	if sealed {
		detail["enroll_reset_failed"] = true
	}
	return auditDetail(detail, accepted)
}

// auditTimeout bounds one audit write after a committed mutation: the row
// must outlive the request, not a database outage.
const auditTimeout = 10 * time.Second

// preemptiveCertClear walks an online paired device through a hands-off
// recovery state before the delete cascade revokes broker-side state.
// Three MQTT-CLI publishes in order, spaced so the firmware's single-slot
// deferred-CLI handler can process each before the next arrives:
//
//  1. config.set mqtt.port 8883 - flips the device from the mTLS listener
//     port (which requires a client cert) back to the password listener
//     port. Without this, the device on reboot would try TLS on 8884
//     with no cert and hit "broker requires client_cert" on every retry.
//  2. cert.clear                - wipes the now-revoked client cert from
//     NVS so the next connect attempt uses password auth via the global
//     `mqtt` dynsec user (whose ACL is independent of per-device roles
//     about to be dropped). That user may be disabled at the broker, in
//     which case recovery strands the device until it is re-enabled.
//  3. restart                   - forces a reboot. Without this, the
//     existing TLS session may stay alive even after broker-side revoke
//     because mosquitto does not actively kick clients on dynsec
//     teardown. With restart, the device cycles in ~10 s and lands
//     ready to re-pair through the normal admin UI flow.
//
// Best-effort throughout. If the device is offline or any publish fails,
// each step logs and the cascade continues - the existing manual
// recovery path (operator runs cert.clear + config.set port over serial)
// still applies. Total added latency ~2 s per device.
//
// Verified end-to-end 2026-04-30 against sht31: without step 1 + 3 the
// device stranded on the mTLS port post-delete and required serial
// access to flip the port back; with all three steps the recovery is
// fully hands-off.
//
// pub() sends through CLISendFor: the req_id envelope from firmware 1.4.5 on,
// the raw payload below it with an empty one sent as "{}", so no payload goes out empty. SIM7080G modem-native MQTT
// silently drops +SMSUB: URCs for zero-length payloads on firmware
// revision 1951B17 and other pre-LR8.02 revisions.
//
// in: ctx, server, device pointer (MQTTTopicPrefix and FirmwareVersion are read), op
// label for slog ("device delete" / "bulk delete" / "tenant delete"), recovery path usable
// (from recoveryPath; the caller already passed destructiveAllowed). out: none.
//
// The caller holds the device write claim (clearClaimTTL) from before its first irreversible step.
func preemptiveCertClear(ctx context.Context, s *Server, device *service.Device, op string, usable bool) {
	if device.MQTTTopicPrefix == nil || *device.MQTTTopicPrefix == "" {
		return
	}
	prefix := *device.MQTTTopicPrefix

	// The sequence below hands the device to the shared fallback credential.
	// With that credential unusable, step 2 would wipe the only cert the
	// device has and step 3 reboot it into a broker that refuses it. The
	// operator accepted serial recovery to get here; do not make it worse.
	if !usable {
		slog.Warn(op+": pre-emptive cert clear skipped, fallback credential unusable",
			"device", device.ID, "fallback_user", s.cfg.MQTTDeviceFallbackUser)
		return
	}

	pub := func(cmd string, payload string) bool {
		topic := mqtt.CLICommandTopic(prefix, cmd)
		sendCtx, sendCancel := context.WithTimeout(ctx, cliSendTimeout)
		perr := s.mqtt.CLISendFor(sendCtx, service.FirmwareMeetsFloor(device.FirmwareVersion), prefix, cmd, payload)
		sendCancel()
		if perr != nil {
			slog.Warn(op+": pre-emptive "+cmd+" publish failed",
				"device", device.ID, "topic", topic, "err", perr)
			return false
		}
		slog.Info(op+": pre-emptive "+cmd+" published",
			"device", device.ID, "topic", topic)
		return true
	}

	// Spacing between publishes - the firmware's MQTT CLI deferred ring is
	// single-slot, so back-to-back publishes risk the second one being
	// dropped with "CLI busy". 600 ms covers config.set's save+reload path
	// comfortably and is well under any keepalive horizon.
	step := func() {
		select {
		case <-time.After(600 * time.Millisecond):
		case <-ctx.Done():
		}
	}

	// Each step is a precondition for the next, so a failed publish stops the
	// sequence. Clearing the cert after the port flip did not land leaves the
	// device dialling the mTLS listener with nothing to present.
	// Step 1: flip MQTT port from the mTLS listener back to password. The
	// reply is not awaited, so the mark is not closed: it lapses on its own.
	if _, err := s.markConfigChanging(ctx, device, cmdClaimTTL(cliSendTimeout)); err != nil {
		slog.Warn(op+": pre-emptive sequence aborted, could not record the config change",
			"device", device.ID, "err", err)
		return
	}
	if !pub("config.set", fmt.Sprintf("mqtt.port %d", mqttPortPassword)) {
		slog.Warn(op+": pre-emptive sequence aborted at port flip",
			"device", device.ID)
		return
	}
	step()
	// Step 2: clear NVS client cert
	if !pub("cert.clear", "") {
		slog.Warn(op+": pre-emptive sequence aborted at cert clear",
			"device", device.ID)
		return
	}
	step()
	// Step 3: force reboot so the new port + missing cert take effect
	pub("restart", "")
	// Slightly longer wait after restart so the firmware's response
	// publishes before the cascade starts revoking broker-side state.
	select {
	case <-time.After(800 * time.Millisecond):
	case <-ctx.Done():
	}
}

// auditStoppedJob records a delete job that shutdown stopped, so the audit log
// the job page points to after a restart says so.
// in: job ctx, operator, action, entry. out: none.
func (s *Server) auditStoppedJob(ctx context.Context, user *service.User, action authz.Action, e service.AuditEntry) {
	e.Detail["stopped_for_shutdown"] = true
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	s.audit(auditCtx, user, action, e)
}

// stopMargin is the drain time a device's DB delete, reset, tombstone and
// audit row need. With less left, the cascade stops before the DB delete.
const stopMargin = 3 * time.Second

// clearClaimTTL outlasts the pre-emptive clear: three sends, the waits between them and the stamp.
var clearClaimTTL = cmdClaimTTL(3*cliSendTimeout + 2*time.Second)

// cascadeVerdict is the outcome of one cascadeDeleteOne.
type cascadeVerdict int

const (
	cascadeOK         cascadeVerdict = iota
	cascadeOKSealed                  // deleted, but the enrollment rows may still be sealed
	cascadeRefused                   // recovery gate, nothing touched
	cascadeFailed                    // revoke or DB delete failed
	cascadeStopped                   // shutdown landed before the DB delete, row kept for a retry
	cascadeMoved                     // the row left its tenant or is gone since the job read it, nothing touched
	cascadeNotStarted                // shutdown landed while waiting for the device lock, nothing touched
	cascadeBusy                      // a write holds the device, nothing touched
)

// retryGoneEnrollmentReset resets the enrollment of a device whose row is
// gone, unless its tenant has a row for the device id again.
// in: ctx, the snapshot device, caller. out: none (logs).
func (s *Server) retryGoneEnrollmentReset(ctx context.Context, device *service.Device, op string) {
	readCtx, cancel := context.WithTimeout(ctx, stepTimeout)
	again, err := s.services.Devices.GetByDeviceID(readCtx, device.TenantID, device.DeviceID)
	cancel()
	if err != nil {
		slog.Warn("device.enroll.reset_retry_skipped", "op", op, "device_id", device.DeviceID, "err", err)
		return
	}
	if again != nil {
		return
	}
	_ = s.resetDeviceEnrollment(ctx, device, op)
}

// stepTimeout bounds one DB step of the cascade that has no tighter bound.
const stepTimeout = 30 * time.Second

// cascadeDeleteOne re-reads the device, then gates, revokes, tears down
// dynsec and cascades the DB row. *device is refreshed from the row, so the
// caller's audit row sees the gate's input. A cancel while waiting for the
// device lock starts nothing (cascadeNotStarted). After that every step ignores
// jobCtx's cancellation. A drain about to give up stops it before the DB delete,
// leaving the revoked row for a retry. Mirrors handleAdminDeviceDelete minus the confirm gate.
// in: job ctx, caller ("bulk delete"|"tenant delete"), operator email, device,
// probe verdict, operator override. out: verdict, false when the broker client may still be live.
func (s *Server) cascadeDeleteOne(jobCtx context.Context, op, opEmail string, device *service.Device, v recoveryVerdict, override bool) (cascadeVerdict, bool) {
	ctx := context.WithoutCancel(jobCtx)
	reason := strings.ReplaceAll(op, " ", "_")
	// No reassignment may land between the fresh read and the DB delete.
	// A shutdown that lands while waiting for another delete starts nothing.
	release, err := s.deviceOwners.lock(jobCtx, device.ID)
	if err != nil {
		return cascadeNotStarted, true
	}
	defer release()
	readCtx, readCancel := context.WithTimeout(ctx, stepTimeout)
	fresh, err := s.services.Devices.GetByIDAny(readCtx, device.ID)
	readCancel()
	if err != nil {
		slog.Error(op+": device re-read failed", "user", opEmail, "device", device.ID, "err", err)
		return cascadeFailed, true
	}
	if fresh == nil {
		// Gone, not moved: an earlier delete may have failed its enrollment
		// reset, so retry it while the tenant holds no row for the id.
		s.retryGoneEnrollmentReset(ctx, device, op)
	}
	if fresh == nil || fresh.TenantID != device.TenantID {
		to := ""
		if fresh != nil {
			to = fresh.TenantID
		}
		slog.Warn("device.delete.skipped", "reason", "moved", "op", op, "user", opEmail,
			"device", device.ID, "device_id", device.DeviceID, "from_tenant", device.TenantID, "to_tenant", to)
		return cascadeMoved, true
	}
	*device = *fresh
	paired := device.PairedAt != nil
	if !destructiveAllowed(paired, v.usable, override) {
		slog.Warn("device.delete.refused", "reason", "recovery_path_unusable",
			"user", opEmail, "device", device.ID, "device_id", device.DeviceID, "detail", v.reason, "op", op)
		return cascadeRefused, true
	}
	claim, claimed := s.claimDeviceWrite(device.ID, clearClaimTTL)
	if !claimed {
		slog.Warn("device.delete.refused", "reason", "write_running",
			"user", opEmail, "device", device.ID, "device_id", device.DeviceID, "op", op)
		return cascadeBusy, true
	}
	defer s.releaseDeviceWrite(device.ID, claim)
	if serialRecoveryAccepted(paired, v, override) {
		slog.Warn("device.delete.serial_recovery_accepted",
			"user", opEmail, "device", device.ID, "device_id", device.DeviceID, "detail", v.reason, "op", op)
	}
	preemptiveCertClear(ctx, s, device, op, v.usable)

	revCtx, revCancel := context.WithTimeout(ctx, stepTimeout)
	err = s.services.Certificates.Revoke(revCtx, device.TenantID, device.ID)
	revCancel()
	if err != nil {
		slog.Error(op+": revoke cert failed",
			"user", opEmail, "device", device.ID, "err", err)
		return cascadeFailed, true
	}
	if device.PairedAt != nil {
		logPairStateChange(device, "paired", "revoked", opEmail, reason)
	}

	brokerClean := s.teardownDeviceDynsec(ctx, device, reason)

	// Clear retained MQTT topics owned by this device.
	// Best-effort, identical semantics to the single-device path.
	if device.MQTTTopicPrefix != nil && *device.MQTTTopicPrefix != "" {
		retCtx, retCancel := context.WithTimeout(ctx, 10*time.Second)
		cleared, failed, rerr := s.mqtt.ClearDeviceRetained(retCtx, *device.MQTTTopicPrefix)
		retCancel()
		if rerr != nil {
			slog.Warn(op+": clear retained skipped",
				"device", device.ID, "topic_prefix", *device.MQTTTopicPrefix, "err", rerr)
		} else {
			slog.Info(op+": cleared retained topics",
				"device", device.ID, "topic_prefix", *device.MQTTTopicPrefix,
				"cleared", cleared, "failed", failed)
		}
	} else {
		// See admin_device_delete.go for rationale - keep the new code
		// path observable on devices that never published an info message.
		slog.Info(op+": clear retained skipped (no topic_prefix)",
			"device", device.ID, "device_id", device.DeviceID)
	}

	// Past this point a cut leaves no tombstone, and the claim sealed until the boot sweep.
	if jobCtx.Err() != nil && s.runner.nearDeadline(stopMargin) {
		slog.Warn(op+": stopped for shutdown before DB delete",
			"user", opEmail, "device", device.ID, "device_id", device.DeviceID)
		return cascadeStopped, brokerClean
	}
	dbCtx, dbCancel := context.WithTimeout(ctx, 30*time.Second)
	defer dbCancel()
	if err := s.services.Devices.DeleteByID(dbCtx, device.TenantID, device.ID); err != nil {
		slog.Error(op+": DB delete failed",
			"user", opEmail, "device", device.ID, "err", err)
		return cascadeFailed, brokerClean
	}
	enrollErr := s.resetDeviceEnrollment(ctx, device, op)

	tombPrefix := ""
	if device.MQTTTopicPrefix != nil {
		tombPrefix = *device.MQTTTopicPrefix
	}
	tombCtx, tombCancel := context.WithTimeout(ctx, 10*time.Second)
	defer tombCancel()
	if terr := s.services.Devices.Tombstone(tombCtx, device.TenantID, device.DeviceID, tombPrefix); terr != nil {
		slog.Warn(op+": tombstone write failed",
			"device", device.ID, "tenant", device.TenantID, "device_id", device.DeviceID, "err", terr)
	}
	slog.Info("device deleted", "op", op,
		"user", opEmail, "device", device.DeviceID, "tenant", device.TenantID, "pk", device.ID)
	if enrollErr != nil {
		return cascadeOKSealed, brokerClean
	}
	return cascadeOK, brokerClean
}
