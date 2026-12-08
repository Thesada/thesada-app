// Super-admin pairing flow. Issues per-device
// mTLS client certs signed by the internal CA and pushes them to the device
// via MQTT CLI (cert.set + cert.apply). All handlers here assume the
// authmw.RequireSuperAdmin wrap.
package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"time"

	"github.com/google/uuid"

	"thesada.app/app/pkg/authmw"
	"thesada.app/app/pkg/authz"
	"thesada.app/app/pkg/mqtt"
	"thesada.app/app/pkg/pki"
	"thesada.app/app/pkg/service"
)

// dynsecDeviceRoleName returns the dynsec role name for a paired device.
// Mirrors the TLS CN format so the role is trivially discoverable from the
// broker's perspective (use_identity_as_username maps CN -> username, and
// the client keyed on that username carries this role).
// in: tenant slug, device id. out: role name.
func dynsecDeviceRoleName(tenant, deviceID string) string {
	return fmt.Sprintf("device-%s-%s", tenant, deviceID)
}

// dynsecSettingCrossTenantRead is the per-tenant settings key that controls
// whether paired devices get broad subscribe access across the tenant tree.
// When true: broad subscribe + receive on the ENTIRE <root>/# tree across
// every tenant. Default ON for the "default" tenant (homelab, legacy 3-tier
// layout where CYD reads OWB, OLED reads sht31, Spotify state, etc), OFF
// for any other tenant - multi-tenant isolation stays tight unless an
// operator opts in per tenant. Flipped via SettingsService at runtime.
const dynsecSettingCrossTenantRead = "mqtt_cross_tenant_read"

// dynsecDeviceACLs returns the per-device ACL set for a paired device.
//
// Publish scope is always narrow: the device can only send on its own
// `<prefix>/#` plus the shared `homeassistant/#` discovery tree.
// Tenant isolation on the write path is enforced here regardless of any
// subscribe-side policy.
//
// Subscribe scope depends on the `mqtt_cross_tenant_read` per-tenant
// setting:
//   - broadRead=true  -> read on `<root>/#` so display devices can consume
//     other devices' sensor topics (CYD dashboard reading OWB/sht31,
//     Spotify state from HA, etc). Default for the `default` tenant.
//   - broadRead=false -> tenant-scoped read only (`<root>/<tenant>/#`).
//     Default for every non-default tenant.
//
// HA discovery topics (`homeassistant/#`) are readable in both modes
// because HA lives outside the tenant tree and is one-per-deployment.
// in: topic root (THESADA_MQTT_TOPIC_ROOT), tenant id, topic prefix,
// broad-read flag. out: ACL list.
func dynsecDeviceACLs(root, tenantID, topicPrefix string, broadRead bool) []mqtt.DynsecACL {
	if root == "" {
		root = "thesada"
	}
	ownTopic := topicPrefix + "/#"
	acls := make([]mqtt.DynsecACL, 0, 6)
	acls = append(acls,
		// Publish within own prefix only.
		mqtt.DynsecACL{ACLType: "publishClientSend", Topic: ownTopic, Allow: true},
		// Publish HA discovery retained configs.
		mqtt.DynsecACL{ACLType: "publishClientSend", Topic: "homeassistant/#", Allow: true},
		// HA state + discovery retained topics readable always.
		mqtt.DynsecACL{ACLType: "subscribePattern", Topic: "homeassistant/#", Allow: true},
		mqtt.DynsecACL{ACLType: "publishClientReceive", Topic: "homeassistant/#", Allow: true},
	)
	var subTopic string
	if broadRead {
		subTopic = root + "/#"
	} else {
		subTopic = root + "/" + tenantID + "/#"
	}
	acls = append(acls,
		mqtt.DynsecACL{ACLType: "subscribePattern", Topic: subTopic, Allow: true},
		mqtt.DynsecACL{ACLType: "publishClientReceive", Topic: subTopic, Allow: true},
		// Own prefix always: a stored prefix from before a root change sits
		// outside subTopic, and the device must still get its CLI requests.
		mqtt.DynsecACL{ACLType: "subscribePattern", Topic: ownTopic, Allow: true},
		mqtt.DynsecACL{ACLType: "publishClientReceive", Topic: ownTopic, Allow: true},
	)
	return acls
}

// dynsecRoleWriter is the slice of the broker client ensureDynsecRole needs.
type dynsecRoleWriter interface {
	CreateDynsecRole(ctx context.Context, name string, acls []mqtt.DynsecACL) error
	SetDynsecRoleACLs(ctx context.Context, name string, acls []mqtt.DynsecACL) error
}

// ensureDynsecRole creates the role, or replaces its ACLs when it already
// exists, so a re-pair or a changed broad-read setting reaches the broker.
// in: ctx, broker client, role name, ACLs. out: error.
func ensureDynsecRole(ctx context.Context, w dynsecRoleWriter, name string, acls []mqtt.DynsecACL) error {
	err := w.CreateDynsecRole(ctx, name, acls)
	if mqtt.IsDynsecAlreadyExists(err) {
		return w.SetDynsecRoleACLs(ctx, name, acls)
	}
	return err
}

// provisionDeviceDynsec creates the broker-side role and client for a device.
//
// This is what makes a certificate usable. Mosquitto's dynsec plugin maps the
// TLS CN to a username via use_identity_as_username and authorises on the
// roles attached to the client keyed on that name. Without this the broker
// refuses the device on the mTLS listener even though its certificate is
// cryptographically valid, and the failure is silent from the app side - the
// pairing looks complete and the device simply never appears.
//
// Role first so the client create can attach it atomically. An existing role
// gets its ACLs replaced and an existing client is tolerated, which is what
// makes the whole step safe to retry and to re-run on a re-pair.
//
// Shared by the operator pair flow and the self-service claim flow. Keeping it
// in one place is the point: a second copy would drift, and the drift would be
// an ACL that silently does not match what the device publishes.
// in: ctx, tenant id, device id, topic prefix, TLS CN.
// out: failing step name (for the caller's error path), error.
func (s *Server) provisionDeviceDynsec(ctx context.Context, tenantID, deviceID, topicPrefix, cn string) (string, error) {
	// Reserve before any broker write, so a second row for the same identity
	// cannot rewrite the live unit's role. A refused reserve touches nothing.
	id, err := s.services.Devices.ReserveBrokerIdentity(ctx, tenantID, deviceID)
	if err != nil {
		return "broker_identity_reserve", err
	}
	if step, err := s.writeDeviceDynsec(ctx, tenantID, deviceID, topicPrefix, cn); err != nil {
		return step, err
	}
	// Identities from before a reassign go once the new one exists. Each stays
	// recorded until its delete succeeds.
	device := &service.Device{ID: id.DevicePk, TenantID: tenantID, DeviceID: deviceID}
	if !s.deleteStaleIdentities(context.WithoutCancel(ctx), device, id.Stale, "re_provision") {
		s.alertDynsecTeardown(ctx, device, "re_provision")
	}
	return "", nil
}

// deleteStaleIdentities deletes each listed identity and forgets the ones
// that went. in: ctx, device, identity tenants, calling path. out: false when
// a client may still be live.
func (s *Server) deleteStaleIdentities(ctx context.Context, device *service.Device, tenants []string, op string) bool {
	clean := true
	for _, t := range tenants {
		if !s.deleteDynsecIdentity(ctx, t, device.DeviceID, op) {
			slog.Error("mqtt.dynsec.identity_left", "op", op, "device", device.ID, "identity_tenant", t)
			clean = false
			continue
		}
		if err := s.services.Devices.ForgetBrokerIdentity(context.WithoutCancel(ctx), device.TenantID, device.ID, t); err != nil {
			slog.Error("mqtt.dynsec.identity_forget_failed", "op", op, "device", device.ID, "identity_tenant", t, "err", err)
		}
	}
	return clean
}

// writeDeviceDynsec is the broker half of provisionDeviceDynsec: role, then
// client. in: ctx, tenant id, device id, topic prefix, TLS CN. out: failing step, error.
func (s *Server) writeDeviceDynsec(ctx context.Context, tenantID, deviceID, topicPrefix, cn string) (string, error) {
	roleName := dynsecDeviceRoleName(tenantID, deviceID)
	// Per-tenant broad-read policy. Default ON for "default" (homelab with
	// legacy 3-tier topics where dashboards read across all devices), OFF for
	// every other tenant. Operators can flip via SettingsService.
	broadRead := s.services.Settings.GetBool(tenantID,
		dynsecSettingCrossTenantRead, tenantID == "default")
	if err := ensureDynsecRole(ctx, s.mqtt, roleName,
		dynsecDeviceACLs(s.cfg.MQTTTopicRoot, tenantID, topicPrefix, broadRead)); err != nil {
		return "dynsec_role_create", err
	}
	// Cert-only client: empty password, auth via TLS CN on the mTLS listener.
	if err := s.mqtt.CreateDynsecClient(ctx, cn, "", []string{roleName}); err != nil &&
		!mqtt.IsDynsecAlreadyExists(err) {
		return "dynsec_client_create", err
	}
	return "", nil
}

// teardownDeviceDynsec removes the device's broker clients and roles, the
// inverse of provisionDeviceDynsec, under every tenant the row's identities
// were issued in, which a reassign does not change. The revoke is already
// committed, so a failed delete is retried and then raised as an alert: a
// revoked cert whose client row survives keeps its ACL. A failed lookup
// deletes nothing and is raised the same way.
// in: ctx, device, calling path (for slog). out: false when a client may still be live.
func (s *Server) teardownDeviceDynsec(ctx context.Context, device *service.Device, op string) bool {
	if s.services != nil && s.services.Devices != nil {
		id, err := s.services.Devices.BrokerIdentityOf(ctx, device)
		if err != nil {
			slog.Error("mqtt.dynsec.identity_lookup_failed", "op", op, "device", device.ID, "err", err)
			s.alertDynsecTeardown(ctx, device, op)
			return false
		}
		tenants := id.Tenants()
		if len(tenants) == 0 {
			// Another row holds this tenant's identity for the id: this row has none.
			slog.Warn("mqtt.dynsec.teardown_skipped", "op", op, "device", device.ID,
				"reason", "identity held by another device row")
			return true
		}
		if !s.deleteStaleIdentities(ctx, device, tenants, op) {
			s.alertDynsecTeardown(ctx, device, op)
			return false
		}
		return true
	}
	if !s.deleteDynsecIdentity(ctx, device.TenantID, device.DeviceID, op) {
		s.alertDynsecTeardown(ctx, device, op)
		return false
	}
	return true
}

// deleteDynsecIdentity deletes the client and role issued under tenant for
// deviceID, each with its own retry window.
// in: ctx, issuing tenant, device id, calling path. out: false when the client may still be live.
func (s *Server) deleteDynsecIdentity(ctx context.Context, tenant, deviceID, op string) bool {
	cn := service.DeviceCertCN(tenant, deviceID)
	roleName := dynsecDeviceRoleName(tenant, deviceID)
	clientCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	clientErr := mqtt.RetryDynsecDelete(clientCtx, func(ctx context.Context) error {
		return s.mqtt.DeleteDynsecClient(ctx, cn)
	})
	if clientErr != nil {
		slog.Error("mqtt.dynsec.teardown_failed", "op", op, "step", "delete_client",
			"device_id", deviceID, "cn", cn, "err", clientErr)
	}
	// The client attempts can burn the whole deadline. The role delete still
	// has to run, so it gets its own window.
	roleCtx, roleCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer roleCancel()
	roleErr := mqtt.RetryDynsecDelete(roleCtx, func(ctx context.Context) error {
		return s.mqtt.DeleteDynsecRole(ctx, roleName)
	})
	if roleErr != nil {
		slog.Error("mqtt.dynsec.teardown_failed", "op", op, "step", "delete_role",
			"device_id", deviceID, "role", roleName, "err", roleErr)
	}
	return clientErr == nil
}

// alertDynsecTeardown records that the broker client may still be present.
// The message is fixed. The broker's own error stays in the log.
// in: ctx, device, calling path. out: none.
func (s *Server) alertDynsecTeardown(ctx context.Context, device *service.Device, op string) {
	if s.services == nil || s.services.Alerts == nil {
		return
	}
	// The teardown deadline may already be spent. The alert still has to land.
	alertCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	_, err := s.services.Alerts.InsertAlert(alertCtx, device.TenantID, device.ID, "crit",
		"dynsec_teardown_failed",
		"The certificate was revoked, but the broker may still accept it.",
		[]byte(`{"step":"delete_client"}`))
	if err != nil && !errors.Is(err, service.ErrDuplicateAlert) {
		slog.Error("mqtt.dynsec.teardown_alert_failed", "op", op, "device", device.ID, "err", err)
	}
}

// resetDeviceEnrollment clears a device's enrollment rows, keeping a live claim
// another tenant holds on the same device_id.
//
// Revoking tears down the certificate and the broker client but leaves the
// enrollment row sealed - cert_delivered_at stays set, so the device can never
// prove itself again and the hardware is bricked short of manual SQL. The spec
// requires the opposite: "claim can be revoked by the owner; next POST starts
// a fresh cycle". Best-effort and logged, like the dynsec teardown beside it:
// the revoke itself is already committed and must not be undone by a failure
// here. It runs free of request cancellation: the caller's commit has already
// happened, so a browser that disconnects now must not leave the rows sealed.
// in: ctx, device, calling path (for slog). out: error when the rows may
// still be sealed, for the caller to surface.
func (s *Server) resetDeviceEnrollment(ctx context.Context, device *service.Device, op string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	n, err := s.services.Enrollments.Reset(ctx, device.DeviceID, device.TenantID)
	if err != nil {
		slog.Error("device.enroll.reset_failed", "op", op, "device_id", device.DeviceID, "tenant", device.TenantID, "err", err)
		return err
	}
	slog.Info("device.enroll.reset", "op", op, "device_id", device.DeviceID, "tenant", device.TenantID, "rows_deleted", n)
	return nil
}

// mTLS / password broker ports. Broker hostname is unchanged; only the port
// swaps so the proxy can route to the matching listener. The mTLS port comes
// from cfg.MQTTDeviceMTLSPort so the pair flow and the enroll response cannot
// diverge; the firmware pins the same number as MQTT_MTLS_PORT and only
// treats a session dialled on it as mTLS-authenticated.
const mqttPortPassword = 8883

// adminPairRow is the view-model for one row on the pairing page.
type adminPairRow struct {
	Device service.Device
	Cert   *service.DeviceCertificate
	Status string // "unpaired" | "paired"
}

// handleAdminCACert serves the CA certificate PEM as a downloadable file.
// Operators need this to configure the Mosquitto cert listener.
// in: writer, request. out: ca.crt attachment.
func (s *Server) handleAdminCACert(w http.ResponseWriter, _ *http.Request) {
	if s.ca == nil {
		http.Error(w, "CA not initialized", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="thesada-ca.crt"`)
	_, _ = w.Write([]byte(s.ca.CertPEMString()))
}

// handleAdminDevicePairIndex renders the super-admin pairing page: every
// device cross-tenant with pair status, active cert metadata, and an
// issue-or-revoke action.
// in: writer, request. out: HTML page.
func (s *Server) handleAdminDevicePairIndex(w http.ResponseWriter, r *http.Request) {
	devices, err := s.services.Devices.ListAllForAdmin(r.Context())
	if err != nil {
		slog.Error("admin pair device list failed", "err", err)
		http.Error(w, "device list failed", http.StatusInternalServerError)
		return
	}
	rows := make([]adminPairRow, 0, len(devices))
	for _, d := range devices {
		cert, cerr := s.services.Certificates.GetActive(r.Context(), d.TenantID, d.ID)
		if cerr != nil {
			slog.Warn("pair page: cert lookup failed", "device", d.ID, "err", cerr)
		}
		status := "unpaired"
		if cert != nil {
			status = "paired"
		}
		rows = append(rows, adminPairRow{Device: d, Cert: cert, Status: status})
	}
	// Unpaired first so operators land on what still needs work.
	sort.SliceStable(rows, func(i, j int) bool {
		return rows[i].Status == "unpaired" && rows[j].Status != "unpaired"
	})
	ok, bad := adminFlash(r.URL.Query())
	s.render(w, r, "admin-devices-pair.html", map[string]interface{}{
		"Rows":     rows,
		"Flash":    ok,
		"FlashErr": bad,
		"CAReady":  s.ca != nil,
	})
}

// handleAdminDevicePairIssue signs a per-device cert with the CA, persists
// it as a 'pending' row via CertificateService.IssuePending, pushes
// client_cert + client_key via MQTT CLI cert.set plus config/secrets/
// dynsec, and flips the row 'active' once every push step confirmed.
// Retry-safe: on any failure mid-flow the row flips 'failed' and the
// operator can re-click (IssuePending supersedes any prior unrevoked row,
// firmware tolerates re-set, dynsec tolerates "already exists").
// in: writer, POST /admin/devices/{id}/pair/issue. out: 302 to pair page.
func (s *Server) handleAdminDevicePairIssue(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	device, err := s.services.Devices.GetByIDAny(r.Context(), id)
	if err != nil {
		// A real backend error must not masquerade as 404 (fail loud).
		slog.Error("device lookup failed", "device", id, "err", err)
		http.Error(w, "device lookup failed", http.StatusInternalServerError)
		return
	}
	if device == nil {
		http.NotFound(w, r)
		return
	}
	if s.ca == nil {
		http.Redirect(w, r, flashPairCA.on("/admin/devices/pair"), http.StatusFound)
		return
	}
	// The flow sets mqtt.port, so a staged write must not run beside it.
	claim, claimed := s.claimDeviceWrite(device.ID, pairClaimTTL)
	if !claimed {
		http.Redirect(w, r, flashPairBusy.on("/admin/devices/pair"), http.StatusFound)
		return
	}
	defer s.releaseDeviceWrite(device.ID, claim)

	cn := service.DeviceCertCN(device.TenantID, device.DeviceID)
	certPEM, keyPEM, serialHex, err := s.ca.SignDeviceCert(cn, pki.DeviceCertValidity)
	if err != nil {
		slog.Error("sign device cert failed", "device", device.ID, "cn", cn, "err", err)
		http.Redirect(w, r, flashPairSign.on("/admin/devices/pair"), http.StatusFound)
		return
	}

	topicPrefix := s.deviceTopicPrefix(device)
	user := authmw.CurrentUser(r)

	// Persist-first, then push, then confirm (the alert pending ->
	// delivered/dead lifecycle shape). The 'pending' row lands BEFORE any
	// MQTT step so a mid-air failure can never leave a certed device the
	// DB does not know about; only the final Activate makes it live.
	//
	// Order keeps the device in a valid auth state the whole time:
	//   1. IssuePending - persist row status='pending' (supersedes any prior cert)
	//   2. cert.set client_cert - NVS half-written, hasClientCert() stays false -> password auth
	//   3. cert.set client_key  - NVS complete, but port still 8883 -> cert sits dormant
	//   4. config.set mqtt.port 8884 - stored, not active until next reconnect
	//   5. secrets + dynsec provisioning
	//   6. Activate - flip status='active' + paired_at (only now)
	//   7. cli/restart - best-effort reconnect on mTLS listener
	// Any failure in 2-6 flips the row 'failed' and surfaces the error.
	now := time.Now()
	certID, err := s.services.Certificates.IssuePending(r.Context(), device.TenantID, device.ID,
		serialHex, cn, now, now.Add(pki.DeviceCertValidity), certPEM)
	if err != nil {
		slog.Error("persist pending device cert failed", "device", device.ID, "err", err)
		http.Redirect(w, r, flashPairPersist.on("/admin/devices/pair"), http.StatusFound)
		return
	}

	if msg, ok := s.pushCertPart(r.Context(), topicPrefix, "client_cert", certPEM); !ok {
		slog.Error("push client_cert failed", "device", device.ID, "err", msg)
		s.failPairIssue(w, r, device, certID, cn, serialHex, "push_client_cert", flashPairPushCert)
		return
	}
	if msg, ok := s.pushCertPart(r.Context(), topicPrefix, "client_key", keyPEM); !ok {
		slog.Error("push client_key failed", "device", device.ID, "err", msg)
		s.failPairIssue(w, r, device, certID, cn, serialHex, "push_client_key", flashPairPushKey)
		return
	}
	// Reads running across the port change turn stale. Without the mark nothing is sent.
	change, err := s.markConfigChanging(r.Context(), device, cmdClaimTTL(cliSendTimeout))
	if err != nil {
		slog.Error("pair issue: could not record the config change", "device", device.ID, "err", err)
		s.failPairIssue(w, r, device, certID, cn, serialHex, "config_mark", flashPairPort)
		return
	}
	msg, ok := s.runCLI(r.Context(), topicPrefix, "config.set",
		fmt.Sprintf("mqtt.port %d", s.cfg.MQTTDeviceMTLSPort))
	if merr := s.endConfigChange(r.Context(), device, change); merr != nil {
		slog.Error("pair issue: mark config changed after config.set", "device", device.ID, "err", merr)
	}
	if !ok {
		slog.Error("config.set mqtt.port failed", "device", device.ID, "err", msg)
		s.failPairIssue(w, r, device, certID, cn, serialHex, "config_set_port", flashPairPort)
		return
	}

	// 4b. Provision device-config secrets into NVS (mirror of cert.set), while
	// still in the device-NVS-write group and before the restart. Only when the
	// feature is on: a KEK-off deployment keeps plaintext config and skips this
	// entirely. The cert row is still 'pending' here - a failed secret push
	// flips it 'failed' with no paired_at flip, and a retry re-pushes
	// (secret.set overwrites).
	if s.services.Secrets.Enabled() {
		// WiFi passwords are keyed per-SSID on the firmware; build one field
		// per configured network from the device's stored config so we push
		// secret.set wifi.password:<ssid> for each.
		fields, primarySSID := secretProvisionFields(s.deviceWifiSSIDs(r.Context(), device))
		outcome := provisionDeviceSecrets(fields, primarySSID,
			func(field string) (string, bool, error) {
				// Resolve, not Reveal: a device with no row of its own inherits
				// the tenant default, which is the whole point of pairing a
				// device into a site that already has its wifi/mqtt secrets set.
				v, origin, err := s.services.Secrets.Resolve(r.Context(), device.TenantID, device.ID, field)
				if err != nil {
					// Log the real cause (DB / decrypt / corruption) before it
					// collapses into the canned AbortMsg below - never the value.
					slog.Error("resolve device secret failed", "device", device.ID, "field", field, "err", err)
				}
				return v, origin != service.OriginUnset, err
			},
			func(fwField, value string) (string, bool) {
				return s.pushSecret(r.Context(), topicPrefix, fwField, value)
			},
		)
		for _, f := range outcome.SkippedNoSSID {
			slog.Warn("skip secret provisioning: no SSID for wifi.password", "device", device.ID, "field", f)
		}
		if outcome.AbortMsg != "" {
			slog.Error("secret provisioning aborted pair", "device", device.ID, "err", outcome.AbortMsg)
			s.failPairIssue(w, r, device, certID, cn, serialHex, "secret_provision", secretAbortFlash(outcome.AbortMsg))
			return
		}
	}

	// Provision the dynsec role + client before the Activate flip.
	dynsecCtx, dynsecCancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer dynsecCancel()
	if step, err := s.provisionDeviceDynsec(dynsecCtx, device.TenantID, device.DeviceID, topicPrefix, cn); err != nil {
		slog.Error("dynsec provisioning failed", "device", device.ID, "step", step, "err", err)
		s.failPairIssue(w, r, device, certID, cn, serialHex, step, flashPairDynsec)
		return
	}

	// Every push step confirmed: flip the pending row live + set paired_at.
	// WithoutCancel mirrors failPairIssue: the device holds working certs by
	// now, so the DB flip + audit must land even if the operator disconnects.
	finalizeCtx := context.WithoutCancel(r.Context())
	if err := s.services.Certificates.Activate(finalizeCtx, device.TenantID, certID, device.ID); err != nil {
		slog.Error("activate device cert failed", "device", device.ID, "cert", certID, "err", err)
		s.failPairIssue(w, r, device, certID, cn, serialHex, "activate", flashPairActivate)
		return
	}

	// cli/restart instead of config.reload: config.reload's networkChanged
	// diff is always false here because firmware's config.set already
	// refreshes the in-memory config (Shell.cpp:818 Config::load()), so
	// the subsequent config.reload reads oldPort==newPort and skips the
	// reconnect path. Restart is atomic - boot reads fresh config.json
	// (port=8884) + NVS cert -> mTLS engages on first connect. Mirrors
	// the device-delete cascade pattern in preemptiveCertClear. Best-
	// effort fire-and-forget: device reboots before any response.
	restartTopic := mqtt.CLICommandTopic(topicPrefix, "restart")
	sendCtx, sendCancel := context.WithTimeout(finalizeCtx, cliSendTimeout)
	perr := s.mqtt.CLISendFor(sendCtx, service.FirmwareMeetsFloor(device.FirmwareVersion), topicPrefix, "restart", "")
	sendCancel()
	if perr != nil {
		slog.Warn("pair issue: cli/restart publish failed",
			"device", device.ID, "topic", restartTopic, "err", perr)
	} else {
		slog.Info("pair issue: cli/restart published",
			"device", device.ID, "topic", restartTopic)
	}

	logPairStateChange(device, "unpaired", "paired", user.Email, "pair_issue")
	s.audit(r.Context(), user, authz.CertIssue, service.AuditEntry{
		TargetType: "device", TargetID: device.ID.String(), TenantID: device.TenantID,
		Detail: pairIssueDetail(device.DeviceID, cn, serialHex, service.CertStatusActive, ""),
	})

	http.Redirect(w, r, flashPairPaired.on("/admin/devices/pair"), http.StatusFound)
}

// failPairIssue finalizes an aborted issue attempt: flips the pending cert
// row to 'failed' (WithoutCancel - the flip must land even if the operator
// tears the request down), records the cert.issue outcome in the audit
// trail, and surfaces the error to the operator via the pair-page flash.
// The specific failure was already slog'd at the call site.
// in: writer, request, device, pending cert row id, CN, serial, stage
// slug (which push step died), registered flash code. out: 302.
func (s *Server) failPairIssue(w http.ResponseWriter, r *http.Request, device *service.Device, certID int64, cn, serialHex, stage string, flash adminFlashCode) {
	ctx := context.WithoutCancel(r.Context())
	// If the row was already finalized/superseded, the audit row must not
	// claim we flipped it to failed - record what actually happened.
	auditStatus := service.CertStatusFailed
	if err := s.services.Certificates.MarkFailed(ctx, device.TenantID, certID); err != nil {
		slog.Error("mark cert failed errored", "device", device.ID, "cert", certID, "err", err)
		if errors.Is(err, service.ErrCertNotPending) {
			auditStatus = "superseded"
		} else {
			auditStatus = "flip_failed"
		}
	}
	s.audit(ctx, authmw.CurrentUser(r), authz.CertIssue, service.AuditEntry{
		TargetType: "device", TargetID: device.ID.String(), TenantID: device.TenantID,
		Detail: pairIssueDetail(device.DeviceID, cn, serialHex, auditStatus, stage),
	})
	http.Redirect(w, r, flash.on("/admin/devices/pair"), http.StatusFound)
}

// pairIssueDetail builds the cert.issue audit detail payload in one shape
// for both outcomes: identifying labels plus the lifecycle status the row
// ended in ('active' | 'failed') and, on failure, the stage that died.
// Never carries secret values (AuditEntry contract).
// in: device_id label, CN, serial hex, final status, failed stage ("" on
// success). out: detail map.
func pairIssueDetail(deviceID, cn, serial, status, stage string) map[string]any {
	d := map[string]any{
		"device_id": deviceID,
		"cn":        cn,
		"serial":    serial,
		"status":    status,
	}
	if stage != "" {
		d["stage"] = stage
	}
	return d
}

// pushCertPart sends one cert.set call with the "<type>\n<PEM>" payload and
// waits for the device cli_response. Returns (status_query_param, ok).
// in: ctx, topic prefix, part type ("client_cert"|"client_key"), PEM text.
// out: user-facing short message (if !ok), ok flag.
func (s *Server) pushCertPart(ctx context.Context, topicPrefix, partType, pem string) (string, bool) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	payload := make([]byte, 0, len(partType)+1+len(pem))
	payload = append(payload, []byte(partType)...)
	payload = append(payload, '\n')
	payload = append(payload, []byte(pem)...)

	resp, err := s.mqtt.CLIRequestFields(cctx, topicPrefix, "cert.set", payload)
	if err != nil {
		return "push+" + partType + "+failed+(device+unreachable)", false
	}
	if !resp.OK {
		return "device+rejected+" + partType, false
	}
	return "", true
}

// cliSendTimeout bounds one CLISend, the wait for the device lock included.
const cliSendTimeout = 10 * time.Second

// pairClaimTTL outlasts a pair issue: its bounded CLI steps, dynsec and the DB writes.
const pairClaimTTL = 5 * time.Minute

// runCLI is a short helper for text-payload CLI commands that stay online
// (config.set, restart-free ops). Returns a user-facing query string on
// failure + an ok flag; empty string + true on success.
// in: ctx, topic prefix, command, payload. out: message, ok.
func (s *Server) runCLI(ctx context.Context, topicPrefix, command, payload string) (string, bool) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	resp, err := s.mqtt.CLIRequest(cctx, topicPrefix, command, payload)
	if err != nil {
		return command + "+failed+(device+unreachable)", false
	}
	if !resp.OK {
		return "device+rejected+" + command, false
	}
	return "", true
}

// secretProvisionFields is the ordered storage-field list to provision: the scalars, then one
// wifi.password:<ssid> per configured network. A bare legacy row is inert. out: fields, primary SSID.
func secretProvisionFields(ssids []string) ([]string, string) {
	fields := append([]string{}, service.ScalarSecretFields...)
	for _, ssid := range ssids {
		if f := service.WifiSecretField(ssid); f != "" {
			fields = append(fields, f)
		}
	}
	primary := ""
	if len(ssids) > 0 {
		primary = ssids[0]
	}
	return fields, primary
}

// provisionOutcome is the result of the pure provisioning loop: which
// firmware fields were pushed, which were skipped and why, and a non-empty
// AbortMsg when the pair must be aborted. The redirect uses a registered code.
type provisionOutcome struct {
	Pushed        []string
	SkippedUnset  []string
	SkippedNoSSID []string
	AbortMsg      string
}

// provisionDeviceSecrets walks the secret fields, revealing each and pushing
// the set ones to the device under their firmware key. Pure (I/O injected via
// reveal + push) so the ordering + skip + abort logic is unit-testable without
// MQTT or a DB. A reveal error or a push failure aborts immediately (returns
// with AbortMsg set) so no half-provisioned device is later marked paired.
// Unset fields and wifi.password-with-no-SSID are skipped, not fatal.
// in: fields, device ssid, reveal fn, push fn. out: outcome.
func provisionDeviceSecrets(fields []string, ssid string,
	reveal func(field string) (string, bool, error),
	push func(fwField, value string) (string, bool),
) provisionOutcome {
	var out provisionOutcome
	for _, field := range fields {
		value, found, err := reveal(field)
		if err != nil {
			out.AbortMsg = "secret+decrypt+failed"
			return out
		}
		// secret.set with "" clears NVS on the firmware (C1), so empty counts as unset.
		if !found || value == "" {
			out.SkippedUnset = append(out.SkippedUnset, field)
			continue
		}
		fwField, ok := service.FirmwareSecretField(field, ssid)
		if !ok {
			out.SkippedNoSSID = append(out.SkippedNoSSID, field)
			continue
		}
		if msg, ok := push(fwField, value); !ok {
			out.AbortMsg = msg
			return out
		}
		out.Pushed = append(out.Pushed, fwField)
	}
	return out
}

// pushSecret provisions one device-config secret into NVS via the firmware
// secret.set command, mirroring pushCertPart: the binary payload is
// "<field>\n<value>" (cli_payload.h splits on the first newline, so a value
// with spaces or newlines is preserved). The value is NEVER logged.
// in: ctx, topic prefix, firmware field key, plaintext value.
// out: user-facing short message (if !ok), ok flag.
func (s *Server) pushSecret(ctx context.Context, topicPrefix, fwField, value string) (string, bool) {
	// Never sent empty: the firmware takes that as a clear, which is secret.clear's job.
	if value == "" {
		return "secret+empty+not+sent", false
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	payload := make([]byte, 0, len(fwField)+1+len(value))
	payload = append(payload, []byte(fwField)...)
	payload = append(payload, '\n')
	payload = append(payload, []byte(value)...)

	resp, err := s.mqtt.CLIRequestFields(cctx, topicPrefix, "secret.set", payload)
	if err != nil {
		return "push+secret+failed+(device+unreachable)", false
	}
	if !resp.OK {
		return "device+rejected+secret", false
	}
	return "", true
}

// deviceWifiSSIDs reads the SSID of every wifi.networks[] entry from the
// device's most recent stored config.json, so each network's password can be
// provisioned as secret.set wifi.password:<ssid>. The stored config is blanked
// but the SSIDs are not secret, so they survive.
// A backend error is logged (not fatal) and treated as "no SSIDs" so a
// transient DB blip degrades to scalar-only provisioning rather than aborting
// the whole pair; the operator sees the logged cause and the missing wifi
// state on the device. A missing snapshot or non-object config is a normal
// pre-config device, not an error.
// in: ctx, device. out: configured SSIDs in config order, or nil.
func (s *Server) deviceWifiSSIDs(ctx context.Context, device *service.Device) []string {
	snap, err := s.services.DeviceFiles.Latest(ctx, device.TenantID, device.ID, "config.json")
	if err != nil {
		slog.Error("wifi SSIDs: config snapshot read failed",
			"device", device.ID, "err", err)
		return nil
	}
	if snap == nil {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(snap.Content), &m); err != nil {
		slog.Warn("wifi SSIDs: stored config is not valid JSON",
			"device", device.ID, "err", err)
		return nil
	}
	return service.WifiNetworkSSIDs(m)
}

// handleAdminDevicePairRevoke marks the active cert as revoked in the db
// and best-effort pushes cert.clear to the device. Server-side revocation
// happens unconditionally - the device may be offline, but the paired_at
// flag and the revoked row guarantee the broker can enforce revocation
// once CRL/OCSP is wired up.
// in: writer, POST /admin/devices/{id}/pair/revoke. out: 302 to pair page.
func (s *Server) handleAdminDevicePairRevoke(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	device, err := s.services.Devices.GetByIDAny(r.Context(), id)
	if err != nil {
		// A real backend error must not masquerade as 404 (fail loud).
		slog.Error("device lookup failed", "device", id, "err", err)
		http.Error(w, "device lookup failed", http.StatusInternalServerError)
		return
	}
	if device == nil {
		http.NotFound(w, r)
		return
	}
	// Recovery gate, same rule as delete.
	v, accepted, proceed := s.recoveryGate(w, r, device, "revoke", "/admin/devices/pair")
	if !proceed {
		return
	}
	// Taken before the revoke commits: the pre-emptive clear after it flips mqtt.port.
	claim, claimed := s.claimDeviceWrite(device.ID, clearClaimTTL)
	if !claimed {
		http.Redirect(w, r, flashPairBusy.on("/admin/devices/pair"), http.StatusFound)
		return
	}
	defer s.releaseDeviceWrite(device.ID, claim)
	if err := s.services.Certificates.Revoke(r.Context(), device.TenantID, device.ID); err != nil {
		slog.Error("revoke device cert failed", "device", device.ID, "err", err)
		http.Redirect(w, r, flashPairRevokeFailed.on("/admin/devices/pair"), http.StatusFound)
		return
	}
	// Committed. The rest must survive a disconnecting browser.
	ctx := context.WithoutCancel(r.Context())
	auditCtx, auditCancel := context.WithTimeout(ctx, auditTimeout)
	defer auditCancel()
	s.audit(auditCtx, authmw.CurrentUser(r), authz.CertRevoke, service.AuditEntry{
		TargetType: "device", TargetID: device.ID.String(), TenantID: device.TenantID,
		Detail: auditDetail(map[string]any{"device_id": device.DeviceID}, accepted),
	})

	// Best-effort transition the online device into password-mode recovery
	// state before tearing down broker-side dynsec. The old sequence here
	// (config.set + cert.clear + config.reload waiting for acks in order)
	// was racy: cert.clear fires _onCertClearedHook which drops MQTT
	// before config.reload can apply the new port, and the watchdog reboot
	// took 15-30min. preemptiveCertClear publishes config.set + cert.clear
	// + restart as spaced fire-and-forget instead, matching the device-
	// delete cascade pattern shipped 2026-04-30. Same physical effect,
	// no ordering race, recovery in ~10s.
	preemptiveCertClear(ctx, s, device, "revoke", v.usable)

	s.teardownDeviceDynsec(ctx, device, "admin_revoke")

	user := authmw.CurrentUser(r)
	if device.PairedAt != nil {
		logPairStateChange(device, "paired", "revoked", user.Email, "admin_revoke")
	}
	// Re-enrollment gate. Without this the device is revoked AND sealed, and
	// a success message would be a lie.
	if err := s.resetDeviceEnrollment(ctx, device, "revoke"); err != nil {
		http.Redirect(w, r, flashPairEnrollReset.on("/admin/devices/pair"), http.StatusFound)
		return
	}
	http.Redirect(w, r, flashPairRevoked.on("/admin/devices/pair"), http.StatusFound)
}

// logPairStateChange emits the device pairing audit edge
// (device.pair.state_change) in one consistent shape across the issue, revoke,
// and delete paths. from/to are "unpaired" | "paired" | "revoked"; reason names
// the trigger (e.g. "pair_issue", "admin_revoke", "device_delete"). Serial / CN
// / validity live on the persisted cert row, so the edge log stays lean.
// in: device, prior state, next state, operator email, reason. out: none.
func logPairStateChange(device *service.Device, from, to, actor, reason string) {
	slog.Info("device.pair.state_change",
		"from", from, "to", to,
		"device", device.DeviceID, "tenant", device.TenantID,
		"user", actor, "reason", reason)
}
