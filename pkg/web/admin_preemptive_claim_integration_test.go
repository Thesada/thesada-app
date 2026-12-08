//go:build integration

package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"thesada.app/app/pkg/mqtt/mqtttest"
	"thesada.app/app/pkg/service"
)

// TestPreemptiveClear_RefusedWhileAWriteRuns: a delete or revoke, whose
// pre-emptive clear flips mqtt.port, is refused with nothing changed while a
// write holds the device. The control runs the same request with the claim free.
func TestPreemptiveClear_RefusedWhileAWriteRuns(t *testing.T) {
	t.Parallel()
	form := func(extra ...string) url.Values {
		v := url.Values{"accept_serial_recovery": {"true"}}
		for i := range len(extra) / 2 {
			v.Set(extra[2*i], extra[2*i+1])
		}
		return v
	}
	cases := []struct {
		name string
		run  func(t *testing.T, f tdFixture) string
		busy string
		// done reports whether the control run did its irreversible step.
		done func(t *testing.T, f tdFixture) bool
	}{
		{"single delete", func(t *testing.T, f tdFixture) string {
			return serveAsOperator(t, f, http.MethodPost, f.s.handleAdminDeviceDelete, "id", f.device.String(),
				form("confirm_device_id", tdDevID)).Header().Get("Location")
		}, flashAdminDeviceBusy.query(), deviceGone},
		{"bulk delete", func(t *testing.T, f tdFixture) string {
			return followJob(t, f, serveAsOperator(t, f, http.MethodPost, f.s.handleAdminDevicesBulk, "", "",
				form("action", "delete", "device_ids", f.device.String())))
		}, flashAdminBulkDeletedMix.query(), deviceGone},
		{"tenant delete", func(t *testing.T, f tdFixture) string {
			return postTenantDelete(t, f, form())
		}, flashTenantKept.query(), deviceGone},
		{"revoke", func(t *testing.T, f tdFixture) string {
			return serveAsOperator(t, f, http.MethodPost, f.s.handleAdminDevicePairRevoke, "id", f.device.String(),
				form()).Header().Get("Location")
		}, flashPairBusy.query(), func(t *testing.T, f tdFixture) bool { return !certActive(t, f) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			for _, held := range []bool{true, false} {
				t.Run(map[bool]string{true: "held", false: "control"}[held], func(t *testing.T) {
					f := seedTenantDelete(t)
					if held {
						claim, ok := f.s.claimDeviceWrite(f.device, time.Minute)
						if !ok {
							t.Fatal("claim refused")
						}
						defer f.s.releaseDeviceWrite(f.device, claim)
					}
					loc := c.run(t, f)
					if !held {
						if !c.done(t, f) {
							t.Fatalf("control: nothing done with the claim free, sent to %q", loc)
						}
						return
					}
					if !strings.Contains(loc, c.busy) {
						t.Fatalf("sent to %q, want %s", loc, c.busy)
					}
					if deviceGone(t, f) || !certActive(t, f) {
						t.Fatal("the device was deleted or revoked while a write held it")
					}
				})
			}
		})
	}
}

// TestCascadeDelete_BusyDeviceGetsNoMQTTCommands: a cascade on a device a
// write holds sends nothing. The control shows the fake device sees the
// sequence once the claim is free.
func TestCascadeDelete_BusyDeviceGetsNoMQTTCommands(t *testing.T) {
	t.Parallel()
	for _, held := range []bool{true, false} {
		t.Run(map[bool]string{true: "held", false: "control"}[held], func(t *testing.T) {
			t.Parallel()
			f := seedTenantDelete(t)
			broker := mqtttest.StartMosquitto(t)
			f.s.mqtt = startWebBrokerServer(t, f.env, broker).mqtt
			fd := mqtttest.NewFakeDevice(t, broker, "thesada/"+tdGone+"/"+tdDevID)
			if held {
				claim, ok := f.s.claimDeviceWrite(f.device, time.Minute)
				if !ok {
					t.Fatal("claim refused")
				}
				defer f.s.releaseDeviceWrite(f.device, claim)
			}
			snapshot := *deviceByID(t, f.env, f.device)
			verdict, _ := f.s.cascadeDeleteOne(context.Background(), "bulk delete", "op@example.com",
				&snapshot, recoveryVerdict{usable: true}, true)
			if held && verdict != cascadeBusy {
				t.Fatalf("verdict = %v, want cascadeBusy", verdict)
			}
			deadline := time.Now().Add(3 * time.Second)
			for !held && fd.Calls("config.set") == 0 && time.Now().Before(deadline) {
				time.Sleep(50 * time.Millisecond)
			}
			sent := fd.Calls("config.set") + fd.Calls("cert.clear") + fd.Calls("restart")
			if held && sent != 0 {
				t.Fatalf("busy device got %d MQTT commands, want 0", sent)
			}
			if !held && fd.Calls("config.set") == 0 {
				t.Fatal("control: the fake device saw no config.set, so it cannot see the busy case either")
			}
			if _, ok := f.s.claimDeviceWrite(f.device, time.Minute); held == ok {
				t.Fatalf("claim free after the cascade = %v, want %v", ok, !held)
			}
		})
	}
}

// deviceGone reports whether the fixture device row is gone.
// in: t, fixture. out: true when no row is left.
func deviceGone(t *testing.T, f tdFixture) bool {
	t.Helper()
	return count(t, f, `SELECT count(*) FROM devices WHERE id = $1`, f.device) == 0
}

// certActive reports whether the fixture device's cert still reads active.
// in: t, fixture. out: true when active.
func certActive(t *testing.T, f tdFixture) bool {
	t.Helper()
	got, _, err := f.env.Services.Certificates.RevocationStatus(context.Background(), tdDevID, tdPub, tdSerial)
	if err != nil {
		t.Fatalf("revocation status: %v", err)
	}
	return got == service.EnrollStatusActive
}
