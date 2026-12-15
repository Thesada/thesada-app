package web

import (
	"strings"
	"testing"
)

// Snapshots never keep the SIM PIN, so the refusal of an empty one says to type
// it again. Other unknown leaves get no SIM hint.
func TestConfigWriteRefusal_EmptySimPinSaysToTypeItAgain(t *testing.T) {
	msg := configWriteRefusal("/config.json", `{"cellular":{"apn":"iot","sim_pin":""}}`, nil)
	if !strings.Contains(msg, "cellular.sim_pin") || !strings.Contains(msg, "SIM PIN") {
		t.Errorf("refusal = %q, want cellular.sim_pin named and the SIM PIN hint", msg)
	}
	if !strings.Contains(msg, "type it in again") {
		t.Errorf("refusal = %q, want it to say the PIN must be typed in again", msg)
	}

	msg = configWriteRefusal("/config.json", `{"lora":{"meshtastic":{"psk":""}}}`, nil)
	if !strings.Contains(msg, "lora.meshtastic.psk") || strings.Contains(msg, "SIM PIN") {
		t.Errorf("psk refusal = %q, want the path named and no SIM PIN hint", msg)
	}
}

// Two networks with one SSID share one stored password, so a write that lists
// an SSID twice, byte for byte as the device compares, is refused.
func TestConfigWriteRefusal_DuplicateSSID(t *testing.T) {
	dup := `{"wifi":{"networks":[{"ssid":"home","password":"a"},{"ssid":"cafe","password":"b"},{"ssid":"home","password":"c"}]}}`
	msg := configWriteRefusal("/config.json", dup, nil)
	if !strings.Contains(msg, `"home"`) || !strings.Contains(msg, "twice") {
		t.Fatalf("duplicate SSID refusal = %q, want the SSID named", msg)
	}
	ok := `{"wifi":{"networks":[{"ssid":"home","password":"a"},{"ssid":"Home","password":"b"}]}}`
	if msg := configWriteRefusal("/config.json", ok, nil); msg != "" {
		t.Fatalf("two SSIDs that differ in case = %q, want no refusal", msg)
	}
}

// A password inside a URL would go out and be stored in plaintext, so a
// write carrying one is refused, a URL without one passes.
func TestConfigWriteRefusal_URLCredentials(t *testing.T) {
	for _, c := range []string{
		`{"ota":{"url":"https://user:hunter2@ota.example.org/fw.bin"}}`,
		`{"webhooks":[{"target":"http://bot:@hook.example.org/x"}]}`,
	} {
		msg := configWriteRefusal("/config.json", c, nil)
		if !strings.Contains(msg, "inside a URL") {
			t.Errorf("%s: refusal = %q, want the URL credential named", c, msg)
		}
	}
	if msg := configWriteRefusal("/config.json", `{"ota":{"url":"https://ota.example.org/fw.bin?a=b@c"}}`, nil); msg != "" {
		t.Errorf("a URL without credentials = %q, want no refusal", msg)
	}
}

// Push config keys sends one config.set per leaf, so the same two refusals
// hold there: an SSID another network already uses, and a URL password.
func TestConfigSetRefusal(t *testing.T) {
	stored := `{"wifi":{"networks":[{"ssid":"home","password":""},{"ssid":"cafe","password":""}]}}`
	for _, c := range []struct {
		payload string
		refused bool
	}{
		{`wifi.networks.1.ssid "home"`, true},
		{`wifi.networks.0.ssid "home"`, false},
		{`wifi.networks.1.ssid "office"`, false},
		{`wifi.networks.1 {"ssid":"home","password":""}`, true},
		{`wifi.networks.0 {"ssid":"home","password":""}`, false},
		{`wifi.networks.1 {"ssid":"office"}`, false},
		{`wifi.networks.1 {"password":""}`, false},
		{`wifi.networks.1 "home"`, false},
		{`wifi.networks [{"ssid":"a"},{"ssid":"a"}]`, true},
		{`wifi.networks [{"ssid":"a"},{"ssid":"b"}]`, false},
		{`ota.url "https://u:p@ota.example.org/fw.bin"`, true},
		{`ota.url https://u:p@ota.example.org/fw.bin`, true},
		{`ota.url "https://ota.example.org/fw.bin"`, false},
		{`mqtt.port 8883`, false},
	} {
		if got := configSetRefusal(c.payload, stored) != ""; got != c.refused {
			t.Errorf("configSetRefusal(%s) refused = %v, want %v", c.payload, got, c.refused)
		}
	}
	if configSetRefusal(`wifi.networks.1.ssid "home"`, "") != "" {
		t.Error("without a stored config there is nothing to compare, the device decides")
	}
}
