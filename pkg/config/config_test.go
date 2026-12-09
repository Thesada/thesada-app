package config

import (
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// TestValidate_CookieSecretFloor pins the security contract that a weak session
// signing secret aborts startup by default and only proceeds with the explicit
// THESADA_ALLOW_WEAK_SECRET override.
func TestValidate_CookieSecretFloor(t *testing.T) {
	const strong = "0123456789abcdef0123456789abcdef" // 32 bytes
	const weak = "short"

	cases := []struct {
		name     string
		secret   string
		override string
		wantErr  bool
	}{
		{"empty_is_required", "", "", true},
		{"weak_without_override_fails", weak, "", true},
		{"weak_with_override_passes", weak, "1", false},
		{"weak_with_false_override_fails", weak, "0", true},
		{"strong_passes", strong, "", false},
		{"strong_ignores_override", strong, "1", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("THESADA_ALLOW_WEAK_SECRET", tc.override)
			c := &Config{DatabaseURL: "postgres://x", CookieSecret: tc.secret}
			err := c.validate()
			if tc.wantErr && err == nil {
				t.Fatalf("validate() = nil, want error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("validate() = %v, want nil", err)
			}
		})
	}
}

// TestValidate_WeakSecretErrorIsActionable checks the failure names the override
// so an operator hitting it at boot knows the escape hatch without reading code.
func TestValidate_WeakSecretErrorIsActionable(t *testing.T) {
	t.Setenv("THESADA_ALLOW_WEAK_SECRET", "")
	c := &Config{DatabaseURL: "postgres://x", CookieSecret: "short"}
	err := c.validate()
	if err == nil {
		t.Fatal("validate() = nil, want error")
	}
	if !strings.Contains(err.Error(), "THESADA_ALLOW_WEAK_SECRET") {
		t.Errorf("error %q does not name the override env var", err.Error())
	}
}

// TestParseTrustedProxies covers IPs, CIDRs, empty, and loud failure on junk.
func TestParseTrustedProxies(t *testing.T) {
	if got, err := parseNetList("THESADA_TRUSTED_PROXIES", ""); err != nil || got != nil {
		t.Errorf("empty = %v / %v, want nil/nil", got, err)
	}
	got, err := parseNetList("THESADA_TRUSTED_PROXIES", " 10.0.0.0/8 , 192.168.66.10 ")
	if err != nil {
		t.Fatalf("valid list errored: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d nets, want 2", len(got))
	}
	if !got[0].Contains(net.ParseIP("10.1.2.3")) {
		t.Error("CIDR 10.0.0.0/8 should contain 10.1.2.3")
	}
	if !got[1].Contains(net.ParseIP("192.168.66.10")) || got[1].Contains(net.ParseIP("192.168.66.11")) {
		t.Error("bare IP should parse to a single-host net")
	}
	for _, bad := range []string{"garbage", "10.0.0.0/99", "999.1.1.1", ",", "10.0.0.10,", "10.0.0.10,,10.0.0.11"} {
		if _, err := parseNetList("THESADA_TRUSTED_PROXIES", bad); err == nil {
			t.Errorf("parseNetList(%q) = nil error, want failure", bad)
		}
	}
}

// TestEnvBool covers the truthy set used by override flags.
func TestEnvBool(t *testing.T) {
	truthy := []string{"1", "true", "TRUE", "Yes", "on"}
	falsy := []string{"", "0", "false", "no", "off", "maybe"}
	for _, v := range truthy {
		t.Setenv("THESADA_TEST_BOOL", v)
		if !envBool("THESADA_TEST_BOOL") {
			t.Errorf("envBool(%q) = false, want true", v)
		}
	}
	for _, v := range falsy {
		t.Setenv("THESADA_TEST_BOOL", v)
		if envBool("THESADA_TEST_BOOL") {
			t.Errorf("envBool(%q) = true, want false", v)
		}
	}
}

func unsetEnv(t *testing.T, key string) {
	t.Helper()
	prev, had := os.LookupEnv(key)
	if err := os.Unsetenv(key); err != nil {
		t.Fatalf("unset %s: %v", key, err)
	}
	t.Cleanup(func() {
		if had {
			_ = os.Setenv(key, prev)
			return
		}
		_ = os.Unsetenv(key)
	})
}

// TestEnvOrInt pins the silent fallback: a missing or unparseable value
// returns the fallback instead of failing startup.
func TestEnvOrInt(t *testing.T) {
	const key = "THESADA_TEST_INT"
	const fallback = 7
	unsetEnv(t, key)
	if got := envOrInt(key, fallback); got != fallback {
		t.Errorf("unset = %d, want %d", got, fallback)
	}
	t.Setenv(key, "42")
	if got := envOrInt(key, fallback); got != 42 {
		t.Errorf("valid = %d, want 42", got)
	}
	t.Setenv(key, "12x")
	if got := envOrInt(key, fallback); got != fallback {
		t.Errorf("malformed = %d, want fallback %d", got, fallback)
	}
}

// TestEnvOrDuration pins the same fallback, including a bare number with no
// unit, which time.ParseDuration rejects.
func TestEnvOrDuration(t *testing.T) {
	const key = "THESADA_TEST_DURATION"
	fallback := 5 * time.Second
	unsetEnv(t, key)
	if got := envOrDuration(key, fallback); got != fallback {
		t.Errorf("unset = %s, want %s", got, fallback)
	}
	t.Setenv(key, "2m")
	if got := envOrDuration(key, fallback); got != 2*time.Minute {
		t.Errorf("valid = %s, want 2m", got)
	}
	t.Setenv(key, "nope")
	if got := envOrDuration(key, fallback); got != fallback {
		t.Errorf("malformed = %s, want fallback %s", got, fallback)
	}
	t.Setenv(key, "30")
	if got := envOrDuration(key, fallback); got != fallback {
		t.Errorf("bare number = %s, want fallback %s", got, fallback)
	}
}

func TestDeviceBrokerHostIgnoresTheAppURL(t *testing.T) {
	c := &Config{MQTTBrokerURL: "tls://mosquitto:8883", MQTTDeviceHost: "mqtt.example.com"}
	if got := c.DeviceBrokerHost(); got != "mqtt.example.com" {
		t.Fatalf("device host = %q", got)
	}
	if got := c.BrokerHost(); got != "mosquitto" {
		t.Fatalf("app host = %q, the internal URL must stay as it is", got)
	}
	c.MQTTDeviceHost = ""
	if got := c.DeviceBrokerHost(); got != "" {
		t.Fatalf("unset device host = %q, want empty", got)
	}
	c.MQTTDeviceHost = "mqtt.example.com:8884"
	if got := c.DeviceBrokerHost(); got != "" {
		t.Fatalf("a host with a port = %q, want empty", got)
	}
	if got := (*Config)(nil).DeviceBrokerHost(); got != "" {
		t.Fatalf("nil config = %q", got)
	}
}

func TestParseNetListNamesTheVariable(t *testing.T) {
	_, err := parseNetList("THESADA_WEBHOOK_ALLOW_CIDRS", "10.0.0.0/33")
	if err == nil || !strings.Contains(err.Error(), "THESADA_WEBHOOK_ALLOW_CIDRS") {
		t.Fatalf("err = %v, want it to name THESADA_WEBHOOK_ALLOW_CIDRS", err)
	}
}

func TestWebAuthnParties(t *testing.T) {
	cases := []struct {
		name, base, rp, origins string
		wantRP                  string
		wantOrigins             []string
		wantErr                 bool
	}{
		{"defaults from base", "https://thesada.app", "", "", "thesada.app", []string{"https://thesada.app"}, false},
		{"base with port and path", "http://localhost:8080/app", "", "", "localhost", []string{"http://localhost:8080"}, false},
		{"overrides", "https://thesada.app", "example.org", "https://a.example.org, https://b.example.org/", "example.org", []string{"https://a.example.org", "https://b.example.org"}, false},
		{"bad origin", "https://thesada.app", "", "thesada.app", "", nil, true},
		{"origin with path", "https://thesada.app", "", "https://thesada.app/login", "", nil, true},
		{"empty entry", "https://thesada.app", "", "https://a.example.org,,", "", nil, true},
		{"relative base", "thesada.app", "", "", "", nil, true},
		{"rp id is a parent domain", "https://app.thesada.app", "thesada.app", "", "thesada.app", []string{"https://app.thesada.app"}, false},
		{"rp id with a scheme", "https://thesada.app", "https://thesada.app", "", "", nil, true},
		{"rp id with a port", "https://thesada.app", "thesada.app:443", "", "", nil, true},
		{"rp id is another host", "https://thesada.app", "example.org", "", "", nil, true},
		{"rp id is a child of the origin", "https://thesada.app", "app.thesada.app", "", "", nil, true},
		{"rp id only a suffix in text", "https://notthesada.app", "thesada.app", "", "", nil, true},
		{"one origin outside the rp id", "https://thesada.app", "thesada.app", "https://thesada.app,https://evil.test", "", nil, true},
		{"ipv6 base boots with passkeys off", "http://[::1]:8080", "", "", "", []string{"http://[::1]:8080"}, false},
		{"ipv6 rp id set by hand", "http://[::1]:8080", "::1", "", "", nil, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rp, origins, err := webAuthnParties(c.base, c.rp, c.origins)
			if (err != nil) != c.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, c.wantErr)
			}
			if c.wantErr {
				return
			}
			if rp != c.wantRP || strings.Join(origins, " ") != strings.Join(c.wantOrigins, " ") {
				t.Fatalf("got %q %v, want %q %v", rp, origins, c.wantRP, c.wantOrigins)
			}
		})
	}
}

// TestLoad_MQTTURLScheme pins the broker URL to raw TCP or TLS transports.
// A ws:// or wss:// URL would route paho through gorilla/websocket client
// framing (GO-2026-6278), which the govulncheck exclusion relies on never running.
func TestLoad_MQTTURLScheme(t *testing.T) {
	cases := []struct {
		url     string
		wantErr bool
	}{
		{"", false},
		{"tcp://mosquitto:1883", false},
		{"mqtt://mosquitto:1883", false},
		{"tls://mqtt.example.com:8883", false},
		{"ssl://mqtt.example.com:8883", false},
		{"mqtts://mqtt.example.com:8883", false},
		{"TLS://mqtt.example.com:8883", false},
		{"mosquitto:1883", false},
		{"ws://mosquitto:9001", true},
		{"wss://mqtt.example.com:443/mqtt", true},
		{"WSS://mqtt.example.com:443", true},
		{"unix:///run/mosquitto.sock", true},
		{"http://mqtt.example.com", true},
	}
	for _, tc := range cases {
		t.Run(tc.url, func(t *testing.T) {
			t.Setenv("THESADA_DATABASE_URL", "postgres://x")
			t.Setenv("THESADA_COOKIE_SECRET", strings.Repeat("k", minCookieSecretLen))
			t.Setenv("THESADA_MQTT_URL", tc.url)
			_, err := Load()
			if tc.wantErr {
				if err == nil {
					t.Fatalf("Load() = nil, want an error for %q", tc.url)
				}
				if !strings.Contains(err.Error(), "THESADA_MQTT_URL") {
					t.Errorf("error %q does not name THESADA_MQTT_URL", err.Error())
				}
				return
			}
			if err != nil {
				t.Fatalf("Load() = %v, want nil", err)
			}
		})
	}
}

func TestLoad_MigrateURLDefaultsToTheAppURL(t *testing.T) {
	t.Setenv("THESADA_DATABASE_URL", "postgres://app")
	t.Setenv("THESADA_COOKIE_SECRET", strings.Repeat("k", minCookieSecretLen))
	for _, tc := range []struct{ set, want string }{
		{"", "postgres://app"},
		{"postgres://migrate", "postgres://migrate"},
	} {
		t.Setenv("THESADA_DATABASE_URL_MIGRATE", tc.set)
		c, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if c.DatabaseURLMigrate != tc.want {
			t.Errorf("THESADA_DATABASE_URL_MIGRATE=%q: DatabaseURLMigrate = %q, want %q", tc.set, c.DatabaseURLMigrate, tc.want)
		}
	}
}
