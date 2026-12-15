// Package config loads runtime configuration from environment variables.
// No config library, just os.Getenv with sensible defaults.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is the full runtime configuration for thesada-app.
// All fields are populated from environment variables in Load.
type Config struct {
	HTTPAddr    string
	DatabaseURL string

	// DatabaseURLAdmin (BYPASSRLS) defaults to DatabaseURL so a single-role
	// deployment still works.
	DatabaseURLAdmin string

	// DatabaseURLMigrate is the schema owner `migrate` runs as. Defaults to
	// DatabaseURL so a single-role deployment still works.
	DatabaseURLMigrate string

	MQTTBrokerURL string // e.g. tls://mqtt.thesada.app:8883
	MQTTUsername  string
	// Shared credential a device falls back to when it has no client cert.
	// Named here so the recovery path can ask the broker whether it is
	// currently connectable before relying on it.
	MQTTDeviceFallbackUser string
	MQTTPassword           string
	MQTTClientID           string
	MQTTTopicRoot          string // default "thesada"

	// MQTTDeviceMTLSPort is the listener a provisioned device connects to with
	// its own client certificate. Distinct from the port this app uses: the
	// app authenticates with a password, devices with mTLS.
	MQTTDeviceMTLSPort int

	// MQTTDeviceHost is the broker hostname handed to a device at enrollment.
	// It is not MQTTBrokerURL: that URL is how this process reaches the broker,
	// which on a compose network is an internal name the device cannot resolve.
	MQTTDeviceHost string

	// ClaimHashKey keys the HMAC stored for a new enrollment's claim token.
	// Empty keeps the legacy unsalted SHA-256. Verification accepts either.
	ClaimHashKey string

	SMTPHost     string
	SMTPPort     string
	SMTPUsername string
	SMTPPassword string
	SMTPFrom     string

	TelegramBotToken string

	BaseURL string // public base URL for magic links, e.g. https://app.example.com

	// WebAuthnRPID is the passkey relying party (a host, no scheme or port) and
	// WebAuthnOrigins the browser origins allowed to answer a ceremony. Both default from BaseURL.
	WebAuthnRPID    string
	WebAuthnOrigins []string
	CookieSecret    string // signs session cookies, must be >= 32 bytes
	AdminEmail      string // if set, bootstraps this user as admin on startup

	// TrustedProxies are peer networks whose X-Forwarded-For is honoured for
	// client-IP resolution (logging, per-IP rate limit). Empty = use RemoteAddr.
	TrustedProxies []*net.IPNet

	// WebhookAllowNets lets webhooks reach these private networks (a home
	// Home Assistant, say). Private and CGNAT ranges are refused otherwise.
	WebhookAllowNets []*net.IPNet

	ConfigSnapshotRetention int    // max snapshots per device+path, default 100
	CADir                   string // directory for CA keypair, default /etc/thesada-app/ca

	// CAKeyPassphrase encrypts the on-disk CA key (AES-256-GCM/scrypt envelope).
	// Empty = plaintext PEM + startup warning. Source from systemd Credential or sealed env.
	CAKeyPassphrase string

	// DeviceConfigKEK is the base64 32-byte root key that wraps per-tenant DEKs
	// for device-config secrets (pkg/secrets). Empty = the secrets feature is
	// off (devices keep plaintext config). Generate with `openssl rand -base64 32`
	// and source from a systemd Credential or sealed env, like CAKeyPassphrase.
	DeviceConfigKEK string

	// DeviceConfigNewKEK is the incoming root KEK for a rotation. Only the
	// `rotate-kek` one-shot reads it: it re-wraps every tenant DEK from
	// DeviceConfigKEK (old, still the live key) under this new key. Empty on a
	// normal boot; not validated (see the omission from validate()).
	//
	// Named "...NewKEK" not "...KEKNew" on purpose: the /admin/debug redactor
	// masks by trailing token, so a secret config field must END in a matched
	// token (here "KEK") or it prints in cleartext.
	DeviceConfigNewKEK string

	// CLIRequestTimeout bounds the MQTT CLI response goroutine; generous to cover
	// SIM7080 cellular backoff (up to 40 s) plus broker RTT. Default 120s.
	CLIRequestTimeout time.Duration

	// AlertMaxAttempts is the dispatch budget per alert before it is
	// dead-lettered (delivery_status='dead'). Default 5.
	AlertMaxAttempts int

	// AlertRetryBase is the first retry delay; each further attempt doubles it
	// (base, 2x, 4x, ...). Default 1m, so a 5-attempt budget spans ~15m.
	AlertRetryBase time.Duration

	// AlertRedispatchInterval is the sweep cadence for pending-and-due alerts
	// (startup redispatch runs one sweep immediately). Default 1m.
	AlertRedispatchInterval time.Duration

	// DeviceClaimMaxPerHour caps self-service device claims per user per hour.
	// The claim spec sets 5. Tunable because a fleet rollout claims in batches and
	// an operator should not need a rebuild to raise it for an afternoon.
	DeviceClaimMaxPerHour int

	// Abuse caps, not a plan. Zero turns that one cap off.
	QuotaUsers        int
	QuotaDevices      int
	QuotaEventsPerDay int
	// QuotaTrendRules caps stored trend rules per tenant, each one is work on every matching reading.
	QuotaTrendRules int

	// EnrollmentPruneInterval is the sweep cadence for stale unclaimed
	// enrollment rows (one sweep runs immediately at startup). Default 1h.
	EnrollmentPruneInterval time.Duration
}

// Load reads all THESADA_* environment variables into a Config.
// in: none (reads os.Environ). out: *Config or error if a required var is missing.
func Load() (*Config, error) {
	c := &Config{
		HTTPAddr:                envOr("THESADA_HTTP_ADDR", ":8080"),
		DatabaseURL:             os.Getenv("THESADA_DATABASE_URL"),
		DatabaseURLAdmin:        envOr("THESADA_DATABASE_URL_ADMIN", os.Getenv("THESADA_DATABASE_URL")),
		DatabaseURLMigrate:      envOr("THESADA_DATABASE_URL_MIGRATE", os.Getenv("THESADA_DATABASE_URL")),
		MQTTBrokerURL:           os.Getenv("THESADA_MQTT_URL"),
		MQTTUsername:            os.Getenv("THESADA_MQTT_USER"),
		MQTTDeviceFallbackUser:  envOr("THESADA_MQTT_DEVICE_FALLBACK_USER", "mqtt"),
		MQTTPassword:            os.Getenv("THESADA_MQTT_PASS"),
		MQTTClientID:            envOr("THESADA_MQTT_CLIENT_ID", "thesada-app"),
		MQTTTopicRoot:           envOr("THESADA_MQTT_TOPIC_ROOT", "thesada"),
		MQTTDeviceMTLSPort:      envOrInt("THESADA_MQTT_DEVICE_MTLS_PORT", 8884),
		MQTTDeviceHost:          os.Getenv("THESADA_MQTT_DEVICE_HOST"),
		ClaimHashKey:            os.Getenv("THESADA_CLAIM_HASH_KEY"),
		SMTPHost:                os.Getenv("THESADA_SMTP_HOST"),
		SMTPPort:                envOr("THESADA_SMTP_PORT", "587"),
		SMTPUsername:            os.Getenv("THESADA_SMTP_USER"),
		SMTPPassword:            os.Getenv("THESADA_SMTP_PASS"),
		SMTPFrom:                os.Getenv("THESADA_SMTP_FROM"),
		TelegramBotToken:        os.Getenv("THESADA_TELEGRAM_BOT_TOKEN"),
		BaseURL:                 envOr("THESADA_BASE_URL", "http://localhost:8080"),
		CookieSecret:            os.Getenv("THESADA_COOKIE_SECRET"),
		AdminEmail:              os.Getenv("THESADA_ADMIN_EMAIL"),
		ConfigSnapshotRetention: envOrInt("THESADA_CONFIG_SNAPSHOT_RETENTION", 100),
		CADir:                   envOr("THESADA_CA_DIR", "/opt/thesada-app/ca"),
		CAKeyPassphrase:         os.Getenv("THESADA_CA_KEY_PASSPHRASE"),
		DeviceConfigKEK:         os.Getenv("THESADA_DEVICE_CONFIG_KEK"),
		DeviceConfigNewKEK:      os.Getenv("THESADA_DEVICE_CONFIG_KEK_NEW"),
		CLIRequestTimeout:       envOrDuration("THESADA_CLI_REQUEST_TIMEOUT", 120*time.Second),
		AlertMaxAttempts:        envOrInt("THESADA_ALERT_MAX_ATTEMPTS", 5),
		AlertRetryBase:          envOrDuration("THESADA_ALERT_RETRY_BASE", time.Minute),
		AlertRedispatchInterval: envOrDuration("THESADA_ALERT_REDISPATCH_INTERVAL", time.Minute),
		DeviceClaimMaxPerHour:   envOrInt("THESADA_DEVICE_CLAIM_MAX_PER_HOUR", 5),
		QuotaUsers:              envOrInt("THESADA_QUOTA_USERS", 25),
		QuotaDevices:            envOrInt("THESADA_QUOTA_DEVICES", 50),
		QuotaEventsPerDay:       envOrInt("THESADA_QUOTA_EVENTS_PER_DAY", 10000),
		QuotaTrendRules:         envOrInt("THESADA_QUOTA_TREND_RULES", 50),
		EnrollmentPruneInterval: envOrDuration("THESADA_ENROLLMENT_PRUNE_INTERVAL", time.Hour),
	}
	tp, err := parseNetList("THESADA_TRUSTED_PROXIES", os.Getenv("THESADA_TRUSTED_PROXIES"))
	if err != nil {
		return nil, err
	}
	c.TrustedProxies = tp
	wa, err := parseNetList("THESADA_WEBHOOK_ALLOW_CIDRS", os.Getenv("THESADA_WEBHOOK_ALLOW_CIDRS"))
	if err != nil {
		return nil, err
	}
	c.WebhookAllowNets = wa
	rpID, origins, err := webAuthnParties(c.BaseURL, os.Getenv("THESADA_WEBAUTHN_RP_ID"), os.Getenv("THESADA_WEBAUTHN_ORIGINS"))
	if err != nil {
		return nil, err
	}
	c.WebAuthnRPID, c.WebAuthnOrigins = rpID, origins
	if err := c.validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// parseNetList parses a comma-separated list of IPs and CIDRs into networks;
// a bare IP becomes a single-host net. Loud failure on a bad entry, naming
// the env var. in: env var name, value. out: networks (nil when empty), error.
func parseNetList(name, s string) ([]*net.IPNet, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	var nets []*net.IPNet
	for i, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("%s: empty entry at position %d", name, i+1)
		}
		if strings.Contains(part, "/") {
			_, n, err := net.ParseCIDR(part)
			if err != nil {
				return nil, fmt.Errorf("%s: invalid CIDR %q: %w", name, part, err)
			}
			nets = append(nets, n)
			continue
		}
		ip := net.ParseIP(part)
		if ip == nil {
			return nil, fmt.Errorf("%s: invalid IP %q", name, part)
		}
		bits := 32
		if ip.To4() == nil {
			bits = 128
		}
		nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
	}
	return nets, nil
}

// validate checks that all required fields are populated.
// in: receiver. out: error describing the first missing field, or nil.
func (c *Config) validate() error {
	if c.DatabaseURL == "" {
		return errors.New("THESADA_DATABASE_URL is required")
	}
	if c.CookieSecret == "" {
		return errors.New("THESADA_COOKIE_SECRET is required")
	}
	if l := len(c.CookieSecret); l < minCookieSecretLen {
		// Safe by default: abort unless an operator explicitly opts a known-weak
		// secret back in (e.g. to boot an old deployment while rotating).
		if !envBool("THESADA_ALLOW_WEAK_SECRET") {
			return fmt.Errorf("THESADA_COOKIE_SECRET is %d bytes, want >= %d; rotate it or set THESADA_ALLOW_WEAK_SECRET=1 to override", l, minCookieSecretLen)
		}
		slog.Warn("config.weak_cookie_secret", "len", l, "want_min", minCookieSecretLen, "override", "THESADA_ALLOW_WEAK_SECRET")
	}
	return validateMQTTScheme(c.MQTTBrokerURL)
}

// mqttSchemes are the paho schemes that dial raw TCP or TLS. ws and wss are
// refused: they run gorilla/websocket client framing (GO-2026-6278, withdrawn).
var mqttSchemes = map[string]bool{"tcp": true, "mqtt": true, "tls": true, "ssl": true, "mqtts": true}

// validateMQTTScheme refuses a broker URL whose scheme is not raw TCP or TLS.
// in: THESADA_MQTT_URL value. out: nil when empty, scheme-less (paho reads tcp) or allowed.
func validateMQTTScheme(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" || !strings.Contains(raw, "://") {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("THESADA_MQTT_URL: %w", err)
	}
	if !mqttSchemes[u.Scheme] {
		return fmt.Errorf("THESADA_MQTT_URL scheme %q is not supported, use tcp://, mqtt://, tls://, ssl:// or mqtts://", u.Scheme)
	}
	return nil
}

// minCookieSecretLen is the minimum byte length for the session signing secret;
// shorter aborts startup unless THESADA_ALLOW_WEAK_SECRET is set.
const minCookieSecretLen = 32

// envOr returns the env var if set and non-empty, otherwise the fallback.
// in: env key, fallback string. out: resolved string.
func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// envBool reports whether the env var is set truthy (1/true/yes/on, case-insensitive).
func envBool(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// envOrInt returns the env var parsed as int, or the fallback on missing/bad value.
// in: env key, fallback int. out: resolved int.
func envOrInt(key string, fallback int) int {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

// envOrDuration returns the env var parsed as a Go duration string
// (e.g. "120s", "2m"), or the fallback on missing/bad value.
// in: env key, fallback duration. out: resolved duration.
func envOrDuration(key string, fallback time.Duration) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return fallback
	}
	return d
}

// BrokerHost extracts the bare hostname from MQTTBrokerURL, which is written
// as a URL ("tls://mqtt.example.com:8883") because the app's own client needs
// the scheme and port. A device is told the host separately: it connects to
// the mTLS listener on a different port, so reusing the app's URL verbatim
// would point it at the password listener.
// in: receiver. out: hostname, or "" when the URL is unset or unparseable.
func (c *Config) BrokerHost() string {
	raw := strings.TrimSpace(c.MQTTBrokerURL)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "tls://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if h := u.Hostname(); h != "" {
		return h
	}
	return ""
}

// deviceHostUsable is the hostname shape a device can store. A single label is
// allowed: the caller decides whether that name resolves, this only refuses
// characters that are not a DNS label.
// in: host. out: true when it can be handed to a device.
func deviceHostUsable(host string) bool {
	if host == "" || len(host) >= 96 {
		return false
	}
	if host[0] == '.' || host[0] == '-' {
		return false
	}
	for _, c := range host {
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// DeviceBrokerHost is the hostname a device is told to dial. Empty when unset
// or not a hostname, and never derived from MQTTBrokerURL.
// in: receiver. out: hostname, or "".
func (c *Config) DeviceBrokerHost() string {
	if c == nil {
		return ""
	}
	h := strings.TrimSpace(c.MQTTDeviceHost)
	if !deviceHostUsable(h) {
		return ""
	}
	return h
}

// webAuthnParties resolves the passkey RP ID and allowed origins. Unset values
// come from the base URL, so one public host needs no extra config. Every
// origin's host must equal the RP ID or end in "." plus the RP ID. An IPv6 base
// host with no RP ID set gives an empty RP ID, so passkeys stay off and the boot goes on.
// in: base URL, RP ID override, comma-separated origins override. out: RP ID, origins, error.
func webAuthnParties(baseURL, rpID, origins string) (string, []string, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", nil, fmt.Errorf("THESADA_BASE_URL: %q is not an absolute URL", baseURL)
	}
	rpID = strings.TrimSpace(rpID)
	set := rpID != ""
	if !set {
		rpID = u.Hostname()
	}
	var list []string
	for i, o := range strings.Split(origins, ",") {
		o = strings.TrimSpace(o)
		if o == "" {
			if strings.TrimSpace(origins) != "" {
				return "", nil, fmt.Errorf("THESADA_WEBAUTHN_ORIGINS: empty entry at position %d", i+1)
			}
			continue
		}
		ou, err := url.Parse(o)
		if err != nil || ou.Scheme == "" || ou.Host == "" || (ou.Path != "" && ou.Path != "/") {
			return "", nil, fmt.Errorf("THESADA_WEBAUTHN_ORIGINS: %q is not an origin", o)
		}
		list = append(list, ou.Scheme+"://"+ou.Host)
	}
	if len(list) == 0 {
		list = []string{u.Scheme + "://" + u.Host}
	}
	// A browser refuses every ceremony for an RP ID that is not the origin's
	// host or a parent domain of it, so such a config stops the boot here.
	rpID = strings.ToLower(rpID)
	if !set && strings.Contains(rpID, ":") {
		slog.Warn("config.webauthn_ip_host", "base_url", baseURL,
			"hint", "passkeys stay off on an IPv6 host, set THESADA_WEBAUTHN_RP_ID to a host name to use them")
		return "", list, nil
	}
	if strings.ContainsAny(rpID, "/:") {
		return "", nil, fmt.Errorf("THESADA_WEBAUTHN_RP_ID: %q must be a bare host name, no scheme or port", rpID)
	}
	for _, o := range list {
		ou, _ := url.Parse(o)
		if h := strings.ToLower(ou.Hostname()); h != rpID && !strings.HasSuffix(h, "."+rpID) {
			return "", nil, fmt.Errorf("THESADA_WEBAUTHN_RP_ID: %q is not the host of origin %q or a parent domain of it", rpID, o)
		}
	}
	return rpID, list, nil
}
