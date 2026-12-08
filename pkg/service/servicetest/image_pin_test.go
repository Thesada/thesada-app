//go:build integration

package servicetest

import (
	"os"
	"regexp"
	"testing"
)

// The harness runs the TimescaleDB image the self-host compose pins, which
// tracks production, so tests exercise the engine that ships.
func TestImageMatchesTheComposePin(t *testing.T) {
	raw, err := os.ReadFile("../../../deploy/docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^\s*image:\s*(timescale/timescaledb:\S+?)(@sha256:\S+)?\s*$`).FindSubmatch(raw)
	if m == nil {
		t.Fatal("docker-compose.yml has no timescaledb image")
	}
	if string(m[1]) != Image {
		t.Fatalf("harness Image = %s, compose pins %s", Image, m[1])
	}
}
