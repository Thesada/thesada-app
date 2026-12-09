package web

import (
	"testing"

	"thesada.app/app/pkg/service"
)

// The state_change log names "off" as the start when there was nothing to clear.
func TestSecondFactorFrom(t *testing.T) {
	for _, c := range []struct {
		cleared service.ClearedFactors
		want    string
	}{
		{service.ClearedFactors{}, "off"},
		{service.ClearedFactors{TOTP: true}, "enrolled"},
		{service.ClearedFactors{Passkeys: 2}, "enrolled"},
		{service.ClearedFactors{TOTP: true, Passkeys: 1}, "enrolled"},
	} {
		if got := secondFactorFrom(c.cleared); got != c.want {
			t.Errorf("secondFactorFrom(%+v) = %q, want %q", c.cleared, got, c.want)
		}
	}
}
