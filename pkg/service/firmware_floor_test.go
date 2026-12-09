package service

import "testing"

// Firmware below 1.4.5 does not echo req_id, so it and an unknown version are below the floor.
func TestFirmwareMeetsFloor(t *testing.T) {
	cases := []struct {
		version *string
		want    bool
	}{
		{new("1.4.5"), true},
		{new("v1.4.5"), true},
		{new("1.4.10"), true},
		{new("1.5.0"), true},
		{new("26.11.1"), true},
		{new("26.11.1-dev"), true},
		{new("1.4.4"), false},
		{new("1.3.9"), false},
		{new("v1.4.4"), false},
		{new("0.9.99"), false},
		{nil, false},
		{new(""), false},
		{new("1.4"), false},
		{new("1.4.x"), false},
		{new("1.+4.5"), false},
		{new("unknown"), false},
	}
	for _, tc := range cases {
		if got := FirmwareMeetsFloor(tc.version); got != tc.want {
			name := "<nil>"
			if tc.version != nil {
				name = *tc.version
			}
			t.Errorf("FirmwareMeetsFloor(%q) = %v, want %v", name, got, tc.want)
		}
	}
}
