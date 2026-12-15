//go:build integration

// Stored config.json rows from before the secret key pattern widened are
// re-blanked in place, current and history, under the device sha.
//
//	go test -tags integration -run TestReblankStoredConfigs ./pkg/service/...
package service_test

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"thesada.app/app/pkg/service"
	"thesada.app/app/pkg/service/servicetest"
)

func TestReblankStoredConfigs(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	ctx := context.Background()
	const tenant = "rbk-a"
	env.SeedTenant(t, tenant)

	// Rows go in through the superuser pool, past the Upsert blanking, as rows stored
	// before the pattern widened did.
	seedCurrent := func(pk uuid.UUID, path, content string) {
		t.Helper()
		if _, err := env.Super.Exec(ctx,
			`INSERT INTO device_files (device_pk, path, content, sha256, source, updated_at)
			 VALUES ($1, $2, $3, 'dev-sha', 'drift', now())`, pk, path, content); err != nil {
			t.Fatalf("seed device_files %s: %v", path, err)
		}
	}
	seedHistory := func(pk uuid.UUID, path, content string) int64 {
		t.Helper()
		var id int64
		if err := env.Super.QueryRow(ctx,
			`INSERT INTO device_file_history (device_pk, path, content, sha256, source, created_at)
			 VALUES ($1, $2, $3, 'old-sha', 'drift', now()) RETURNING id`, pk, path, content).Scan(&id); err != nil {
			t.Fatalf("seed history %s: %v", path, err)
		}
		return id
	}
	current := func(t *testing.T, pk uuid.UUID, path string) (content, sha, source string) {
		t.Helper()
		if err := env.Super.QueryRow(ctx,
			`SELECT content, sha256, source FROM device_files WHERE device_pk = $1 AND path = $2`,
			pk, path).Scan(&content, &sha, &source); err != nil {
			t.Fatalf("read device_files %s: %v", path, err)
		}
		return content, sha, source
	}
	history := func(t *testing.T, id int64) (content, sha string) {
		t.Helper()
		if err := env.Super.QueryRow(ctx,
			`SELECT content, sha256 FROM device_file_history WHERE id = $1`, id).Scan(&content, &sha); err != nil {
			t.Fatalf("read history %d: %v", id, err)
		}
		return content, sha
	}
	historyRows := func(t *testing.T) int {
		t.Helper()
		var n int
		if err := env.Super.QueryRow(ctx, `SELECT count(*) FROM device_file_history`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	const simPin = `{"cellular":{"apn":"iot","sim_pin":"4321"}}`
	const simPinBlank = "{\n  \"cellular\": {\n    \"apn\": \"iot\",\n    \"sim_pin\": \"\"\n  }\n}"
	const rulesLua = `{"sim_pin":"4321"}`
	const pendingBackfill = `{"mqtt":{"password":"mp"},"cellular":{"sim_pin":"1111"}}`
	const clean = `{"cellular":{"apn":"iot","sim_pin":""}}`
	const corrupt = `{"cellular":{"sim_pin":"9999"`

	pinDev := mustUpsert(t, env.Services.Devices, tenant, "rbk-pin", "", "", "", "")
	seedCurrent(pinDev, "config.json", simPin)
	pinHist := seedHistory(pinDev, "config.json", simPin)
	slashHist := seedHistory(pinDev, "/config.json", `{"lora":{"meshtastic":{"psk":"AQ=="}}}`)
	seedCurrent(pinDev, "/scripts/rules.lua", rulesLua)
	luaHist := seedHistory(pinDev, "/scripts/rules.lua", rulesLua)

	bfDev := mustUpsert(t, env.Services.Devices, tenant, "rbk-backfill", "", "", "", "")
	seedCurrent(bfDev, "config.json", pendingBackfill)
	bfHist := seedHistory(bfDev, "config.json", pendingBackfill)

	cleanDev := mustUpsert(t, env.Services.Devices, tenant, "rbk-clean", "", "", "", "")
	seedCurrent(cleanDev, "config.json", clean)
	cleanHist := seedHistory(cleanDev, "config.json", clean)

	badDev := mustUpsert(t, env.Services.Devices, tenant, "rbk-corrupt", "", "", "", "")
	badHist := seedHistory(badDev, "config.json", corrupt)
	afterBadHist := seedHistory(badDev, "config.json", simPin)

	rowsBefore := historyRows(t)
	res, err := service.ReblankStoredConfigs(ctx, env.Services.Devices, env.Services.DeviceFiles)
	if err != nil {
		t.Fatalf("ReblankStoredConfigs: %v", err)
	}

	t.Run("counts_every_outcome", func(t *testing.T) {
		want := service.ReblankResult{Devices: 4, Current: 1, History: 4, PendingBackfill: 1, Unparseable: 1}
		if res != want {
			t.Errorf("result = %+v, want %+v", res, want)
		}
	})

	t.Run("a_current_sim_pin_is_blanked_under_the_device_sha", func(t *testing.T) {
		content, sha, source := current(t, pinDev, "config.json")
		if content != simPinBlank {
			t.Errorf("content = %q, want %q", content, simPinBlank)
		}
		if sha != "dev-sha" || source != "drift" {
			t.Errorf("sha, source = %q, %q, want the stored dev-sha, drift", sha, source)
		}
	})

	t.Run("history_rows_are_blanked_under_their_own_sha", func(t *testing.T) {
		for name, id := range map[string]int64{"sim_pin": pinHist, "after a corrupt row": afterBadHist, "pending backfill device": bfHist} {
			content, sha := history(t, id)
			if content == simPin || content == pendingBackfill || sha != "old-sha" {
				t.Errorf("%s: content %q sha %q, want blanked under old-sha", name, content, sha)
			}
		}
		if content, _ := history(t, slashHist); content == `{"lora":{"meshtastic":{"psk":"AQ=="}}}` {
			t.Errorf("/config.json history kept its psk: %q", content)
		}
		if n := historyRows(t); n != rowsBefore {
			t.Errorf("history rows = %d, want %d, a re-blank appends nothing", n, rowsBefore)
		}
	})

	t.Run("a_current_row_with_a_store_secret_waits_for_backfill", func(t *testing.T) {
		if content, _, _ := current(t, bfDev, "config.json"); content != pendingBackfill {
			t.Errorf("content = %q, want it left for backfill-secrets", content)
		}
	})

	t.Run("clean_configs_and_other_files_stay_byte_identical", func(t *testing.T) {
		if content, _, _ := current(t, cleanDev, "config.json"); content != clean {
			t.Errorf("clean current = %q", content)
		}
		if content, _ := history(t, cleanHist); content != clean {
			t.Errorf("clean history = %q", content)
		}
		if content, _, _ := current(t, pinDev, "/scripts/rules.lua"); content != rulesLua {
			t.Errorf("rules.lua current = %q", content)
		}
		if content, _ := history(t, luaHist); content != rulesLua {
			t.Errorf("rules.lua history = %q", content)
		}
	})

	t.Run("an_unparseable_row_is_left_and_counted", func(t *testing.T) {
		if content, _ := history(t, badHist); content != corrupt {
			t.Errorf("corrupt history = %q, want it left as stored", content)
		}
	})

	t.Run("a_second_run_changes_nothing", func(t *testing.T) {
		again, err := service.ReblankStoredConfigs(ctx, env.Services.Devices, env.Services.DeviceFiles)
		if err != nil {
			t.Fatalf("second run: %v", err)
		}
		want := service.ReblankResult{Devices: 4, PendingBackfill: 1, Unparseable: 1}
		if again != want {
			t.Errorf("second run = %+v, want %+v", again, want)
		}
	})
}

// History rows keep the tenant they were written under, and a reassign moves only the device.
// The sweep still reaches them.
func TestReblankStoredConfigs_HistoryOfAReassignedDevice(t *testing.T) {
	t.Parallel()
	env := servicetest.Start(t)
	ctx := context.Background()
	const from, to = "rbk-from", "rbk-to"
	env.SeedTenant(t, from)
	env.SeedTenant(t, to)
	const simPin = `{"cellular":{"apn":"iot","sim_pin":"4321"}}`

	pk := mustUpsert(t, env.Services.Devices, from, "rbk-moved", "", "", "", "")
	if _, err := env.Super.Exec(ctx,
		`INSERT INTO device_files (device_pk, path, content, sha256, source, updated_at)
		 VALUES ($1, 'config.json', $2, 'dev-sha', 'drift', now())`, pk, simPin); err != nil {
		t.Fatalf("seed device_files: %v", err)
	}
	var histID int64
	if err := env.Super.QueryRow(ctx,
		`INSERT INTO device_file_history (device_pk, path, content, sha256, source, created_at)
		 VALUES ($1, 'config.json', $2, 'old-sha', 'drift', now()) RETURNING id`, pk, simPin).Scan(&histID); err != nil {
		t.Fatalf("seed history: %v", err)
	}
	if err := env.Services.Devices.Reassign(ctx, pk, to); err != nil {
		t.Fatalf("Reassign: %v", err)
	}

	res, err := service.ReblankStoredConfigs(ctx, env.Services.Devices, env.Services.DeviceFiles)
	if err != nil {
		t.Fatalf("ReblankStoredConfigs: %v", err)
	}
	if want := (service.ReblankResult{Devices: 1, Current: 1, History: 1}); res != want {
		t.Errorf("result = %+v, want %+v", res, want)
	}
	var content, sha, rowTenant string
	if err := env.Super.QueryRow(ctx,
		`SELECT content, sha256, tenant_id FROM device_file_history WHERE id = $1`, histID).Scan(&content, &sha, &rowTenant); err != nil {
		t.Fatalf("read history: %v", err)
	}
	if content == simPin || sha != "old-sha" {
		t.Errorf("history content %q sha %q, want blanked under old-sha", content, sha)
	}
	if rowTenant != from {
		t.Errorf("history tenant = %q, want %q, the sweep changes content only", rowTenant, from)
	}
}
