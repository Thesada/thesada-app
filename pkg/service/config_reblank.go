// config_reblank.go - re-blanks stored config.json rows, current and history,
// with the current secret key pattern. Rows stored before the pattern widened
// (pass, pwd, psk, seed, sim_pin) keep such values in clear until this runs.
// Only the content column changes: sha, source and timestamps stay.
package service

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"thesada.app/app/pkg/db"
)

// ReblankResult is the summary of a reblank-configs sweep.
type ReblankResult struct {
	Devices         int // devices scanned
	Current         int // device_files rows re-blanked
	History         int // device_file_history rows re-blanked
	PendingBackfill int // device_files rows left, they hold a secret backfill-secrets still moves
	Unparseable     int // rows left, object-shaped content that does not parse
}

// ReblankStoredConfigs re-blanks every device's stored config.json rows, one tenant tx per
// device. Idempotent, and needs no KEK. in: ctx, device and device-files services. out: summary, error.
func ReblankStoredConfigs(ctx context.Context, devices *DeviceService, files *DeviceFilesService) (ReblankResult, error) {
	var res ReblankResult
	all, err := devices.ListAllForAdmin(ctx)
	if err != nil {
		return res, fmt.Errorf("reblank-configs: list devices: %w", err)
	}
	for _, d := range all {
		r, err := files.reblankDevice(ctx, d)
		if err != nil {
			return res, fmt.Errorf("reblank-configs: %s/%s: %w", d.TenantID, d.DeviceID, err)
		}
		res.Devices++
		res.Current += r.Current
		res.History += r.History
		res.PendingBackfill += r.PendingBackfill
		res.Unparseable += r.Unparseable
	}
	return res, nil
}

// storedConfig is one stored config.json row. id is set for a history row only.
type storedConfig struct {
	history bool
	id      int64
	path    string
	content string
}

// reblankDevice re-blanks one device's config.json rows. A row that changed since the read is
// left, as every write blanks it already. in: ctx, device. out: counts for this device, error.
//
// Cross-tenant BY DESIGN: history keeps the tenant it was written under and Reassign moves
// only the device, so a tenant tx would miss a moved device's older rows. Reads go by device_pk.
func (s *DeviceFilesService) reblankDevice(ctx context.Context, d Device) (ReblankResult, error) {
	var res ReblankResult
	err := db.WithAdminAudit(ctx, s.pools.Admin, "config.reblank", func(tx pgx.Tx) error {
		rows, err := storedConfigs(ctx, tx, d.ID)
		if err != nil {
			return err
		}
		for _, r := range rows {
			blanked, changed, err := blankConfigSecrets(r.content)
			switch {
			case err != nil:
				res.Unparseable++
				slog.Warn("config.reblank.unparseable", "tenant", d.TenantID, "device", d.DeviceID,
					"path", r.path, "history", r.history, "history_id", r.id)
				continue
			case !changed:
				continue
			case !r.history && len(extractConfigSecrets(r.content)) > 0:
				// Blanking would drop the app's only copy of a value backfill-secrets moves to the store.
				res.PendingBackfill++
				slog.Warn("config.reblank.pending_backfill", "tenant", d.TenantID, "device", d.DeviceID, "path", r.path)
				continue
			}
			n, err := rewriteStoredConfig(ctx, tx, d.ID, r, blanked)
			if err != nil {
				return fmt.Errorf("rewrite %s: %w", r.path, err)
			}
			if r.history {
				res.History += n
			} else {
				res.Current += n
			}
		}
		return nil
	})
	return res, err
}

// storedConfigs reads a device's config.json rows, the current one first, then history by id.
// in: ctx, admin tx, device pk. out: rows, error.
func storedConfigs(ctx context.Context, tx pgx.Tx, devicePk uuid.UUID) ([]storedConfig, error) {
	// strpos narrows to paths that hold the config.json element, IsConfigJSON decides.
	rows, err := tx.Query(ctx,
		`SELECT false, 0::bigint, path, content FROM device_files
		  WHERE device_pk = $1 AND strpos(path, 'config.json') > 0
		 UNION ALL
		 SELECT true, id, path, content FROM device_file_history
		  WHERE device_pk = $1 AND strpos(path, 'config.json') > 0
		 ORDER BY 1, 2`, devicePk)
	if err != nil {
		return nil, fmt.Errorf("read stored configs: %w", err)
	}
	defer rows.Close()
	var out []storedConfig
	for rows.Next() {
		var r storedConfig
		if err := rows.Scan(&r.history, &r.id, &r.path, &r.content); err != nil {
			return nil, fmt.Errorf("scan stored config: %w", err)
		}
		if IsConfigJSON(r.path) {
			out = append(out, r)
		}
	}
	return out, rows.Err()
}

// rewriteStoredConfig swaps r's content for blanked when the row still holds what was read.
// in: ctx, admin tx, device pk, row, blanked content. out: rows changed (0 or 1), error.
func rewriteStoredConfig(ctx context.Context, tx pgx.Tx, devicePk uuid.UUID, r storedConfig, blanked string) (int, error) {
	if r.history {
		tag, err := tx.Exec(ctx,
			`UPDATE device_file_history SET content = $3 WHERE id = $1 AND content = $2`,
			r.id, r.content, blanked)
		return int(tag.RowsAffected()), err
	}
	tag, err := tx.Exec(ctx,
		`UPDATE device_files SET content = $4 WHERE device_pk = $1 AND path = $2 AND content = $3`,
		devicePk, r.path, r.content, blanked)
	return int(tag.RowsAffected()), err
}
