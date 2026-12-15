// Device deletion, DB-only path. Cert revoke, dynsec teardown and the
// retained MQTT clear run in the web handler.
package service

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"thesada.app/app/pkg/db"
)

// DeleteByID deletes a device under WithTenant (RLS), every FK to devices(id) cascades.
// in: ctx, tenant_id, device pk. out: error, ErrNoTenant, ErrDeviceNotInTenant if no row.
func (s *DeviceService) DeleteByID(ctx context.Context, tenantID string, id uuid.UUID) error {
	return db.WithTenant(ctx, s.pools.App, tenantID, func(tx pgx.Tx) error {
		// Tombstone first: the DELETE cascades device_certificates away.
		if err := tombstoneCertSerials(ctx, tx, id); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM devices WHERE id = $1`, id)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrDeviceNotInTenant
		}
		return err
	})
}

// ErrDeviceNotInTenant means a device write under a tenant matched no row:
// the device moved to another tenant or is gone.
var ErrDeviceNotInTenant = errors.New("device: no such device in this tenant")

// tombstoneCertSerials keeps identity-bound serials so a deleted device still answers revoked.
// in: ctx, tx, device pk. out: error. A null pubkey is skipped, no key can prove ownership.
func tombstoneCertSerials(ctx context.Context, tx pgx.Tx, devicePk uuid.UUID) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO device_cert_serial_tombstones (serial_hex, device_id, pubkey_hex)
		SELECT c.serial_hex, d.device_id, c.pubkey_hex
		  FROM device_certificates c
		  JOIN devices d ON d.id = c.device_pk
		 WHERE c.device_pk = $1
		   AND c.pubkey_hex IS NOT NULL
		ON CONFLICT (serial_hex) DO NOTHING`, devicePk)
	return err
}
