-- 0050_second_factor_hygiene: indexes for the challenge prune and the user FK, drop an unused grant.
-- WHY: expired passkey ceremonies and second-factor challenges are pruned by expires_at,
-- and a user delete cascades into both tables by user_id. thesada_app never updates
-- user_passkeys, the counter update runs as thesada_app_admin. No data step.
-- Rollback: DROP INDEX passkey_ceremonies_user_idx, passkey_ceremonies_expires_idx,
-- totp_challenges_user_idx, totp_challenges_expires_idx; GRANT UPDATE ON user_passkeys TO thesada_app;

SET LOCAL lock_timeout = '5s';

CREATE INDEX IF NOT EXISTS passkey_ceremonies_user_idx ON passkey_ceremonies (user_id);
CREATE INDEX IF NOT EXISTS passkey_ceremonies_expires_idx ON passkey_ceremonies (expires_at);
CREATE INDEX IF NOT EXISTS totp_challenges_user_idx ON totp_challenges (user_id);
CREATE INDEX IF NOT EXISTS totp_challenges_expires_idx ON totp_challenges (expires_at);

REVOKE UPDATE ON user_passkeys FROM thesada_app;
