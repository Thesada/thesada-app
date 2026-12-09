-- 0052_app_grant_intent: thesada_app gets back the narrower grants of the migrations before 0051.
-- WHY: 0051 granted full DML on every table and as default privileges. Tables an
-- earlier GRANT gave less (0028, 0029, 0031, 0032, 0038, 0042) got the full set.
-- Needs: 0051 applied, run as the migrate role. No data step.
-- Rollback: GRANT SELECT, INSERT, UPDATE, DELETE on the tables below and UPDATE on the
-- sequences TO thesada_app, restore the default privileges of 0051, delete this row
-- from schema_migrations.

SET LOCAL lock_timeout = '5s';

DO $$
BEGIN
    IF current_user = 'thesada_app'
       AND (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) THEN
        RAISE NOTICE '0052 skipped: thesada_app is a superuser, the single-role shape';
        RETURN;
    END IF;

    REVOKE ALL ON device_enrollments FROM thesada_app;
    REVOKE ALL ON device_cert_serial_tombstones FROM thesada_app;
    GRANT INSERT ON device_cert_serial_tombstones TO thesada_app;
    -- The device delete's ON CONFLICT (serial_hex) reads its arbiter column.
    GRANT SELECT (serial_hex) ON device_cert_serial_tombstones TO thesada_app;
    REVOKE UPDATE, DELETE ON device_rule_workspace_history FROM thesada_app;
    REVOKE UPDATE, DELETE ON alert_webhook_deliveries FROM thesada_app;
    REVOKE UPDATE ON totp_challenges FROM thesada_app;
    REVOKE UPDATE ON passkey_ceremonies FROM thesada_app;
    REVOKE UPDATE ON SEQUENCE device_config_secrets_id_seq FROM thesada_app;
    REVOKE UPDATE ON SEQUENCE device_rule_workspace_history_id_seq FROM thesada_app;
    REVOKE UPDATE ON SEQUENCE user_passkeys_id_seq FROM thesada_app;

    -- A new table grants thesada_app its table and sequence privileges itself.
    ALTER DEFAULT PRIVILEGES IN SCHEMA public
        REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLES FROM thesada_app;
    ALTER DEFAULT PRIVILEGES IN SCHEMA public
        REVOKE USAGE, SELECT, UPDATE ON SEQUENCES FROM thesada_app;
END $$;
