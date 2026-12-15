-- 0051_migrate_role: the migrate role owns the schema, thesada_app keeps DML grants only.
-- WHY: as table owner and a member of thesada_app_admin, thesada_app kept every
-- privilege a migration revoked from it (0026, 0050). No data step.
-- Needs: the migrate role split (docs/runbook.md, Migrations), run as that role.
-- Rollback: the full block in docs/runbook.md, Back past 0051. It also resets the
-- database and schema owners and deletes this row from schema_migrations.

SET LOCAL lock_timeout = '5s';

DO $$
DECLARE
    rel record;
BEGIN
    IF current_user = 'thesada_app' THEN
        IF (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) THEN
            RAISE NOTICE '0051 skipped: thesada_app is a superuser, the single-role shape';
            RETURN;
        END IF;
        RAISE EXCEPTION '0051 runs as the migrate role, not thesada_app (docs/runbook.md, Migrations)';
    END IF;
    IF pg_has_role('thesada_app', 'thesada_app_admin', 'MEMBER') THEN
        RAISE EXCEPTION '0051 needs REVOKE thesada_app_admin FROM thesada_app first (docs/runbook.md, Migrations)';
    END IF;

    EXECUTE format('REASSIGN OWNED BY thesada_app TO %I', current_user);

    FOR rel IN
        SELECT c.oid::regclass AS name, c.relkind
          FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'S')
           AND c.relowner = current_user::regrole AND c.relname <> 'schema_migrations'
    LOOP
        IF rel.relkind = 'S' THEN
            EXECUTE format('GRANT USAGE, SELECT, UPDATE ON SEQUENCE %s TO thesada_app, thesada_app_admin', rel.name);
        ELSE
            EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE %s TO thesada_app, thesada_app_admin', rel.name);
        END IF;
    END LOOP;

    EXECUTE 'ALTER DEFAULT PRIVILEGES IN SCHEMA public
             GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO thesada_app, thesada_app_admin';
    EXECUTE 'ALTER DEFAULT PRIVILEGES IN SCHEMA public
             GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO thesada_app, thesada_app_admin';

    -- Every earlier REVOKE, restated over the grants above.
    REVOKE ALL ON admin_audit                FROM thesada_app, thesada_app_admin;
    REVOKE ALL ON SEQUENCE admin_audit_id_seq FROM thesada_app, thesada_app_admin;
    GRANT SELECT, INSERT ON admin_audit TO thesada_app_admin;
    GRANT USAGE, SELECT ON SEQUENCE admin_audit_id_seq TO thesada_app_admin;
    REVOKE UPDATE ON user_passkeys FROM thesada_app;
END $$;
