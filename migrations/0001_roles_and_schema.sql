-- =============================================================================
-- MIGRATION 0001: Least-Privilege Database Roles & Schema Hardening
-- =============================================================================
-- Note: In production, cp_migrator / cp_app / cp_scanner / cp_system passwords
-- are provisioned via init-secrets / external DB admin before running migrations.
-- Roles are strictly NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOBYPASSRLS.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_migrator') THEN
        CREATE ROLE cp_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
    ELSE
        ALTER ROLE cp_migrator NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_app') THEN
        CREATE ROLE cp_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
    ELSE
        ALTER ROLE cp_app NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_scanner') THEN
        CREATE ROLE cp_scanner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
    ELSE
        ALTER ROLE cp_scanner NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cp_system') THEN
        CREATE ROLE cp_system LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
    ELSE
        ALTER ROLE cp_system NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;

REVOKE ALL ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO cp_migrator;
GRANT ALL ON SCHEMA public TO cp_migrator;
GRANT USAGE ON SCHEMA public TO cp_app, cp_scanner, cp_system;

-- All DDL objects below are owned strictly by cp_migrator (never cp_app).
SET ROLE cp_migrator;
