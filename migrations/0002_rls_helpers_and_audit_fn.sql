-- Ensure DDL ownership by cp_migrator within transaction
SET LOCAL ROLE cp_migrator;

-- =============================================================================
-- MIGRATION 0002: RLS Session Context Helpers & Audit Protection Functions
-- =============================================================================
-- Application sets per-transaction context via SET LOCAL:
--   SET LOCAL app.current_user_id = '<uuid>';
--   SET LOCAL app.current_role    = 'super_admin' | 'member' | 'readonly';
--   SET LOCAL app.system_scope    = 'auth' | 'scanner' | 'worker' | 'scheduler' | 'archiver' | 'backup';
-- Connection pools MUST execute RESET ALL on return/error/timeout.
-- When unset or empty (''), all helpers return NULL -> default-deny everywhere.

CREATE OR REPLACE FUNCTION app_current_user_id()
RETURNS uuid
LANGUAGE plpgsql
STABLE
AS $$
DECLARE
    raw_val text;
BEGIN
    raw_val := NULLIF(current_setting('app.current_user_id', true), '');
    IF raw_val IS NULL THEN
        RETURN NULL;
    END IF;
    RETURN raw_val::uuid;
EXCEPTION
    WHEN invalid_text_representation THEN
        RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION app_current_role()
RETURNS text
LANGUAGE sql
STABLE
AS $$
    SELECT NULLIF(current_setting('app.current_role', true), '');
$$;

CREATE OR REPLACE FUNCTION app_system_scope()
RETURNS text
LANGUAGE sql
STABLE
AS $$
    SELECT NULLIF(current_setting('app.system_scope', true), '');
$$;

CREATE OR REPLACE FUNCTION app_is_super_admin()
RETURNS boolean
LANGUAGE sql
STABLE
AS $$
    SELECT app_current_role() = 'super_admin'
       AND app_current_user_id() IS NOT NULL;
$$;

CREATE OR REPLACE FUNCTION app_is_tenant_reader(row_user_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
AS $$
    SELECT row_user_id IS NOT NULL
       AND app_current_user_id() = row_user_id
       AND app_current_role() IN ('member', 'readonly', 'super_admin');
$$;

CREATE OR REPLACE FUNCTION app_is_tenant_writer(row_user_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
AS $$
    SELECT row_user_id IS NOT NULL
       AND app_current_user_id() = row_user_id
       AND app_current_role() IN ('member', 'super_admin');
$$;

CREATE OR REPLACE FUNCTION app_is_auth_context()
RETURNS boolean
LANGUAGE sql
STABLE
AS $$
    SELECT current_user IN ('cp_app', 'cp_system', 'cp_migrator')
       AND app_system_scope() = 'auth';
$$;

CREATE OR REPLACE FUNCTION app_is_scanner()
RETURNS boolean
LANGUAGE sql
STABLE
AS $$
    SELECT current_user IN ('cp_scanner', 'cp_migrator')
       AND app_system_scope() = 'scanner';
$$;

CREATE OR REPLACE FUNCTION app_is_system_worker()
RETURNS boolean
LANGUAGE sql
STABLE
AS $$
    SELECT current_user IN ('cp_system', 'cp_migrator')
       AND app_system_scope() IN ('worker', 'scheduler', 'backup');
$$;

CREATE OR REPLACE FUNCTION app_is_archiver()
RETURNS boolean
LANGUAGE sql
STABLE
AS $$
    SELECT current_user IN ('cp_system', 'cp_migrator')
       AND app_system_scope() = 'archiver';
$$;

-- Append-only enforcement trigger for audit tables (LOG-01).
CREATE OR REPLACE FUNCTION fn_enforce_append_only_audit()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF current_user IN ('cp_system', 'cp_migrator')
       AND NULLIF(current_setting('app.system_scope', true), '') = 'archiver' THEN
        IF TG_OP = 'DELETE' THEN
            RETURN OLD;
        END IF;
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'audit table % is append-only for role %', TG_TABLE_NAME, current_user
        USING ERRCODE = '42501';
END;
$$;

CREATE OR REPLACE FUNCTION fn_touch_updated_at()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;
