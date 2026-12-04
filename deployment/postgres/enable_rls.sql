-- PostgreSQL 行级安全（RLS）加固：可选启用，启用前请确认应用已设置 app.organization_id
-- 应用在鉴权后通过 set_tenant_context() 在事务内注入该变量（见 app/core/database.py）。
-- 执行：psql "$DATABASE_URL" -f deployment/postgres/enable_rls.sql
DO $$
DECLARE
    tbl record;
    exempt text[] := ARRAY['users','roles','user_roles','permissions','role_permissions'];
BEGIN
    FOR tbl IN
        SELECT c.table_name
        FROM information_schema.columns c
        JOIN information_schema.tables t
          ON t.table_schema = c.table_schema AND t.table_name = c.table_name
        WHERE c.table_schema = 'public'
          AND c.column_name = 'organization_id'
          AND t.table_type = 'BASE TABLE'
          AND NOT (c.table_name = ANY(exempt))
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl.table_name);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl.table_name);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', tbl.table_name);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON %I FOR ALL '
            'USING (organization_id::text = current_setting(''app.organization_id'', true)) '
            'WITH CHECK (organization_id::text = current_setting(''app.organization_id'', true))',
            tbl.table_name
        );
    END LOOP;
END $$;
