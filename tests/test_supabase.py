"""Static Supabase / PostgreSQL rules (from SupabaseCheck, offline)."""

import base64
import json
import textwrap

from tcv.config import Config
from tcv.context import build_context
from tcv.models import Category, Severity
from tcv.tools.supabase import Supabase, check_keys, mask_sql, statements


def _jwt(role: str) -> str:
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{enc({'alg': 'HS256', 'typ': 'JWT'})}.{enc({'iss': 'supabase', 'role': role, 'ref': 'abcdefgh'})}." \
           + "s" * 43


def _project(tmp_path, files: dict):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(text), encoding="utf-8")
    return build_context(tmp_path)


def _scan(ctx):
    tool = Supabase()
    ok, why = tool.applicable(ctx)
    assert ok, why
    findings, _ = tool.scan(None, ctx, Config(), ctx.root)
    return findings


def test_mask_keeps_positions_and_hides_bodies():
    sql = "create function f() returns void as $$ begin; drop table x; end $$ language plpgsql; select 'a;b';"
    masked = mask_sql(sql)
    assert len(masked) == len(sql) and "drop" not in masked and "a;b" not in masked
    assert [s.sql.split()[0] for s in statements(sql)] == ["create", "select"]


def test_rls_policies_functions_views(tmp_path):
    ctx = _project(tmp_path, {
        "supabase/migrations/20240101_init.sql": """
            -- tables
            create table public.notes (id uuid primary key, owner uuid, body text);
            create table public.profiles (id uuid primary key);
            create table private.audit (id int);
            alter table public.profiles enable row level security;
            create policy "anyone reads" on public.profiles for select to anon using (true);
            create policy "admins" on public.profiles for update to authenticated
              using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');
            create policy "own" on public.profiles for select to authenticated using (auth.uid() = id);
            create or replace function public.make_admin(uid uuid) returns void
              language plpgsql security definer as $$ begin update x set y = 1; end; $$;
            create function public.safe() returns int language sql security definer set search_path = '' as $$ select 1 $$;
            revoke execute on function public.safe from anon, authenticated;
            create view public.emails as select email from auth.users;
            create view public.ok_view with (security_invoker = true) as select id from public.profiles;
            insert into storage.buckets (id, name, public) values ('avatars', 'avatars', true);
            create policy "upload" on storage.objects for insert to anon with check (true);
        """,
    })
    by_rule = {}
    for f in _scan(ctx):
        by_rule.setdefault(f.rule_id, []).append(f)
    assert [f.message.split()[1] for f in by_rule["SB-DB-001"]] == ["public.notes"]
    assert by_rule["SB-DB-001"][0].line == 3 and by_rule["SB-DB-001"][0].severity is Severity.HIGH
    assert len(by_rule["SB-DB-003"]) == 1 and "anyone reads" in by_rule["SB-DB-003"][0].message
    assert "admins" in by_rule["SB-DB-004"][0].message
    assert [f.message for f in by_rule["SB-DB-006"]][0].startswith("La funzione SECURITY DEFINER public.make_admin")
    assert len(by_rule["SB-DB-005"]) == 1 and "make_admin" in by_rule["SB-DB-005"][0].message  # safe() revoked
    assert "SB-DB-010" in by_rule and len(by_rule["SB-DB-007"]) == 1
    assert "avatars" in by_rule["SB-STO-001"][0].message
    assert by_rule["SB-STO-003"][0].severity is Severity.HIGH


def test_rls_enabled_in_later_migration_and_disabled_again(tmp_path):
    ctx = _project(tmp_path, {
        "supabase/migrations/001.sql": "create table todos (id int);\ncreate table t2 (id int);\n"
                                       "alter table t2 enable row level security;\n",
        "supabase/migrations/002.sql": "alter table public.todos enable row level security;\n"
                                       "alter table t2 disable row level security;\n",
    })
    rls = [f for f in _scan(ctx) if f.rule_id == "SB-DB-001"]
    assert len(rls) == 1 and "t2" in rls[0].message and "disattivata" in rls[0].message
    assert rls[0].path == "supabase/migrations/002.sql" and rls[0].line == 2


def test_config_toml(tmp_path):
    ctx = _project(tmp_path, {"supabase/config.toml": """
        [auth]
        jwt_expiry = 2592000
        enable_refresh_token_rotation = false
        additional_redirect_urls = ["https://*.example.com", "http://localhost:3000/*"]
        [functions.webhook]
        verify_jwt = false
    """})
    rules = sorted(f.rule_id for f in _scan(ctx))
    assert rules == ["SB-AUTH-004", "SB-AUTH-005", "SB-AUTH-006", "SB-EDGE-001"]


def test_service_role_key_in_frontend_is_critical(tmp_path):
    ctx = _project(tmp_path, {
        "package.json": '{"dependencies": {"@supabase/supabase-js": "2.45.0"}}',
        "src/lib/client.ts": f'export const sb = createClient(url, "{_jwt("service_role")}")\n',
        "src/lib/anon.ts": f'export const sb = createClient(url, "{_jwt("anon")}")\n',
        "supabase/functions/admin/index.ts": f'const key = "{_jwt("service_role")}"\n',
        ".env.local": "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=abc\n",
    })
    found = {(f.path, f.rule_id): f for f in _scan(ctx)}
    front = found[("src/lib/client.ts", "SB-KEY-001")]
    assert front.severity is Severity.CRITICAL and front.category is Category.SECRET
    assert found[("supabase/functions/admin/index.ts", "SB-KEY-001")].severity is Severity.HIGH
    assert ("src/lib/anon.ts", "SB-KEY-001") not in found  # the anon key is public by design
    assert found[(".env.local", "SB-KEY-002")].severity is Severity.CRITICAL
    assert all(_jwt("service_role") not in f.message for f in found.values())


def test_not_applicable_without_supabase(tmp_path):
    ctx = _project(tmp_path, {"schema.sql": "create table users (id int);", "app.py": "import sqlite3\n"})
    ok, why = Supabase().applicable(ctx)
    assert not ok and "Supabase" in why


def test_keys_helper_ignores_long_lines():
    assert check_keys("src/a.js", "x" * 6000 + _jwt("service_role")) == []
