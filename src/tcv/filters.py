"""Context-aware triage.

Every filter explains itself: a finding is never silently dropped. Suppressed
findings stay in the report with the reason, so a human can disagree.
"""

from __future__ import annotations

import re

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity, Status

# Keyword found in a rule id -> Python modules that make the rule relevant.
FRAMEWORK_MODULES: dict[str, tuple[str, ...]] = {
    "sqlalchemy": ("sqlalchemy", "sqlmodel"),
    "django": ("django",),
    "flask": ("flask",),
    "fastapi": ("fastapi", "starlette"),
    "jinja2": ("jinja2", "flask"),
    "pymongo": ("pymongo", "motor"),
    "mongo": ("pymongo", "motor", "mongoengine"),
    "psycopg": ("psycopg", "psycopg2"),
    "psycopg2": ("psycopg", "psycopg2"),
    "mysql": ("mysql", "pymysql", "mysqldb"),
    "boto3": ("boto3", "botocore"),
    "paramiko": ("paramiko",),
    "tornado": ("tornado",),
    "aiohttp": ("aiohttp",),
    "pyramid": ("pyramid",),
    "sanic": ("sanic",),
    "requests": ("requests",),
    "lxml": ("lxml",),
    "pyyaml": ("yaml",),
}

_ASSERT_RULES = {"B101", "S101"}
_WEAK_HASH_RULES = {"B303", "B324", "S303", "S324"}
_WEAK_HASH_KEYWORDS = ("md5", "sha1", "insecure-hash", "weak-hash", "insecure-hash-algorithm")
_TOKEN_SPLIT = re.compile(r"[.\-_/]")


def _source_line(ctx: ProjectContext, f: Finding) -> str:
    if not f.path or not f.line:
        return ""
    try:
        lines = (ctx.root / f.path).read_text(encoding="utf-8", errors="replace").splitlines()
        return lines[f.line - 1] if 0 < f.line <= len(lines) else ""
    except OSError:
        return ""


def apply_config_suppressions(findings: list[Finding], cfg: Config) -> None:
    for f in findings:
        for s in cfg.suppressions:
            if s.matches(f.rule_id, f.path, f.tool):
                f.suppress(f"regola soppressa in .tcv.toml: {s.reason}")
                break


def suppress_asserts_in_tests(findings: list[Finding], ctx: ProjectContext) -> None:
    for f in findings:
        if f.rule_id in _ASSERT_RULES and ctx.is_test_path(f.path):
            f.suppress("assert in un file di test (uso normale nei collaudi)")


def suppress_framework_mismatch(findings: list[Finding], ctx: ProjectContext) -> None:
    for f in findings:
        if f.status is Status.SUPPRESSED or f.tool != "opengrep":
            continue
        if not (f.path or "").endswith((".py", ".pyw")):
            continue
        tokens = set(_TOKEN_SPLIT.split(f.rule_id.lower()))
        for keyword, modules in FRAMEWORK_MODULES.items():
            if keyword in tokens and not any(ctx.imports_module(m) for m in modules):
                f.suppress(
                    f"la regola riguarda '{keyword}', ma il progetto non importa "
                    f"{' / '.join(modules)}"
                )
                break


def review_weak_hashes(findings: list[Finding], ctx: ProjectContext) -> None:
    for f in findings:
        if f.status is Status.SUPPRESSED:
            continue
        rid = f.rule_id.lower()
        if f.rule_id not in _WEAK_HASH_RULES and not any(k in rid for k in _WEAK_HASH_KEYWORDS):
            continue
        if "usedforsecurity=false" in _source_line(ctx, f).replace(" ", "").lower():
            f.suppress("hash dichiarato non crittografico (usedforsecurity=False)")
        elif f.severity.rank > Severity.LOW.rank:
            f.downgrade(
                "MD5/SHA1 sono deboli solo per password, firme e token; "
                "per nomi di file o deduplica non e' un problema. Verificare l'uso.",
                steps=f.severity.rank - Severity.LOW.rank,
            )


def downgrade_in_tests(findings: list[Finding], ctx: ProjectContext) -> None:
    for f in findings:
        if (f.status is Status.ACTIVE and f.category is Category.SECURITY
                and ctx.is_test_path(f.path)):
            f.downgrade("si trova in codice di test, non in produzione")


def triage(findings: list[Finding], ctx: ProjectContext, cfg: Config) -> list[Finding]:
    apply_config_suppressions(findings, cfg)
    suppress_asserts_in_tests(findings, ctx)
    suppress_framework_mismatch(findings, ctx)
    review_weak_hashes(findings, ctx)
    downgrade_in_tests(findings, ctx)
    return findings
