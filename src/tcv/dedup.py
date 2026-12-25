"""Merge the same problem reported by several tools.

Two findings are the same problem when they point at the same file and line
and either share at least one CWE, or come from the same tool and rule, or are
the same kind of type error found by mypy and by pyright.
"""

from __future__ import annotations

import re

from tcv.models import Category, Finding, Status


def _dep_ids(f: Finding) -> set[str]:
    return {f.rule_id.upper(), *(x.upper() for x in f.aliases)}


def _same_dependency(a: Finding, b: Finding) -> bool:
    return (a.category is Category.DEPENDENCY and b.category is Category.DEPENDENCY
            and (a.package or "").lower() == (b.package or "").lower()
            and bool(_dep_ids(a) & _dep_ids(b)))


_BANDIT = re.compile(r"^[SB](\d{3})$")


def _bandit_rule(f: Finding) -> str | None:
    """ruff ripete le regole di bandit con la S al posto della B (S110 = B110)."""
    m = _BANDIT.match(f.rule_id) if f.tool in ("ruff", "bandit") else None
    return f"B{m.group(1)}" if m else None


# mypy e pyright, se partono tutti e due, trovano spesso lo stesso errore di tipo sulla stessa riga con nomi diversi:
# la stessa famiglia sulla stessa riga e' lo stesso problema.
_FAMIGLIE_TIPI = {
    "attributo": {"attr-defined", "union-attr", "reportAttributeAccessIssue", "reportOptionalMemberAccess",
                  "reportOptionalIterable", "reportOptionalCall", "reportOptionalContextManager"},
    "argomento": {"arg-type", "reportArgumentType"},
    "chiamata": {"call-arg", "call-overload", "reportCallIssue"},
    "indice": {"index", "reportIndexIssue", "reportOptionalSubscript"},
    "ritorno": {"return-value", "return", "reportReturnType"},
    "assegnamento": {"assignment", "reportAssignmentType"},
    "operatore": {"operator", "reportOperatorIssue", "reportOptionalOperand"},
    "nome": {"name-defined", "reportUndefinedVariable"},
    "ridefinito": {"no-redef", "reportRedeclaration"},
    "sovrascrittura": {"override", "reportIncompatibleMethodOverride"},
}
_FAMIGLIA = {r: fam for fam, regole in _FAMIGLIE_TIPI.items() for r in regole}
CONTROLLI_TIPI = ("mypy", "pyright")


def famiglia_tipo(rule_id: str) -> str:
    """Il tipo di errore di mypy o di pyright, uguale per i due strumenti (attributo, argomento, indice...)."""
    return _FAMIGLIA.get(rule_id, rule_id)


def _same_type_error(a: Finding, b: Finding) -> bool:
    return {a.tool, b.tool} == set(CONTROLLI_TIPI) and famiglia_tipo(a.rule_id) == famiglia_tipo(b.rule_id)


def _same(a: Finding, b: Finding) -> bool:
    if _same_dependency(a, b):
        return True
    if (a.path, a.line) != (b.path, b.line):
        return False
    if _same_type_error(a, b):
        return True
    if a.line is None and a.tool == b.tool and a.message != b.message:
        return False  # avvisi sul file intero dello stesso strumento: problemi diversi (es. guida)
    if _bandit_rule(a) and _bandit_rule(a) == _bandit_rule(b):
        return True
    if a.cwe and b.cwe:
        return bool(set(a.cwe) & set(b.cwe))
    return (a.tool, a.rule_id) == (b.tool, b.rule_id)


# Regole di TCV che a parita' di problema vincono sulle altre, gravita' compresa: le corregge `tcv fix`
# e la gravita' tiene conto di cio' che gli altri strumenti non sanno (azione di GitHub o di terzi).
_DI_TCV = {("supplychain", "unpinned-action"), ("supplychain", "unpinned-base-image"),
           ("supplychain", "unpinned-compose-image")}


def _vincitore(keep: Finding, new: Finding) -> tuple[Finding, Finding]:
    """(chi resta, chi si fonde): una regola di TCV vince sulle altre, se no la gravita' piu' alta (a parita',
    quello che c'era)."""
    if ((new.tool, new.rule_id) in _DI_TCV) != ((keep.tool, keep.rule_id) in _DI_TCV):
        return (new, keep) if (new.tool, new.rule_id) in _DI_TCV else (keep, new)
    return (new, keep) if new.severity.rank > keep.severity.rank else (keep, new)


def _merge(keep: Finding, new: Finding) -> Finding:
    winner, loser = _vincitore(keep, new)
    tools = {*winner.also_reported_by, *loser.also_reported_by, loser.tool} - {winner.tool}
    winner.also_reported_by = sorted(tools)
    for c in loser.cwe:
        if c not in winner.cwe:
            winner.cwe.append(c)
    if not winner.trace:
        winner.trace, winner.trace_en = loser.trace, loser.trace_en
    winner.cvss = winner.cvss or loser.cvss
    if loser.epss is not None and (winner.epss is None or loser.epss > winner.epss):
        winner.epss = loser.epss
    winner.kev = winner.kev or loser.kev
    for a in [loser.rule_id, *loser.aliases]:
        if a != winner.rule_id and a not in winner.aliases and winner.category is Category.DEPENDENCY:
            winner.aliases.append(a)
    return winner


def deduplicate(findings: list[Finding]) -> list[Finding]:
    buckets: dict[tuple, list[Finding]] = {}
    order: list[tuple] = []
    passthrough: list[Finding] = []
    for f in findings:
        if f.status is Status.SUPPRESSED or (f.path is None and f.category is not Category.DEPENDENCY):
            passthrough.append(f)
            continue
        k = ("dep", (f.package or "").lower()) if f.category is Category.DEPENDENCY else (f.path, f.line)
        bucket = buckets.setdefault(k, [])
        if not bucket:
            order.append(k)
        for i, existing in enumerate(bucket):
            if _same(existing, f):
                bucket[i] = _merge(existing, f)
                break
        else:
            bucket.append(f)
    return [f for k in order for f in buckets[k]] + passthrough
