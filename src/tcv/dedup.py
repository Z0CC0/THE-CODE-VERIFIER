"""Merge the same problem reported by several tools.

Two findings are the same problem when they point at the same file and line
and either share at least one CWE, or come from the same tool and rule.
"""

from __future__ import annotations

from tcv.models import Finding, Status


def _same(a: Finding, b: Finding) -> bool:
    if (a.path, a.line) != (b.path, b.line):
        return False
    if a.cwe and b.cwe:
        return bool(set(a.cwe) & set(b.cwe))
    return (a.tool, a.rule_id) == (b.tool, b.rule_id)


def _merge(keep: Finding, new: Finding) -> Finding:
    winner, loser = (new, keep) if new.severity.rank > keep.severity.rank else (keep, new)
    tools = {*winner.also_reported_by, *loser.also_reported_by, loser.tool} - {winner.tool}
    winner.also_reported_by = sorted(tools)
    for c in loser.cwe:
        if c not in winner.cwe:
            winner.cwe.append(c)
    return winner


def deduplicate(findings: list[Finding]) -> list[Finding]:
    buckets: dict[tuple, list[Finding]] = {}
    order: list[tuple] = []
    passthrough: list[Finding] = []
    for f in findings:
        if f.status is Status.SUPPRESSED or f.path is None:
            passthrough.append(f)
            continue
        k = (f.path, f.line)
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
