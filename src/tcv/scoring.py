"""Severity-weighted scores.

Unlike a count-based score, a thousand low-severity notes cannot outweigh
the absence of real problems, and one critical issue always matters.

    score = 100 / (1 + W / 20)

where W is the sum of the weights of ACTIVE findings. W = 20 gives 50/100
(e.g. two high-severity issues).

Findings in test code are listed but do not count: a test that compares floats
or imports with * says nothing about the program. Secrets, vulnerable
dependencies and supply-chain problems count wherever they are.
"""

from __future__ import annotations

from dataclasses import dataclass

from tcv.models import SECURITY_CATEGORIES, Category, Finding, Severity, Status

WEIGHTS = {
    Severity.CRITICAL: 25.0,
    Severity.HIGH: 10.0,
    Severity.MEDIUM: 3.0,
    Severity.LOW: 0.5,
    Severity.INFO: 0.0,
}
HALF_POINT = 20.0


# categories that count even in test code
_ALWAYS = {Category.SECRET, Category.DEPENDENCY, Category.SUPPLY_CHAIN}


def counts(f: Finding) -> bool:
    """Does this finding count in the scores?"""
    return f.status is Status.ACTIVE and not (f.in_test and f.category not in _ALWAYS)


@dataclass
class Scores:
    security: int
    quality: int
    security_weight: float
    quality_weight: float
    in_tests: int = 0   # active findings in test code, not counted

    def to_dict(self) -> dict:
        return {
            "security": self.security,
            "quality": self.quality,
            "security_weight": round(self.security_weight, 1),
            "quality_weight": round(self.quality_weight, 1),
            "in_collaudi": self.in_tests,
            "formula": "100 / (1 + W/20), W = somma dei pesi dei risultati attivi "
                       "(critical 25, high 10, medium 3, low 0.5, info 0); quelli nei collaudi non contano, "
                       "salvo segreti e dipendenze",
        }


def _score(weight: float) -> int:
    return round(100 / (1 + weight / HALF_POINT))


def priority(f: Finding) -> float:
    """Higher = to look at first. Orders every report and the terminal summary.

    Severity dominates; within the same severity a finding goes up when it is
    a secret, a vulnerable dependency with a fix available, confirmed by more
    tools or by a review, backed by a data path, new, or high-confidence.
    """
    p = f.severity.rank * 10.0
    if f.category in SECURITY_CATEGORIES:
        p += 2
    if f.category is Category.SECRET:
        p += 5
    if f.fixed_in:
        p += 4
    if f.review and f.review.get("verdict") == "confirmed":
        p += 8
    if f.trace:
        p += 3
    if f.baseline == "new":
        p += 3
    if (f.confidence or "").lower() == "high":
        p += 2
    p += 1.5 * min(len(f.also_reported_by), 3)
    return p


def by_priority(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-priority(f), f.path or "", f.line or 0, f.rule_id))


def compute(findings: list[Finding]) -> Scores:
    sec = qual = 0.0
    in_tests = 0
    for f in findings:
        if f.status is not Status.ACTIVE:
            continue
        if not counts(f):
            in_tests += 1
            continue
        w = WEIGHTS[f.severity]
        if f.category in SECURITY_CATEGORIES:
            sec += w
        elif f.category in (Category.BUG, Category.QUALITY):
            qual += w
    return Scores(_score(sec), _score(qual), sec, qual, in_tests)
