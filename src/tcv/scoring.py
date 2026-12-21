"""Severity-weighted scores.

Unlike a count-based score, a thousand low-severity notes cannot outweigh
the absence of real problems, and one critical issue always matters.

    score = 100 / (1 + W / 20)

where W is the sum of the weights of ACTIVE findings. W = 20 gives 50/100
(e.g. two high-severity issues).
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


@dataclass
class Scores:
    security: int
    quality: int
    security_weight: float
    quality_weight: float

    def to_dict(self) -> dict:
        return {
            "security": self.security,
            "quality": self.quality,
            "security_weight": round(self.security_weight, 1),
            "quality_weight": round(self.quality_weight, 1),
            "formula": "100 / (1 + W/20), W = somma dei pesi dei risultati attivi "
                       "(critical 25, high 10, medium 3, low 0.5, info 0)",
        }


def _score(weight: float) -> int:
    return round(100 / (1 + weight / HALF_POINT))


def compute(findings: list[Finding]) -> Scores:
    sec = qual = 0.0
    for f in findings:
        if f.status is not Status.ACTIVE:
            continue
        w = WEIGHTS[f.severity]
        if f.category in SECURITY_CATEGORIES:
            sec += w
        elif f.category in (Category.BUG, Category.QUALITY):
            qual += w
    return Scores(_score(sec), _score(qual), sec, qual)
