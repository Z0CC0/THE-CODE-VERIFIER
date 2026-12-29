"""Severity-weighted scores.

Unlike a count-based score, a thousand low-severity notes cannot outweigh
the absence of real problems, and one critical issue always matters.

    score = 100 / (1 + W / 20)

where W is the sum of the weights of ACTIVE findings. W = 20 gives 50/100
(e.g. two high-severity issues).

Findings in test code are listed but do not count: a test that compares floats
or imports with * says nothing about the program. Secrets, vulnerable
dependencies and supply-chain problems count wherever they are.

In the probable-defects score one rule weighs at most as much as its 5 worst
findings: three hundred type errors of the same kind say one thing (the project
does not use type hints), not three hundred. For mypy and pyright the "rule" is the
kind of type error, shared by the two tools: running both does not double the weight.
Every finding is still listed. The
security score keeps every finding at full weight, except that the advisories of one
package version count as one problem: the worst one, plus a tenth of the others, at most
double (updating the package fixes them all).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from tcv.dedup import CONTROLLI_TIPI, famiglia_tipo
from tcv.lingua import N_, lingua, tr_in

from tcv.models import NUOVI, SECURITY_CATEGORIES, Category, Finding, Severity, Status
from tcv.voto import NONE, Copertura

WEIGHTS = {
    Severity.CRITICAL: 25.0,
    Severity.HIGH: 10.0,
    Severity.MEDIUM: 3.0,
    Severity.LOW: 0.5,
    Severity.INFO: 0.0,
}
HALF_POINT = 20.0
SAME_RULE_CAP = 5  # in the quality score a rule counts at most as its 5 worst findings


# categories that count even in test code
_ALWAYS = {Category.SECRET, Category.DEPENDENCY, Category.SUPPLY_CHAIN}


def counts(f: Finding) -> bool:
    """Does this finding count in the scores?"""
    if f.da_semplificare:  # non e' un difetto, neanche se la persona ne alza la gravita'
        return False
    return f.status is Status.ACTIVE and not ((f.in_test or f.codice_morto) and f.category not in _ALWAYS)


@dataclass
class Scores:
    security: int | None  # None: non valutabile, nessuno ha guardato il codice (vedi tcv.voto)
    quality: int
    security_weight: float
    quality_weight: float
    in_tests: int = 0   # active findings in test code, not counted
    security_state: str | None = None  # full, partial, none; None in un report scritto prima che ci fosse
    not_checked: list[dict] = field(default_factory=list)  # i linguaggi non guardati, o solo in parte

    def to_dict(self) -> dict:
        stato = {"security_state": self.security_state, "not_checked": self.not_checked} if self.security_state else {}
        return {
            "security": self.security,
            "quality": self.quality,
            **stato,
            "security_weight": round(self.security_weight, 1),
            "quality_weight": round(self.quality_weight, 1),
            "in_collaudi": self.in_tests,
            "formula": formula(),
        }


def formula(codice: str | None = None) -> str:
    """Come si calcola il punteggio, nella lingua in uso o in `codice` (il report la salva nelle due lingue)."""
    testo = N_("100 / (1 + W/20), W = somma dei pesi dei risultati attivi "
               "(critical 25, high 10, medium 3, low 0.5, info 0); quelli nei collaudi non contano, "
               "salvo segreti e dipendenze (lo stesso per esempi, documentazione e codice morto); un difetto di "
               "sicurezza in un file che risponde alla rete pesa 1,5 volte, in uno script di sviluppo la meta'; "
               "nei probabili difetti una regola pesa al massimo come i "
               "suoi {cap} risultati peggiori; gli avvisi della stessa versione di un pacchetto "
               "pesano come il piu' grave piu' un decimo degli altri (al massimo il doppio)")
    return tr_in(codice or lingua(), testo, cap=SAME_RULE_CAP)


def _score(weight: float) -> int:
    return round(100 / (1 + weight / HALF_POINT))


def _spinta_fiducia(f: Finding) -> float:
    if f.fiducia == "alta" or (f.fiducia is None and (f.confidence or "").lower() == "high"):
        return 2
    return -2 if f.fiducia == "bassa" else 0


def _con_minacce(f: Finding, p: float) -> float:
    """Dipendenze: gia' sfruttata davvero (CISA KEV) o probabile bersaglio (EPSS di FIRST), vedi tcv.minacce. Le
    somme nello stesso ordine di sempre: il risultato e' identico fino all'ultima cifra."""
    if f.kev:
        p += 6
    if f.epss is not None:
        if f.epss >= 0.10:
            p += 3 + 2 * min(f.epss, 1.0)
        elif f.epss < 0.01 and not f.kev:
            p -= 1.5
    return p


# (condizione, punti): le spinte di `priority` che non dipendono da altro
_SPINTE = (
    (lambda f: f.category in SECURITY_CATEGORIES, 2),
    (lambda f: f.category is Category.SECRET, 5),
    (lambda f: bool(f.fixed_in), 4),
    (lambda f: bool(f.review) and f.review.get("verdict") == "confirmed", 8),
    (lambda f: bool(f.trace), 3),
    (lambda f: f.baseline in NUOVI, 3),  # anche un problema tornato
)


def priority(f: Finding) -> float:
    """Higher = to look at first. Orders every report and the terminal summary.

    Severity dominates; within the same severity a finding goes up when it is
    a secret, a vulnerable dependency with a fix available, confirmed by more
    tools or by a review, backed by a data path, new, or high-confidence; a
    dependency advisory already exploited (CISA KEV) or likely to be (EPSS over
    10%) goes up, one with EPSS under 1% goes down a little.
    """
    p = f.severity.rank * 10.0
    for condizione, punti in _SPINTE:
        if condizione(f):
            p += punti
    p += _spinta_fiducia(f)
    if f.esposizione == "rete":
        p += 2
    p = _con_minacce(f, p)
    p += 1.5 * min(len(f.also_reported_by), 3)
    return p


def by_priority(findings: list[Finding]) -> list[Finding]:
    """Dal piu' urgente. A parita' di priorita' (un medium con tutte le spinte vale quanto un high nudo) viene prima
    il piu' grave, poi file, riga e regola."""
    return sorted(findings, key=lambda f: (-priority(f), -f.severity.rank, f.path or "", f.line or 0, f.rule_id))


def compute(findings: list[Finding], copertura=None) -> Scores:
    """I punteggi. `copertura`: cosa hanno guardato i motori di sicurezza (tcv.voto.Copertura), o i punteggi di prima
    quando si rifa' il conto con altri verdetti; se nessuno ha guardato il codice il voto di sicurezza non c'e'."""
    sec = 0.0
    in_tests = 0
    per_rule: dict[tuple[str, str], list[float]] = {}
    per_pacchetto: dict[tuple, list[float]] = {}
    for f in findings:
        if f.status is not Status.ACTIVE or f.da_semplificare:
            continue
        if not counts(f):
            in_tests += 1
            continue
        w = WEIGHTS[f.severity]
        if f.category is Category.DEPENDENCY and f.package:
            per_pacchetto.setdefault((f.path, f.package, f.version), []).append(w)
        elif f.category in SECURITY_CATEGORIES:
            from tcv.precisione import PESO_ESPOSIZIONE
            sec += w * PESO_ESPOSIZIONE.get(f.esposizione or "", 1.0)
        elif f.category in (Category.BUG, Category.QUALITY):
            chiave = ("tipi", famiglia_tipo(f.rule_id)) if f.tool in CONTROLLI_TIPI else (f.tool, f.rule_id)
            per_rule.setdefault(chiave, []).append(w)
    qual = sum(sum(sorted(ws, reverse=True)[:SAME_RULE_CAP]) for ws in per_rule.values())
    # Una versione vecchia con trenta avvisi e' un problema solo (si aggiorna una volta): pesa come il suo avviso
    # piu' grave, piu' un decimo degli altri, al massimo il doppio.
    for ws in per_pacchetto.values():
        ws = sorted(ws, reverse=True)
        sec += ws[0] + min(sum(ws[1:]) * 0.1, ws[0])
    copertura = copertura or Copertura()
    return Scores(None if copertura.security_state == NONE else _score(sec), _score(qual), sec, qual, in_tests,
                  copertura.security_state, list(copertura.not_checked))
