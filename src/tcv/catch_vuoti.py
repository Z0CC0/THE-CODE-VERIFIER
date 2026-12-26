"""I catch vuoti di PowerShell (PSScriptAnalyzer, PSAvoidUsingEmptyCatchBlock) e di C# (strumento interno csharp,
cs-catch-vuoto), dopo i commenti `tcv: ignore`.

- Scritto su una riga sola, nella stessa riga del try (`try { X } catch { }`, `try { X; } catch (Exception) { }`):
  e' l'idioma «prova, se no niente», quasi sempre voluto (togliere un file che forse non c'e', leggere un valore
  che forse manca). Resta nel report come informazione, con il motivo.
- Su piu' righe: resta com'e', ma i catch vuoti dello stesso file diventano una voce sola, con quanti sono e tutte
  le righe nel messaggio (prima erano decine di voci uguali per file).

Si fa dopo i commenti `tcv: ignore`, cosi' un commento sopra un catch vale ancora per quel catch.
"""

from __future__ import annotations

import re
from collections import defaultdict

from tcv.context import ProjectContext
from tcv.letture import leggi_testo
from tcv.lingua import M_
from tcv.models import Finding, Severity, Status

REGOLE = {("psscriptanalyzer", "PSAvoidUsingEmptyCatchBlock"), ("csharp", "cs-catch-vuoto")}
# try, il suo blocco chiuso e un catch vuoto, tutto sulla stessa riga. Dopo catch possono venire i tipi
# (PowerShell: [System.IO.IOException], anche piu' d'uno separati da virgole; C#: (Exception) o (Exception e)).
UNA_RIGA = re.compile(r"\btry\s*\{.*\}\s*catch\b(?:\s*,?\s*(?:\[[^\]]*\]|\([^)]*\)))*\s*\{\s*\}", re.IGNORECASE)
MAX_BYTE = 5_000_000


def su_una_riga(riga: str) -> bool:
    """La riga contiene un try con il suo blocco e un catch vuoto: l'idioma «prova, se no niente»."""
    return bool(UNA_RIGA.search(riga))


def _righe(ctx: ProjectContext, rel: str, cache: dict[str, list[str]]) -> list[str]:
    """Le righe del file contate come le contano gli strumenti: a capo solo con \\n, \\r\\n o \\r (splitlines()
    divide anche su caratteri come \\x0b o U+2028, e i numeri di riga non tornerebbero)."""
    if rel not in cache:
        testo = leggi_testo(ctx.root / rel, MAX_BYTE) or ""
        cache[rel] = testo.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    return cache[rel]


def rifinisci(findings: list[Finding], ctx: ProjectContext) -> list[Finding]:
    """I catch vuoti su una riga diventano informazioni; quelli su piu' righe, una voce per file."""
    cache: dict[str, list[str]] = {}
    gruppi: dict[tuple, list[Finding]] = defaultdict(list)
    for f in findings:
        if (f.tool, f.rule_id) not in REGOLE or f.status is not Status.ACTIVE or not f.path or not f.line:
            continue
        righe = _righe(ctx, f.path, cache)
        if 0 < f.line <= len(righe) and su_una_riga(righe[f.line - 1]):
            if f.severity is not Severity.INFO:
                f.downgrade(M_("catch vuoto scritto sulla stessa riga del try: e' l'idioma «prova, se no niente», "
                               "di solito voluto; resta come informazione"),
                            steps=f.severity.rank - Severity.INFO.rank)
            continue
        if f.severity is not Severity.INFO:
            gruppi[(f.tool, f.rule_id, f.path)].append(f)
    via: set[int] = set()
    for voci in gruppi.values():
        if len(voci) < 2:
            continue
        voci.sort(key=lambda f: f.line or 0)
        primo = voci[0]
        righe_catch = ", ".join(str(f.line) for f in voci)
        primo.imposta_messaggio(M_("{n} catch vuoti in questo file, alle righe {righe}: {messaggio}", n=len(voci),
                                   righe=righe_catch, messaggio=primo.testo_messaggio()))
        via.update(id(f) for f in voci[1:])
    return [f for f in findings if id(f) not in via]
