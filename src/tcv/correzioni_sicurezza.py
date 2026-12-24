"""Correzioni di sicurezza e di difetti nel codice Python e JavaScript che hanno una sola soluzione sicura.

(in costruzione)
"""

from __future__ import annotations

from pathlib import Path

REGOLE: tuple[str, ...] = ()      # correzioni del codice Python
REGOLE_JS: tuple[str, ...] = ()   # correzioni del codice JavaScript/TypeScript
ESTENSIONI_JS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx")


def python(root: Path, rel: str, testo: str, Correzione, note: list[str], vuole, risultati: list[dict]) -> list:
    """Le correzioni del file Python `rel` (testo di oggi `testo`). `risultati` sono i risultati attivi
    dell'ultima scansione su questo file (dict del report: tool, rule_id, line, ...), vuoti senza scansione."""
    return []


def javascript(root: Path, rel: str, testo: str, Correzione, note: list[str], vuole, risultati: list[dict]) -> list:
    return []
