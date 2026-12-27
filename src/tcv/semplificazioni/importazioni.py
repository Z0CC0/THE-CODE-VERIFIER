"""Chi importa chi, fra i file del progetto: due copie si possono unire solo se stanno nello stesso programma.

Molti repository contengono piu' programmi separati (la vecchia versione tenuta da parte, un esempio per ogni lingua,
un video per cartella): li' la stessa funzione e' copiata apposta. Due file sono dello stesso programma se stanno nella
stessa cartella o se una catena di import li collega.
"""

from __future__ import annotations

import ast
import sys
from collections import defaultdict
from pathlib import PurePosixPath


_SORGENTI = {"src", "lib", "source", "python"}


class Importazioni:
    """Gli import risolti: per ogni file quelli del progetto che importa, e il nome con cui un modulo si importa."""

    def __init__(self, file: set[str]):
        self.file = file
        self.importa: dict[str, set[str]] = defaultdict(set)
        self.nomi: dict[str, str] = {}
        self._per_nome: dict[str, list[str]] = defaultdict(list)
        for f in sorted(file):
            if f.endswith((".py", ".pyw")):
                p = PurePosixPath(f)
                self._per_nome[p.parent.name if p.stem == "__init__" else p.stem].append(f)

    def leggi_python(self, rel: str, albero: ast.Module) -> None:
        for s in ast.walk(albero):
            if isinstance(s, ast.Import):
                for a in s.names:
                    self._aggiungi(rel, a.name.split("."), 0)
            elif isinstance(s, ast.ImportFrom):
                base = (s.module or "").split(".") if s.module else []
                for a in s.names:
                    if not self._aggiungi(rel, [*base, a.name], s.level) and base:
                        self._aggiungi(rel, base, s.level)

    def _aggiungi(self, rel: str, parti: list[str], livello: int) -> bool:
        trovato = self._relativo(rel, parti, livello) if livello else self._assoluto(rel, parti)
        if trovato is None or trovato == rel:
            return trovato is not None
        self.importa[rel].add(trovato)
        if not livello:
            self.nomi.setdefault(trovato, ".".join(parti))
        return True

    def _relativo(self, rel: str, parti: list[str], livello: int) -> str | None:
        base = PurePosixPath(rel).parent
        for _ in range(livello - 1):
            base = base.parent
        return self._modulo((base / "/".join(parti)).as_posix())

    def _modulo(self, senza_estensione: str) -> str | None:
        return next((f for f in (senza_estensione + ".py", senza_estensione + "/__init__.py", senza_estensione + ".pyw")
                     if f in self.file), None)

    def _assoluto(self, rel: str, parti: list[str]) -> str | None:
        """Il file che da' quel modulo a chi sta in `rel`: fra piu' candidati quello piu' vicino."""
        qui = PurePosixPath(rel).parent
        vicino = self._modulo((qui / "/".join(parti)).as_posix())
        if vicino or parti[0] in sys.stdlib_module_names:
            return vicino
        coda = "/".join(parti)
        candidati = []
        for f in self._per_nome.get(parti[-1], ()):
            p = PurePosixPath(f)
            modulo = (p.parent if p.stem == "__init__" else p.with_suffix("")).as_posix()
            if modulo != coda and not modulo.endswith("/" + coda):
                continue
            # la cartella da cui si importa contiene chi importa, o e' la cartella dei sorgenti accanto (src/): senza,
            # il modulo che manca a una vecchia copia del programma si troverebbe in quella nuova
            radice = PurePosixPath(modulo[:-len(coda)].rstrip("/"))
            if qui.is_relative_to(radice) or radice.name in _SORGENTI and qui.is_relative_to(radice.parent):
                candidati.append((-_in_comune(rel, f), f))
        return min(candidati)[1] if candidati else None

    def programmi(self) -> dict[str, str]:
        """file -> un nome uguale per tutti i file dello stesso programma."""
        capo = {f: f for f in self.file}

        def di(f: str) -> str:
            while capo[f] != f:
                capo[f] = capo[capo[f]]
                f = capo[f]
            return f

        prime: dict[str, str] = {}
        for f in sorted(self.file):
            cartella = PurePosixPath(f).parent.as_posix()
            capo[di(f)] = di(prime.setdefault(cartella, f))
        for f, altri in self.importa.items():
            for g in altri:
                if f in capo and g in capo:
                    capo[di(f)] = di(g)
        return {f: di(f) for f in self.file}


def _in_comune(a: str, b: str) -> int:
    """Quante cartelle hanno in comune due percorsi, dall'inizio."""
    n = 0
    for x, y in zip(PurePosixPath(a).parent.parts, PurePosixPath(b).parent.parts, strict=False):
        if x != y:
            break
        n += 1
    return n
