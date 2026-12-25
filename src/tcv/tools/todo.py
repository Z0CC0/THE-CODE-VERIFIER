"""TODO, FIXME, XXX e HACK dimenticati: i commenti piu' vecchi di una soglia, con la data presa da `git blame`.

Un TODO scritto due anni fa di solito e' un lavoro lasciato a meta' che nessuno ricorda piu': il codice intorno
e' andato avanti dando per fatto qualcosa che non lo e'. Si segnalano solo i commenti (dopo `#`, `//`, `/*`,
`*`, `--`, `<!--`, `REM`), mai le parole dentro un testo, e solo se la riga e' piu' vecchia di `[todo] days`
(180 giorni). Le righe non ancora committate sono nuove per definizione. Risultati informativi: non pesano.
"""

from __future__ import annotations

import re
import time
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

from tcv.config import Config
from tcv.context import LANGUAGE_BY_EXT, ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import first_line, run, which
from tcv.tools.base import Tool, ToolFailure
from tcv.lingua import M_, N_, tr

MARCATORI = ("TODO", "FIXME", "XXX", "HACK")
_ESTENSIONI = {*LANGUAGE_BY_EXT, ".ps1", ".psm1", ".bat", ".cmd", ".sql", ".yml", ".yaml", ".toml", ".vue",
               ".svelte", ".css", ".scss", ".html", ".htm", ".slint", ".cfg", ".ini"}
# il marcatore subito dopo il segno di un commento (in maiuscolo: "todo" in un nome non conta)
_COMMENTO = re.compile(r"(?:^|[\s;{}()])(?:#+|//+|/\*+|\*|<!--|--|REM|::)\s*@?(" + "|".join(MARCATORI) +
                       r")\b(?![-_])\s*[:(\-\]]?\s*(.*)")
MAX_BYTES = 1_000_000
MAX_RIGA = 400


def commenti(testo: str) -> list[tuple[int, str, str]]:
    """(riga, marcatore, testo che segue) per ogni commento con un marcatore."""
    out = []
    for n, riga in enumerate(testo.splitlines(), 1):
        if len(riga) > MAX_RIGA or not any(m in riga for m in MARCATORI):
            continue
        m = _COMMENTO.search(riga)
        if m:
            dopo = re.sub(r"\s*(\*/|-->)\s*$", "", m.group(2)).strip()
            out.append((n, m.group(1), dopo))
    return out


def date_blame(porcelain: str) -> dict[int, int]:
    """Da `git blame --line-porcelain`: riga del file -> author-time (secondi). Le righe non committate (commit di
    soli zeri) restano fuori: sono nuove."""
    out: dict[int, int] = {}
    riga, commit = None, ""
    for r in porcelain.splitlines():
        if r.startswith("\t"):
            riga = None
            continue
        parti = r.split()
        if len(parti) >= 3 and re.fullmatch(r"[0-9a-f]{40}", parti[0]):
            commit, riga = parti[0], int(parti[2])
        elif riga is not None and r.startswith("author-time ") and commit.strip("0"):
            out[riga] = int(r.split()[1])
    return out


class Todo(Tool):
    name = "todo"
    description = N_("Interno: commenti TODO, FIXME, XXX e HACK piu' vecchi di [todo] days (180 giorni), da git blame")
    builtin = True

    def applicable(self, ctx: ProjectContext):
        if not ctx.is_git_repo:
            return False, tr("non e' un repository git: senza git blame non si sa l'eta' dei commenti")
        return True, ""

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        git = which("git")
        if not git:
            raise ToolFailure(tr("git non installato"))
        candidati: dict[str, list[tuple[int, str, str]]] = {}
        for rel in ctx.scan_files:
            if PurePosixPath(rel).suffix.lower() not in _ESTENSIONI:
                continue
            percorso = ctx.root / rel
            try:
                if percorso.stat().st_size > MAX_BYTES:
                    continue
                testo = percorso.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            trovati = commenti(testo)
            if trovati:
                candidati[rel] = trovati
        adesso = time.time()
        soglia = cfg.todo_days
        out: list[Finding] = []
        for rel, trovati in candidati.items():
            cmd = [git, "-c", "core.quotepath=off", "blame", "--line-porcelain"]
            for n, _m, _t in trovati:
                cmd += ["-L", f"{n},{n}"]
            res = run([*cmd, "--", rel], cwd=ctx.root, timeout=120)
            if res.returncode != 0:
                continue  # file non tracciato da git: e' nuovo
            date = date_blame(res.stdout)
            for n, marcatore, dopo in trovati:
                quando = date.get(n)
                if quando is None:
                    continue
                giorni = int((adesso - quando) // 86400)
                if giorni <= soglia:
                    continue
                giorno = datetime.fromtimestamp(quando, UTC).date().isoformat()
                cosa = f": {dopo[:160]}" if dopo else ""
                if giorni == 1:  # l'italiano resta com'era anche al singolare; l'inglese lo distingue
                    msg = M_("{marcatore} di 1 giorni fa ({giorno}){cosa}: un lavoro lasciato a meta' che forse "
                             "nessuno ricorda piu'; farlo, o togliere il commento se non serve",
                             marcatore=marcatore, giorno=giorno, cosa=cosa)
                else:
                    msg = M_("{marcatore} di {giorni} giorni fa ({giorno}){cosa}: un lavoro lasciato a meta' che "
                             "forse nessuno ricorda piu'; farlo, o togliere il commento se non serve",
                             marcatore=marcatore, giorni=giorni, giorno=giorno, cosa=cosa)
                out.append(Finding(
                    tool="todo", rule_id=f"{marcatore.lower()}-vecchio", severity=Severity.INFO,
                    category=Category.QUALITY, path=rel, line=n, message=msg))
        dettaglio = [tr("soglia {soglia} giorni", soglia=soglia),
                     tr("{n} commenti con un marcatore", n=sum(map(len, candidati.values())))]
        superficiale = run([git, "rev-parse", "--is-shallow-repository"], cwd=ctx.root, timeout=60)
        if first_line(superficiale.stdout) == "true":
            dettaglio.append(tr("storia git parziale (clone superficiale): le date sono le piu' recenti possibili"))
        return out, "; ".join(dettaglio)
