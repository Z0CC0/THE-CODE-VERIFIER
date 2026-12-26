"""`tcv fix --pr`: le correzioni in un ramo nuovo, con un commit, il push e la pull request.

Si parte solo da una cartella senza modifiche non salvate, cosi' nel commit entra soltanto cio' che ha
cambiato `tcv fix`. Alla fine si torna al ramo di prima; il ramo nuovo resta, con la pull request aperta (o
l'indirizzo per aprirla, se `gh` non c'e').
"""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path

from tcv.lingua import N_, tr, tr_n
from tcv.runner import SEGRETI_GITHUB, run, which


class ErrorePR(Exception):
    pass


def _git(root: Path, *args: str, timeout: int = 300, hook: bool = False):
    """`hook`: gli hook git della persona girano (switch, commit e push di un progetto fidato), come se li facesse
    lei; altrimenti sono spenti come in ogni git di TCV (runner.GIT_PROTETTO)."""
    git = which("git")
    if not git:
        raise ErrorePR(tr("git non trovato"))
    # GH_TOKEN e GITHUB_TOKEN: per il push, se git usa le credenziali di gh
    return run([git, *args], cwd=root, timeout=timeout, env={"GIT_TERMINAL_PROMPT": "0"},
               segreti=SEGRETI_GITHUB, hook_git=hook)


def controlla(root: Path) -> str:
    """Il ramo attuale, se la cartella e' un repository git senza modifiche non salvate."""
    res = _git(root, "status", "--porcelain")
    if res.returncode != 0:
        raise ErrorePR(tr("non e' un repository git"))
    if res.stdout.strip():
        raise ErrorePR(tr("ci sono modifiche non salvate: prima un commit (o git stash), poi tcv fix --pr"))
    ramo = _git(root, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip()
    if not ramo or ramo == "HEAD":
        raise ErrorePR(tr("nessun ramo attivo (HEAD staccato): prima git switch <ramo>"))
    return ramo


def nuovo_ramo(root: Path, adesso: datetime | None = None, untrusted: bool = False) -> str:
    nome = f"tcv/correzioni-{(adesso or datetime.now()).strftime('%Y%m%d-%H%M%S')}"
    res = _git(root, "switch", "-c", nome, hook=not untrusted)
    if res.returncode != 0:
        raise ErrorePR(tr("ramo {nome} non creato: {errore}", nome=nome, errore=(res.stderr or res.stdout).strip()[-300:]))
    return nome


def indirizzo_confronto(url_remoto: str, ramo: str) -> str | None:
    m = re.match(r"^(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)([\w.-]+)/([\w.-]+?)(?:\.git)?/?$",
                 url_remoto.strip())
    return f"https://github.com/{m.group(1)}/{m.group(2)}/compare/{ramo}?expand=1" if m else None


def concludi(root: Path, ramo: str, ramo_prima: str, titolo: str, corpo: str, gh: str | None = None,
             untrusted: bool = False) -> list[str]:
    """Commit di tutto cio' che e' cambiato, push, pull request; poi si torna al ramo di prima. In un progetto
    fidato gli hook della persona (pre-commit, commit-msg, pre-push...) girano; con `untrusted` no."""
    esiti = []
    hook = not untrusted
    try:
        _git(root, "add", "-A")
        res = _git(root, "commit", "--quiet", "-m", titolo, "-m", corpo, hook=hook)
        if res.returncode != 0:
            raise ErrorePR(tr("commit non riuscito: {errore}", errore=(res.stderr or res.stdout).strip()[-300:]))
        esiti.append(tr("commit sul ramo {ramo}", ramo=ramo))
        res = _git(root, "push", "--quiet", "-u", "origin", ramo, timeout=600, hook=hook)
        if res.returncode != 0:
            esiti.append(tr("push non riuscito ({errore}): il commit resta sul ramo "
                            "{ramo}, da inviare con git push -u origin {ramo}",
                            errore=(res.stderr or res.stdout).strip()[-200:], ramo=ramo))
            return esiti
        esiti.append(tr("ramo {ramo} inviato a origin", ramo=ramo))
        gh = gh if gh is not None else which("gh")
        if gh:
            res = run([gh, "pr", "create", "--head", ramo, "--title", titolo, "--body", corpo], cwd=root, timeout=300,
                      segreti=SEGRETI_GITHUB)
            if res.returncode == 0:
                esiti.append("pull request: " + (res.stdout.strip().splitlines()[-1] if res.stdout.strip()
                                                 else tr("aperta")))
                return esiti
            esiti.append(tr("gh pr create non riuscito: {errore}", errore=(res.stderr or res.stdout).strip()[-200:]))
        url = indirizzo_confronto(_git(root, "remote", "get-url", "origin").stdout, ramo)
        esiti.append(tr("pull request da aprire qui: {url}", url=url) if url
                     else tr("pull request da aprire dal sito del repository"))
        return esiti
    finally:
        _git(root, "switch", "--quiet", ramo_prima, hook=hook)


def testi(correzioni: list, esiti_comandi: list[str]) -> tuple[str, str]:
    regole = sorted({c.regola for c in correzioni})
    file = sorted({c.file for c in correzioni if not c.comando})
    titolo = tr_n(N_("tcv fix: {n} correzione ({regole})"), N_("tcv fix: {n} correzioni ({regole})"), n=len(correzioni),
                regole=', '.join(regole[:4]) + ('...' if len(regole) > 4 else ''))
    righe = [tr("Correzioni con una sola soluzione sicura, scritte da THE CODE VERIFIER (`tcv fix`)."), ""]
    righe += [f"- `{c.file}`" + (f":{c.riga}" if c.riga else "") + f" ({c.regola}): {c.motivo}"
              for c in correzioni if not c.comando][:60]
    righe += [f"- `$ {' '.join(c.comando)}`: {c.motivo}" for c in correzioni if c.comando]
    if esiti_comandi:
        righe += ["", tr("Comandi:")] + [f"- {e}" for e in esiti_comandi]
    righe += ["", tr("File toccati: {n}. Prima del merge vanno fatti girare i collaudi del progetto.", n=len(file))]
    return titolo, "\n".join(righe)
