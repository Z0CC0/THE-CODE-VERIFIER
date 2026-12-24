"""gitleaks: segreti nei file e nella storia Git.

Per i segreti trovati nella storia, TCV dice anche quanto sono esposti (`esposizione`): se il commit e' gia' su un
ramo del remoto (secondo l'ultimo `git fetch`), in quali rami sta, se il segreto e' ancora nel file di adesso, la
prima e l'ultima data in cui compare e, solo con `[gitleaks] online = true` e `gh` autenticato, se il repository su
GitHub e' pubblico. Gravita' e consiglio cambiano di conseguenza: solo in locale si fa ancora in tempo a riscrivere la
storia prima del push; pubblicato, la chiave va revocata subito.

Il segreto serve per sapere se e' ancora nel file: gitleaks scrive il suo rapporto senza --redact nella cartella
provvisoria della scansione, TCV lo legge, lo cancella subito e tiene in memoria solo un'impronta (sha256). Il segreto
non finisce mai nel report, nei messaggi o nella cache; a GitHub va solo il nome owner/repo del remoto.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from collections.abc import Callable
from pathlib import Path

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import SEGRETI_GITHUB, first_line, run, which
from tcv.tools.base import Tool, ToolFailure

MAX_COMMIT = 200            # commit diversi di cui cercare i rami (uno git branch --contains ciascuno)
GIORNI_CACHE_VISIBILITA = 7
_REPO_GITHUB = re.compile(r"github\.com[:/]+([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$")
_VISIBILITA: Callable[[str], str | None] | None = None  # i collaudi mettono qui una risposta finta di gh


class Gitleaks(Tool):
    name = "gitleaks"
    description = "Segreti nei file e nella storia Git"
    executables = ("gitleaks",)
    version_args = ("version",)
    install = {
        "windows": "winget install Gitleaks.Gitleaks (oppure il binario da https://github.com/gitleaks/gitleaks/releases)",
        "macos": "brew install gitleaks",
        "linux": "binario da https://github.com/gitleaks/gitleaks/releases",
    }

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        report = workdir / "gitleaks.json"
        # 'detect' scans git history when available; --no-git scans files only.
        cmd = [exe, "detect", "--source", ".", "--report-format", "json",
               "--report-path", str(report), "--no-banner", "--exit-code", "0"]
        if not ctx.is_git_repo:
            cmd += ["--no-git", "--redact"]  # senza storia non serve il segreto: resta coperto anche nel file
        res = run(cmd, cwd=ctx.root)
        try:
            if res.timed_out:
                raise ToolFailure("timeout")
            if res.returncode != 0 or not report.exists():
                raise ToolFailure(first_line(res.stderr) or f"exit code {res.returncode}")
            testo = report.read_text(encoding="utf-8") or "[]"
        finally:
            report.unlink(missing_ok=True)  # con la storia contiene i segreti in chiaro: via subito
        findings = parse(testo, ctx)
        scope = "storia Git + file" if ctx.is_git_repo else "solo file"
        if ctx.is_git_repo and findings:
            righe = json.loads(testo) or []
            del testo
            n = esposizione(findings, righe, ctx, online=cfg.gitleaks_online and not cfg.untrusted)
            del righe
            if n:
                scope += f", esposizione di {n} segreti"
        return findings, scope


def parse(text: str, ctx: ProjectContext) -> list[Finding]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ToolFailure(f"output non JSON: {exc}") from exc
    out = []
    for r in data or []:
        commit = r.get("Commit")
        msg = r.get("Description") or r.get("RuleID", "secret")
        if commit:
            msg += f" (commit {commit[:8]})"
        # The secret itself is never copied into the report.
        out.append(Finding(
            tool="gitleaks",
            rule_id=r.get("RuleID", "secret"),
            message=msg,
            severity=Severity.HIGH,
            category=Category.SECRET,
            path=ctx.rel(r.get("File")),
            line=r.get("StartLine"),
            cwe=["CWE-798"],
        ))
    return out


# ---------------------------------------------------------------- esposizione dei segreti nella storia
def _git(ctx: ProjectContext, *args: str) -> str | None:
    git = which("git")
    if not git:
        return None
    res = run([git, *args], cwd=ctx.root, timeout=60)
    return res.stdout if res.returncode == 0 and not res.timed_out else None


def rami_con(ctx: ProjectContext, commit: str) -> tuple[list[str], list[str]]:
    """(rami locali, rami del remoto) che contengono il commit, secondo i riferimenti dell'ultimo git fetch."""
    if not re.fullmatch(r"[0-9a-fA-F]{7,64}", commit or ""):
        return [], []
    testo = _git(ctx, "branch", "-a", "--contains", commit, "--format=%(refname)") or ""
    righe = [r.strip() for r in testo.splitlines() if r.strip()]
    locali = [r[len("refs/heads/"):] for r in righe if r.startswith("refs/heads/")]
    remoti = [r[len("refs/remotes/"):] for r in righe if r.startswith("refs/remotes/") and not r.endswith("/HEAD")]
    return locali, remoti


def repo_github(ctx: ProjectContext, remoto: str) -> str | None:
    """owner/repo se il remoto (es. origin) e' su github.com."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", remoto or ""):
        return None
    url = (_git(ctx, "remote", "get-url", remoto) or "").strip()
    m = _REPO_GITHUB.search(url)
    return m.group(1) if m else None


def _file_cache() -> Path:
    from tcv import luoghi
    return luoghi.cache() / "github-visibilita.json"


def visibilita(repo: str) -> str | None:
    """'public', 'private' o 'internal' per un repository GitHub, da `gh repo view` (gh autenticato); None se non
    si sa. Risposta tenuta su disco per 7 giorni. Mai nei collaudi: li' vale `_VISIBILITA`."""
    if _VISIBILITA is not None:
        return _VISIBILITA(repo)
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return None
    path = _file_cache()
    try:
        cache = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        cache = {}
    voce = cache.get(repo) if isinstance(cache, dict) else None
    if isinstance(voce, dict) and time.time() - float(voce.get("quando") or 0) < GIORNI_CACHE_VISIBILITA * 86400:
        return voce.get("visibilita")
    gh = which("gh")
    if not gh:
        return None
    res = run([gh, "repo", "view", repo, "--json", "visibility"], timeout=30, segreti=SEGRETI_GITHUB)
    try:
        valore = str(json.loads(res.stdout).get("visibility") or "").lower() or None if res.returncode == 0 else None
    except (ValueError, AttributeError):
        valore = None
    if valore:
        cache = cache if isinstance(cache, dict) else {}
        cache[repo] = {"visibilita": valore, "quando": time.time()}
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(cache, indent=1), encoding="utf-8")
        except OSError:
            pass
    return valore


def _riga_nel_file(ctx: ProjectContext, file: str | None, segreto: str) -> int | None:
    """La riga del file di adesso in cui sta ancora il segreto (None se non c'e' piu')."""
    if not file or not segreto or segreto == "REDACTED":
        return None
    try:
        testo = (ctx.root / file).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    pos = testo.find(segreto)
    return testo.count("\n", 0, pos) + 1 if pos >= 0 else None


def _giorno(r: dict) -> str:
    return str(r.get("Date") or "")[:10]


def esposizione(findings: list[Finding], righe: list[dict], ctx: ProjectContext, online: bool = False) -> int:
    """Gravita', messaggio e note dei segreti trovati nella storia, secondo quanto sono esposti. `righe` e' il
    rapporto di gitleaks (stesso ordine di `findings`). Restituisce quanti segreti diversi ha guardato."""
    impronte = [hashlib.sha256(str(r.get("Secret") or r.get("Match") or "").encode("utf-8")).hexdigest()
                for r in righe]
    presenti: dict[tuple[str, str], int | None] = {}
    for i, (r, imp) in enumerate(zip(righe, impronte, strict=True)):
        chiave = (imp, str(r.get("File") or ""))
        if chiave not in presenti:
            presenti[chiave] = _riga_nel_file(ctx, r.get("File"), str(r.get("Secret") or ""))
        if presenti[chiave]:
            # trovato in un commit vecchio ma ancora nel file: la riga di adesso, cosi' estratto e commenti
            # `tcv: ignore` sono quelli del codice attuale e non della riga che aveva nel commit
            findings[i].line = presenti[chiave]
    gruppi: dict[str, list[int]] = {}
    for i, imp in enumerate(impronte):
        gruppi.setdefault(imp, []).append(i)
    rami: dict[str, tuple[list[str], list[str]]] = {}
    for r in righe:
        c = str(r.get("Commit") or "")
        if c and c not in rami and len(rami) < MAX_COMMIT:
            rami[c] = rami_con(ctx, c)
    visto: dict[str, str | None] = {}
    for imp, indici in gruppi.items():
        commit = [str(righe[i].get("Commit") or "") for i in indici]
        if not any(commit):
            continue
        locali = sorted({b for c in commit for b in rami.get(c, ([], []))[0]})
        remoti = sorted({b for c in commit for b in rami.get(c, ([], []))[1]})
        sconosciuti = sum(1 for c in commit if c and c not in rami)
        nel_codice = any(presenti.get((imp, str(righe[i].get("File") or ""))) for i in indici)
        vis = None
        if online and remoti:
            for remoto in sorted({b.split("/", 1)[0] for b in remoti}):
                repo = repo_github(ctx, remoto)
                if repo:
                    if repo not in visto:
                        visto[repo] = visibilita(repo)
                    vis = visto[repo] if vis != "public" else vis
        date = sorted(d for d in (_giorno(righe[i]) for i in indici) if d)
        if vis == "public":
            sev, stato = Severity.CRITICAL, "pubblicato su un repository pubblico"
            consiglio = ("revoca la chiave subito: chiunque puo' averla gia' copiata, e riscrivere la storia non "
                         "basta (copie, fork e cache la conservano)")
        elif remoti:
            sev = Severity.HIGH
            stato = "gia' inviato al remoto" + (" (repository privato)" if vis in ("private", "internal") else "")
            consiglio = ("revoca la chiave: chi ha accesso al repository, e ogni sua copia, la puo' leggere; "
                         "riscrivere la storia non basta")
        elif sconosciuti:
            sev, stato = Severity.HIGH, "esposizione non controllata (troppi commit)"
            consiglio = "controlla se il commit e' sul remoto; nel dubbio revoca la chiave"
        else:
            sev = Severity.HIGH if nel_codice else Severity.MEDIUM
            stato = "solo in locale, mai inviato a un remoto"
            consiglio = ("riscrivi la storia prima del push (git filter-repo o BFG) e togli il segreto dal codice; "
                         "se l'hai gia' condiviso in altro modo, revocalo")
        dove = []
        if remoti:
            dove.append("sul remoto: " + ", ".join(remoti[:5]) + (f" e altri {len(remoti) - 5}" if len(remoti) > 5 else ""))
        if locali:
            dove.append("rami locali: " + ", ".join(locali[:5]) + (f" e altri {len(locali) - 5}" if len(locali) > 5 else ""))
        if not remoti and not locali and not sconosciuti:
            dove.append("in nessun ramo (commit rimasto solo in un tag, nello stash o non piu' raggiungibile)")
        periodo = (f"compare dal {date[0]} al {date[-1]}" if date and date[0] != date[-1]
                   else f"compare il {date[0]}" if date else "")
        for i in indici:
            f = findings[i]
            if sev is not f.severity:
                f.original_severity = f.original_severity or f.severity
                f.severity = sev
            f.message += f": {stato}"
            f.notes.append("Esposizione: " + "; ".join(x for x in [stato, *dove, periodo,
                                                                  f"{len(indici)} commit con questo segreto"] if x))
            f.notes.append("Ancora nel codice attuale, nello stesso file" if nel_codice
                           else "Non e' piu' nel file di adesso: resta nella storia Git")
            f.notes.append(f"Consiglio: {consiglio}")
            if vis is None and remoti and not online:
                f.notes.append("Pubblico o privato? Con [gitleaks] online = true e gh autenticato TCV lo chiede a "
                               "GitHub (solo il nome del repository)")
    return len(gruppi)
