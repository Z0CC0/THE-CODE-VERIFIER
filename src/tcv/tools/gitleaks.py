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
import shutil
import time
from collections.abc import Callable
from pathlib import Path

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import SEGRETI_GITHUB, first_line, run, which
from tcv.tools.base import Tool, ToolFailure, elenco_parziale
from tcv.lingua import M_, N_, tr, unisci

MAX_COMMIT = 200            # commit diversi di cui cercare i rami (uno git branch --contains ciascuno)
GIORNI_CACHE_VISIBILITA = 7
_REPO_GITHUB = re.compile(r"github\.com[:/]+([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$")
_VISIBILITA: Callable[[str], str | None] | None = None  # i collaudi mettono qui una risposta finta di gh


class Gitleaks(Tool):
    name = "gitleaks"
    description = N_("Segreti nei file e nella storia Git")
    executables = ("gitleaks",)
    version_args = ("version",)
    install = {
        "windows": N_("winget install Gitleaks.Gitleaks (oppure il binario da https://github.com/gitleaks/gitleaks/releases)"),
        "macos": "brew install gitleaks",
        "linux": N_("binario da https://github.com/gitleaks/gitleaks/releases"),
    }

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        report = workdir / "gitleaks.json"
        nell_area = ctx.is_git_repo and ctx.changed_base == "stage"
        opzioni = ["--report-format", "json", "--report-path", str(report), "--no-banner", "--exit-code", "0"]
        if cfg.untrusted:
            opzioni += opzioni_non_fidato(workdir)
        elenco = None if nell_area else elenco_parziale(ctx)
        if elenco is not None:
            return self._parziale(exe, ctx, cfg, workdir, opzioni, report, elenco)
        if nell_area:
            # i file nell'area di stage (cio' che il prossimo commit contiene): la storia non li ha ancora
            sorgente = _sorgente_git(ctx, cfg)
            testo = _esegui(exe, ["git", "--pre-commit", "--staged", sorgente, *opzioni], ctx, report,
                            ["protect", "--staged", "--source", sorgente, *opzioni])
        elif ctx.is_git_repo:
            # 'detect' in un repository legge solo la storia (i commit), non i file mai salvati in un commit
            testo = _esegui(exe, ["detect", "--source", _sorgente_git(ctx, cfg), *opzioni], ctx, report)
        else:
            # senza storia non serve il segreto: resta coperto anche nel file
            righe: list = []
            for sorgente in (sorgenti_senza_ignora(ctx.root) if cfg.untrusted else ["."]):
                righe += json.loads(_esegui(exe, ["detect", "--no-git", "--redact", "--source", sorgente, *opzioni],
                                            ctx, report))
            testo = json.dumps(righe)
        findings = parse(testo, ctx)
        scope = (tr("file nell'area di stage") if nell_area
                 else tr("solo la storia Git (i file mai salvati in un commit li guarda secrets)") if ctx.is_git_repo
                 else tr("solo file"))
        if ctx.is_git_repo and findings:
            righe = json.loads(testo) or []
            del testo
            n = esposizione(findings, righe, ctx, online=cfg.gitleaks_online and not cfg.untrusted)
            del righe
            if n:
                scope += tr(", esposizione di {n} segreti", n=n)
        return findings, scope

    def _parziale(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path, opzioni: list[str], report: Path,
                  elenco: list[str]) -> tuple[list[Finding], str]:
        """Scansione parziale (--files, --changed): i file dati come sono adesso e, con --changed RIF, i commit da RIF
        in poi (un segreto messo e poi tolto in quei commit resta nella storia). Non tutta la storia: quella la guarda
        la scansione completa, e i file non ancora salvati in un commit non ci sono."""
        findings = _file_dati(exe, ctx, cfg, workdir, opzioni, report, elenco)
        rif = ctx.changed_base or ""
        if not (ctx.is_git_repo and rif not in ("", "HEAD", "elenco")):
            return findings, tr("solo i file dati, come sono adesso (scansione parziale: la storia Git la guarda la "
                                "scansione completa)")
        sorgente, intervallo = _sorgente_git(ctx, cfg), f"{rif}..HEAD"
        testo = _esegui(exe, ["git", "--log-opts", intervallo, sorgente, *opzioni], ctx, report,
                        ["detect", "--log-opts", intervallo, "--source", sorgente, *opzioni])
        dalla_storia = parse(testo, ctx)
        if dalla_storia:
            esposizione(dalla_storia, json.loads(testo) or [], ctx, online=cfg.gitleaks_online and not cfg.untrusted)
        # lo stesso segreto nel file e nei commit: resta l'avviso dei commit, che dice anche quanto e' esposto
        visti = {(f.path, f.line, f.rule_id) for f in dalla_storia}
        findings = [f for f in findings if (f.path, f.line, f.rule_id) not in visti]
        return findings + dalla_storia, tr("i file dati come sono adesso e i commit da {rif} (scansione parziale)",
                                           rif=rif)


def _file_dati(exe: str, ctx: ProjectContext, cfg: Config, workdir: Path, opzioni: list[str], report: Path,
               elenco: list[str]) -> list[Finding]:
    """I file dati copiati in una cartella provvisoria con gli stessi percorsi relativi, e una sola chiamata di
    gitleaks (`dir` accetta un solo percorso). Nel rapporto i percorsi sono quelli del progetto: valgono il
    .gitleaksignore e il .gitleaks.toml del progetto come nella scansione completa (con --untrusted quelli di TCV, gia'
    in `opzioni`). Il segreto resta coperto (--redact): qui non serve sapere se e' ancora nel file."""
    if not elenco:
        return []
    copia = workdir / "file-dati"
    copia.mkdir(exist_ok=True)
    for rel in elenco:
        if cfg.untrusted and rel == ".gitleaksignore":
            continue  # gitleaks lo leggerebbe dalla cartella che analizza anche con --gitleaks-ignore-path
        try:
            (copia / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ctx.root / rel, copia / rel)
        except OSError:
            ctx.segna_non_testo("gitleaks", rel)
    if not cfg.untrusted:
        config = ctx.root / ".gitleaks.toml"
        da_variabile = os.environ.get("GITLEAKS_CONFIG") or os.environ.get("GITLEAKS_CONFIG_TOML")
        opzioni = [*(["--config", str(config)] if config.is_file() and not da_variabile else []),
                   "--gitleaks-ignore-path", str(ctx.root), *opzioni]
    testo = _esegui(exe, ["dir", "--redact", *opzioni, "."], ctx, report,
                    ["detect", "--no-git", "--redact", "--source", ".", *opzioni], cwd=copia)
    return parse(testo, ctx)


def _esegui(exe: str, args: list[str], ctx: ProjectContext, report: Path, vecchio: list[str] | None = None,
            cwd: Path | None = None) -> str:
    """Lancia gitleaks e restituisce il rapporto JSON, cancellato subito dal disco (con la storia contiene i
    segreti in chiaro). `vecchio`: gli stessi argomenti per le versioni di gitleaks prima della 8.19 (senza `git`).
    `cwd`: la cartella da cui parte (la radice del progetto se non data)."""
    res = run([exe, *args], cwd=cwd or ctx.root)
    if vecchio and res.returncode != 0 and "unknown command" in (res.stderr or "").lower():
        res = run([exe, *vecchio], cwd=cwd or ctx.root)
    try:
        if res.timed_out:
            raise ToolFailure("timeout")
        if res.returncode != 0 or not report.exists():
            raise ToolFailure(first_line(res.stderr) or f"exit code {res.returncode}")
        return report.read_text(encoding="utf-8") or "[]"
    finally:
        report.unlink(missing_ok=True)


def opzioni_non_fidato(workdir: Path) -> list[str]:
    """Con --untrusted: le regole predefinite di gitleaks senza le eccezioni del progetto (`.gitleaks.toml`, il
    `.gitleaksignore` della cartella corrente, i commenti `gitleaks:allow`)."""
    from tcv.non_fidati import file_di_tcv
    config = file_di_tcv(workdir, "gitleaks-tcv.toml", "[extend]\nuseDefault = true\n")
    vuota = workdir / "gitleaks-niente-da-ignorare"
    vuota.mkdir(exist_ok=True)
    return ["--config", str(config), "--gitleaks-ignore-path", str(vuota), "--ignore-gitleaks-allow"]


def _sorgente_git(ctx: ProjectContext, cfg: Config) -> str:
    """La cartella da dare a gitleaks nei repository. gitleaks legge sempre il `.gitleaksignore` della cartella che
    analizza: con --untrusted gli si da' la cartella .git (stessa storia, nessun file del progetto in cima)."""
    if not cfg.untrusted:
        return "."
    cartella = ctx.root / ".git"
    if not cartella.is_dir():  # worktree o sottomodulo: .git e' un file che dice dov'e' la cartella vera
        trovata = (_git(ctx, "rev-parse", "--absolute-git-dir") or "").strip()
        cartella = Path(trovata) if trovata else cartella
    if not cartella.is_dir() or (cartella / ".gitleaksignore").exists():
        raise ToolFailure(tr("progetto non fidato: non si trova una cartella .git senza .gitleaksignore da dare a "
                             "gitleaks"))
    return str(cartella)


def sorgenti_senza_ignora(root: Path, rel: str = "") -> list[str]:
    """Le cartelle e i file da dare a gitleaks fuori da un repository perche' nessuno abbia un `.gitleaksignore` in
    cima (gitleaks lo legge sempre dalla cartella che analizza, e un progetto non fidato puo' scriverne uno):
    tutto il progetto se non ce n'e', altrimenti cio' che sta accanto al file, una voce alla volta."""
    cartella = root / rel if rel else root
    if not (cartella / ".gitleaksignore").exists():
        return [rel or "."]
    out: list[str] = []
    for figlio in sorted(cartella.iterdir(), key=lambda p: p.name):
        if figlio.name in (".gitleaksignore", ".git"):
            continue
        voce = f"{rel}/{figlio.name}" if rel else figlio.name
        if figlio.is_dir() and not figlio.is_symlink():
            out += sorgenti_senza_ignora(root, voce)
        elif figlio.is_file():
            out.append(voce)
    return out


def parse(text: str, ctx: ProjectContext) -> list[Finding]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ToolFailure(tr("output non JSON: {errore}", errore=exc)) from exc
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


def _visibilita_in_cache(cache, repo: str) -> tuple[bool, str | None]:
    """(la risposta tenuta su disco e' ancora buona, la risposta)."""
    voce = cache.get(repo) if isinstance(cache, dict) else None
    if isinstance(voce, dict) and time.time() - float(voce.get("quando") or 0) < GIORNI_CACHE_VISIBILITA * 86400:
        return True, voce.get("visibilita")
    return False, None


def _chiedi_visibilita(gh: str, repo: str) -> str | None:
    res = run([gh, "repo", "view", repo, "--json", "visibility"], timeout=30, segreti=SEGRETI_GITHUB)
    try:
        return str(json.loads(res.stdout).get("visibility") or "").lower() or None if res.returncode == 0 else None
    except (ValueError, AttributeError):
        return None


def _salva_visibilita(path: Path, cache, repo: str, valore: str) -> None:
    cache = cache if isinstance(cache, dict) else {}
    cache[repo] = {"visibilita": valore, "quando": time.time()}
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(cache, indent=1), encoding="utf-8")
    except OSError:
        pass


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
    buona, valore = _visibilita_in_cache(cache, repo)
    if buona:
        return valore
    gh = which("gh")
    if not gh:
        return None
    valore = _chiedi_visibilita(gh, repo)
    if valore:
        _salva_visibilita(path, cache, repo, valore)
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


def _presenti(findings: list[Finding], righe: list[dict], impronte: list[str],
              ctx: ProjectContext) -> dict[tuple[str, str], int | None]:
    """(impronta, file) -> riga del file di adesso in cui sta ancora il segreto; sposta li' la riga dell'avviso."""
    presenti: dict[tuple[str, str], int | None] = {}
    for i, (r, imp) in enumerate(zip(righe, impronte, strict=True)):
        chiave = (imp, str(r.get("File") or ""))
        if chiave not in presenti:
            presenti[chiave] = _riga_nel_file(ctx, r.get("File"), str(r.get("Secret") or ""))
        if presenti[chiave]:
            # trovato in un commit vecchio ma ancora nel file: la riga di adesso, cosi' estratto e commenti
            # `tcv: ignore` sono quelli del codice attuale e non della riga che aveva nel commit
            findings[i].line = presenti[chiave]
    return presenti


def _rami_dei_commit(righe: list[dict], ctx: ProjectContext) -> dict[str, tuple[list[str], list[str]]]:
    rami: dict[str, tuple[list[str], list[str]]] = {}
    for r in righe:
        c = str(r.get("Commit") or "")
        if c and c not in rami and len(rami) < MAX_COMMIT:
            rami[c] = rami_con(ctx, c)
    return rami


def _visibilita_remoti(ctx: ProjectContext, remoti: list[str], visto: dict[str, str | None]) -> str | None:
    """La visibilita' su GitHub dei remoti che hanno il commit: 'public' se almeno uno e' pubblico."""
    vis = None
    for remoto in sorted({b.split("/", 1)[0] for b in remoti}):
        repo = repo_github(ctx, remoto)
        if repo:
            if repo not in visto:
                visto[repo] = visibilita(repo)
            vis = visto[repo] if vis != "public" else vis
    return vis


def _stato_esposizione(vis: str | None, remoti: list[str], sconosciuti: int,
                       nel_codice: bool) -> tuple[Severity, str, str]:
    """(gravita', stato, consiglio) secondo quanto il segreto e' esposto."""
    if vis == "public":
        return (Severity.CRITICAL, M_("pubblicato su un repository pubblico"),
                M_("revoca la chiave subito: chiunque puo' averla gia' copiata, e riscrivere la storia non "
                   "basta (copie, fork e cache la conservano)"))
    if remoti:
        return (Severity.HIGH,
                M_("gia' inviato al remoto (repository privato)") if vis in ("private", "internal")
                else M_("gia' inviato al remoto"),
                M_("revoca la chiave: chi ha accesso al repository, e ogni sua copia, la puo' leggere; "
                   "riscrivere la storia non basta"))
    if sconosciuti:
        return (Severity.HIGH, M_("esposizione non controllata (troppi commit)"),
                M_("controlla se il commit e' sul remoto; nel dubbio revoca la chiave"))
    return (Severity.HIGH if nel_codice else Severity.MEDIUM, M_("solo in locale, mai inviato a un remoto"),
            M_("riscrivi la storia prima del push (git filter-repo o BFG) e togli il segreto dal codice; "
               "se l'hai gia' condiviso in altro modo, revocalo"))


def _elenco_rami(rami: list[str]) -> str:
    return ", ".join(rami[:5]) + (M_(" e altri {n}", n=len(rami) - 5) if len(rami) > 5 else "")


def _dove(remoti: list[str], locali: list[str], sconosciuti: int) -> list[str]:
    dove = []
    if remoti:
        dove.append(M_("sul remoto: {rami}", rami=_elenco_rami(remoti)))
    if locali:
        dove.append(M_("rami locali: {rami}", rami=_elenco_rami(locali)))
    if not remoti and not locali and not sconosciuti:
        dove.append(M_("in nessun ramo (commit rimasto solo in un tag, nello stash o non piu' raggiungibile)"))
    return dove


def _periodo(date: list[str]) -> str:
    if not date:
        return ""
    return M_("compare dal {da} al {a}", da=date[0], a=date[-1]) if date[0] != date[-1] else \
        M_("compare il {giorno}", giorno=date[0])


def _annota_esposizione(f: Finding, sev: Severity, stato: str, dettagli: list[str], nel_codice: bool,
                        consiglio: str, chiedi_github: bool) -> None:
    if sev is not f.severity:
        f.original_severity = f.original_severity or f.severity
        f.severity = sev
    f.imposta_messaggio(f.testo_messaggio() + ": " + stato)
    f.nota(M_("Esposizione: {dettagli}", dettagli=unisci("; ", [x for x in [stato, *dettagli] if x])))
    f.nota(M_("Ancora nel codice attuale, nello stesso file") if nel_codice
           else M_("Non e' piu' nel file di adesso: resta nella storia Git"))
    f.nota(M_("Consiglio: {consiglio}", consiglio=consiglio))
    if chiedi_github:
        f.nota(M_("Pubblico o privato? Con [gitleaks] online = true e gh autenticato TCV lo chiede a "
                  "GitHub (solo il nome del repository)"))


def _rami_del_segreto(commit: list[str],
                      rami: dict[str, tuple[list[str], list[str]]]) -> tuple[list[str], list[str], int]:
    """(rami locali, rami del remoto, commit di cui non si sono cercati i rami) dei commit di un segreto."""
    locali = sorted({b for c in commit for b in rami.get(c, ([], []))[0]})
    remoti = sorted({b for c in commit for b in rami.get(c, ([], []))[1]})
    sconosciuti = sum(1 for c in commit if c and c not in rami)
    return locali, remoti, sconosciuti


def _esponi_gruppo(findings: list[Finding], righe: list[dict], indici: list[int], imp: str,
                   presenti: dict[tuple[str, str], int | None], rami: dict[str, tuple[list[str], list[str]]],
                   ctx: ProjectContext, online: bool, visto: dict[str, str | None]) -> None:
    """Gravita', messaggio e note degli avvisi di uno stesso segreto (stessa impronta)."""
    commit = [str(righe[i].get("Commit") or "") for i in indici]
    if not any(commit):
        return
    locali, remoti, sconosciuti = _rami_del_segreto(commit, rami)
    nel_codice = any(presenti.get((imp, str(righe[i].get("File") or ""))) for i in indici)
    vis = _visibilita_remoti(ctx, remoti, visto) if online and remoti else None
    date = sorted(d for d in (_giorno(righe[i]) for i in indici) if d)
    sev, stato, consiglio = _stato_esposizione(vis, remoti, sconosciuti, nel_codice)
    quanti = M_("1 commit con questo segreto") if len(indici) == 1 else \
        M_("{n} commit con questo segreto", n=len(indici))
    dettagli = [*_dove(remoti, locali, sconosciuti), _periodo(date), quanti]
    chiedi_github = vis is None and bool(remoti) and not online
    for i in indici:
        _annota_esposizione(findings[i], sev, stato, dettagli, nel_codice, consiglio, chiedi_github)


def esposizione(findings: list[Finding], righe: list[dict], ctx: ProjectContext, online: bool = False) -> int:
    """Gravita', messaggio e note dei segreti trovati nella storia, secondo quanto sono esposti. `righe` e' il
    rapporto di gitleaks (stesso ordine di `findings`). Restituisce quanti segreti diversi ha guardato."""
    impronte = [hashlib.sha256(str(r.get("Secret") or r.get("Match") or "").encode("utf-8")).hexdigest()
                for r in righe]
    presenti = _presenti(findings, righe, impronte, ctx)
    gruppi: dict[str, list[int]] = {}
    for i, imp in enumerate(impronte):
        gruppi.setdefault(imp, []).append(i)
    rami = _rami_dei_commit(righe, ctx)
    visto: dict[str, str | None] = {}
    for imp, indici in gruppi.items():
        _esponi_gruppo(findings, righe, indici, imp, presenti, rami, ctx, online, visto)
    return len(gruppi)
