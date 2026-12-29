"""Opengrep (preferred) or Semgrep CE.

Opengrep keeps cross-function taint analysis open source; with it we pass
`--taint-intrafile`. Semgrep CE is used only as a fallback.
"""

from __future__ import annotations

import json
import re
import uuid
from functools import lru_cache
from pathlib import Path

from tcv.config import Config
from tcv.context import DEFAULT_EXCLUDED_DIRS, ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import first_line, run, safe_arg
from tcv.tools.base import Tool, ToolFailure, elenco_parziale
from tcv.lingua import N_, Testo, tr, tr_n

# Default rulesets when .tcv.toml does not specify [semgrep].config.
# NOTE: registry rulesets need network access on first run.
DEFAULT_CONFIG = ["p/default"]
BUNDLED_RULES = Path(__file__).resolve().parent.parent / "rules"
JAVASCRIPT = (".js", ".jsx", ".cjs", ".mjs", ".ts", ".tsx", ".cts", ".mts")


class Opengrep(Tool):
    name = "opengrep"
    description = N_("SAST multi-linguaggio con taint analysis tra funzioni (fallback: semgrep)")
    # Prima opengrep, ovunque sia (PATH, script di pip, scaricato da TCV), poi semgrep: vedi runner.which.
    executables = ("opengrep", "semgrep")
    install = {
        "any": N_("tcv setup --only opengrep (scarica il binario da https://github.com/opengrep/opengrep/releases)"),
    }
    # Con solo semgrep manca la taint tra funzioni: tcv setup scarica opengrep anche senza --only.
    completa_sempre = True

    def is_opengrep(self, exe: str) -> bool:
        return "opengrep" in Path(exe).name.lower()

    def da_completare(self) -> bool:
        exe = self.executable()
        if exe is None or self.is_opengrep(exe):
            return False
        from tcv import download
        return download.available("opengrep")

    def _run(self, exe, ctx, cfg, workdir, configs, copia: Path | None = None):
        out_file = workdir / "opengrep.json"
        if out_file.exists():
            out_file.unlink()
        cmd = [exe, "scan", "--json", "--output", str(out_file), "--quiet",
               "--disable-version-check", "--dataflow-traces"]
        if self.is_opengrep(exe):
            cmd.append("--taint-intrafile")
        else:
            cmd.append("--metrics=off")
        if cfg.untrusted:  # ne' un commento nosemgrep ne' un .semgrepignore aggiunti da una pull request nascondono
            cmd += ["--disable-nosem", *senza_semgrepignore(exe)]
        for c in configs:
            cmd += ["--config", safe_arg(c, "[semgrep].config")]
        for e in sorted(DEFAULT_EXCLUDED_DIRS) + cfg.exclude:
            cmd += ["--exclude", e.rstrip("/")]
        cmd += ["."] if copia else bersagli(ctx)
        # On Windows semgrep writes the report in the system code page, not UTF-8.
        res = run(cmd, cwd=copia or ctx.root, timeout=cfg.timeout, env={"PYTHONUTF8": "1"})
        if res.timed_out:
            raise ToolFailure("timeout")
        # 0 = no findings, 1 = findings; >1 = error.
        if res.returncode not in (0, 1) or not out_file.exists():
            raise ToolFailure(first_line(res.stderr) or f"exit code {res.returncode}")
        return parse(out_file.read_text(encoding="utf-8", errors="replace"), ctx)

    def _con_a_capo_semplici(self, exe, ctx, cfg, workdir, configs, findings: list[Finding]) -> list[Finding]:
        """I risultati in piu' che escono rileggendo con a capo semplici i file JavaScript scritti alla maniera di
        Windows: li' una parte delle regole (le pagine costruite incollando testo) altrimenti non scatta mai."""
        copia = copia_senza_crlf(letti_da(workdir / "opengrep.json"), ctx, workdir / "a-capo-semplici")
        if copia is None:
            return []
        gia = {(f.rule_id, f.path, f.line) for f in findings}
        altri, _ = self._run(exe, ctx, cfg, workdir, configs, copia)
        return [f for f in altri if (f.rule_id, f.path, f.line) not in gia]

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        if elenco_parziale(ctx) == []:
            return [], ""
        registry = cfg.semgrep_config or DEFAULT_CONFIG
        bundled = [str(BUNDLED_RULES)] if cfg.bundled_rules and BUNDLED_RULES.is_dir() else []
        notes = []
        configs = registry + bundled
        try:
            findings, errors = self._run(exe, ctx, cfg, workdir, configs)
            used = registry + ([tr("regole incluse")] if bundled else [])
        except ToolFailure as exc:
            if not bundled:
                raise
            # Registry rules need network: fall back to the bundled ones.
            configs = bundled
            findings, errors = self._run(exe, ctx, cfg, workdir, configs)
            used = [tr("regole incluse")]
            notes.append(tr("regole {elenco} non disponibili ({errore}); usate solo quelle incluse",
                            elenco=", ".join(registry), errore=exc))
        try:
            findings += self._con_a_capo_semplici(exe, ctx, cfg, workdir, configs, findings)
        except ToolFailure as exc:
            notes.append(tr("i file JavaScript con gli a capo di Windows sono stati letti solo in parte ({errore})",
                            errore=exc))
        engine = ("opengrep + taint-intrafile" if self.is_opengrep(exe)
                  else tr("semgrep CE (senza taint tra funzioni)"))
        detail = tr("{motore}; regole: {elenco}", motore=engine, elenco=", ".join(used))
        if cfg.untrusted and not senza_semgrepignore(exe) and any(
                f.rsplit("/", 1)[-1] == ".semgrepignore" for f in ctx.files):
            notes.append(tr("progetto non fidato: questa versione di {programma} non permette di ignorare il "
                            ".semgrepignore del progetto, che e' stato usato", programma=Path(exe).stem))
        if errors:
            detail += tr_n(N_("; {n} errore di parsing in un file"), N_("; {n} errori di parsing su singoli file"),
                           n=errors)
        return findings, "; ".join([detail, *notes])


def letti_da(rapporto: Path) -> list[str]:
    """I file che lo strumento ha davvero letto, dal suo rapporto: cosi' valgono le sue esclusioni."""
    try:
        letti = json.loads(rapporto.read_text(encoding="utf-8", errors="replace"))["paths"]["scanned"]
    except (OSError, ValueError, KeyError, TypeError):
        return []
    return [p for p in letti if isinstance(p, str)] if isinstance(letti, list) else []


def copia_senza_crlf(letti: list[str], ctx: ProjectContext, dove: Path) -> Path | None:
    """Una cartella coi soli file JavaScript e TypeScript che hanno a capo di Windows, con a capo semplici e allo
    stesso posto; None se non ce n'e'. Le righe restano le stesse, quindi anche i numeri di riga."""
    del_progetto = set(ctx.files)
    copiati = 0
    for rel in sorted({ctx.rel(p) for p in letti if p.lower().endswith(JAVASCRIPT)} & del_progetto):
        try:
            dati = (ctx.root / rel).read_bytes()
            if b"\r\n" not in dati:
                continue
            (dove / rel).parent.mkdir(parents=True, exist_ok=True)
            (dove / rel).write_bytes(dati.replace(b"\r\n", b"\n"))
        except OSError:
            continue
        copiati += 1
    if not copiati:
        return None
    if ".semgrepignore" in del_progetto:  # le stesse esclusioni della lettura di prima
        try:
            (dove / ".semgrepignore").write_bytes((ctx.root / ".semgrepignore").read_bytes())
        except OSError:
            pass
    return dove


# un nome di file con i caratteri speciali dei modelli di --include (gitignore) non si puo' scrivere come modello
_SPECIALI = re.compile(r"[\[\]*?!#\\]|^\s|\s$")


def bersagli(ctx: ProjectContext) -> list[str]:
    """Cosa analizzare: la cartella. Nelle scansioni parziali la cartella con un --include per ogni file dato, cosi'
    analizza solo quelli e valgono .semgrepignore ed --exclude come nella scansione completa (un file passato per nome
    li salterebbe). Un nome di file in cima vale anche per i file con lo stesso nome nelle sottocartelle: quei
    risultati li toglie il filtro dei file cambiati. Con un nome che non si scrive come modello (*, ?, [...]): tutta
    la cartella, come prima."""
    elenco = elenco_parziale(ctx)
    if not elenco or any(_SPECIALI.search(parte) for f in elenco for parte in f.split("/")):
        return ["."]
    return [*(f"--include={f}" for f in elenco), "."]


@lru_cache(maxsize=8)
def _aiuto(exe: str) -> str:
    return run([exe, "scan", "--help"], timeout=120, env={"PYTHONUTF8": "1"}).stdout or ""


def senza_semgrepignore(exe: str) -> list[str]:
    """L'opzione che fa ignorare i `.semgrepignore` del progetto (con --untrusted), se la versione la conosce: un
    nome di file che non esiste al posto di `.semgrepignore` (restano le esclusioni predefinite, come per un progetto
    senza quel file), altrimenti l'opzione che li ignora tutti. Sono opzioni interne: si guarda l'aiuto."""
    aiuto = _aiuto(exe)
    if "--x-semgrepignore-filename" in aiuto:
        return [f"--x-semgrepignore-filename=.tcv-nessun-file-{uuid.uuid4().hex[:16]}"]
    if "--x-ignore-semgrepignore-files" in aiuto:
        return ["--x-ignore-semgrepignore-files"]
    return []


def _cwe(meta: dict) -> list[str]:
    raw = meta.get("cwe") or []
    if isinstance(raw, str):
        raw = [raw]
    out = []
    for c in raw:
        head = str(c).split(":")[0].strip()
        if head.upper().startswith("CWE-"):
            out.append(head.upper())
    return out


_TRACE_KEYS = ("taint_source", "intermediate_vars", "taint_sink")


def _points(node, out: list) -> None:
    """(location, content) pairs of a dataflow trace, in order. The format nests
    CliLoc / CliCall variants: walk it without depending on the exact shape."""
    if isinstance(node, dict):
        if isinstance(node.get("location"), dict) and "content" in node:
            out.append((node["location"], node["content"]))
            return
        for v in node.values():
            _points(v, out)
    elif isinstance(node, list):
        if len(node) == 2 and isinstance(node[0], dict) and "path" in node[0] and isinstance(node[1], str):
            out.append((node[0], node[1]))
            return
        for v in node:
            _points(v, out)


def trace_of(extra: dict, ctx: ProjectContext) -> list:
    """The data path of a taint finding (Opengrep --dataflow-traces), as [path, line, text] steps."""
    dt = extra.get("dataflow_trace")
    if not isinstance(dt, dict):
        return []
    pairs: list = []
    for key in _TRACE_KEYS:
        _points(dt.get(key), pairs)
    out: list = []
    for loc, content in pairs:
        step = [ctx.rel(loc.get("path")), (loc.get("start") or {}).get("line"), " ".join(str(content).split())[:200]]
        if step[1] and (not out or out[-1] != step):
            out.append(step)
    return out[:12]


def _regione(r: dict) -> tuple[int, int, int, int] | None:
    da, a = r.get("start") or {}, r.get("end") or {}
    punti = (da.get("line"), da.get("col"), a.get("line"), a.get("col"))
    return punti if all(isinstance(p, int) and p > 0 for p in punti) else None


def parse(text: str, ctx: ProjectContext) -> tuple[list[Finding], int]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ToolFailure(tr("output non JSON: {errore}", errore=exc)) from exc
    out = []
    for r in data.get("results", []):
        extra = r.get("extra") or {}
        meta = extra.get("metadata") or {}
        cwe = _cwe(meta)
        category_meta = str(meta.get("category", "")).lower()
        category = Category.SECURITY if (cwe or category_meta == "security") else Category.BUG
        check_id = r.get("check_id", "?")
        # Bundled rules arrive as "<path.parts>.tcv-python-..."; keep the short id.
        if ".tcv-" in check_id:
            check_id = check_id[check_id.index(".tcv-") + 1:]
        messaggio = " ".join(str(extra.get("message", "")).split())
        if check_id.startswith("tcv-") and meta.get("message_en"):  # le regole di TCV (rules/*.yml) anche in inglese
            messaggio = Testo(messaggio, " ".join(str(meta["message_en"]).split()))
        out.append(Finding(
            tool="opengrep",
            rule_id=check_id,
            message=messaggio,
            severity=Severity.parse(extra.get("severity")),
            category=category,
            path=ctx.rel(r.get("path")),
            line=(r.get("start") or {}).get("line"),
            cwe=cwe,
            confidence=(str(meta.get("confidence", "")).lower() or None),
            trace=trace_of(extra, ctx),
            regione=_regione(r),
        ))
    return out, len(data.get("errors", []))
