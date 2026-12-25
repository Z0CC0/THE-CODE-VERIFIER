"""capa (Mandiant): legge il codice macchina dei programmi compilati e riconosce cosa sanno fare.

Disassembla da se' i file PE, ELF e .NET e li confronta con centinaia di regole («scrive nella
memoria di un altro processo», «registra i tasti», «si avvia con Windows»). TCV tiene solo le
capacita' che contano per la sicurezza, una voce per tipo e per file, con le regole che le
provano. Niente si esegue. capa e' lento sui file grandi: oltre `[capa].max_mb` (10 MB) il
file si salta e lo si dice; lo strumento interno `binari` legge comunque le intestazioni.
"""

from __future__ import annotations

import json
from pathlib import Path

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import first_line, run
from tcv.tools.base import Tool, ToolFailure
from tcv.tools.binari import ESTENSIONI
from tcv.lingua import M_, N_, tr, unisci

MAX_FILE = 10
# spazio dei nomi di capa -> (regola, gravita', cosa vuol dire). Il primo che combacia vince.
CAPACITA: list[tuple[str, str, Severity, str]] = [
    ("host-interaction/process/inject", "capa-iniezione", Severity.MEDIUM,
     M_("scrive codice nella memoria di un altro processo e lo avvia")),
    ("load-code/shellcode", "capa-codice-caricato", Severity.MEDIUM, M_("prepara ed esegue codice caricato in memoria")),
    ("collection/keylog", "capa-tasti", Severity.MEDIUM, M_("registra i tasti premuti")),
    ("collection/screenshot", "capa-schermo", Severity.LOW, M_("cattura lo schermo")),
    ("collection/browser", "capa-browser", Severity.MEDIUM, M_("legge i dati salvati dai browser")),
    ("collection/password-manager", "capa-password", Severity.MEDIUM, M_("legge le password salvate")),
    ("persistence", "capa-persistenza", Severity.LOW, M_("si fa riavviare da solo (avvio automatico, servizi, attivita')")),
    ("anti-analysis/anti-vm", "capa-anti-analisi", Severity.LOW, M_("si accorge di girare in una macchina virtuale")),
    ("anti-analysis/anti-av", "capa-anti-analisi", Severity.LOW, M_("cerca o ostacola gli antivirus")),
    ("anti-analysis/packer", "capa-anti-analisi", Severity.LOW, M_("e' compresso o impacchettato")),
    ("anti-analysis/obfuscation", "capa-anti-analisi", Severity.LOW, M_("nasconde il proprio codice o i propri testi")),
    ("anti-analysis/anti-debugging", "capa-anti-debug", Severity.INFO, M_("si accorge di un debugger")),
    ("impact/inhibit-system-recovery", "capa-danno", Severity.HIGH, M_("cancella i punti di ripristino o i backup")),
    ("impact/wipe-disk", "capa-danno", Severity.HIGH, M_("cancella il disco")),
]


def parse_capa(text: str, rel: str) -> list[Finding]:
    try:
        data = json.loads(text or "{}")
    except json.JSONDecodeError as exc:
        raise ToolFailure(tr("output non JSON: {errore}", errore=exc)) from exc
    gruppi: dict[str, dict] = {}
    for nome, regola in (data.get("rules") or {}).items():
        meta = regola.get("meta") or {}
        if meta.get("lib") or meta.get("is_subscope_rule"):
            continue
        spazio = str(meta.get("namespace") or "")
        voce = next((c for c in CAPACITA if spazio == c[0] or spazio.startswith(c[0] + "/")), None)
        if voce is None:
            continue
        g = gruppi.setdefault(voce[1], {"sev": voce[2], "cosa": [], "regole": [], "attack": set()})
        if voce[3] not in g["cosa"]:
            g["cosa"].append(voce[3])
        if voce[2].rank > g["sev"].rank:
            g["sev"] = voce[2]
        g["regole"].append(nome)
        g["attack"].update(a.get("id") for a in meta.get("attack") or [] if a.get("id"))
    out = []
    for regola, g in gruppi.items():
        prove = ", ".join(g["regole"][:5]) + (" …" if len(g["regole"]) > 5 else "")
        attack = f" [ATT&CK {', '.join(sorted(g['attack']))}]" if g["attack"] else ""
        out.append(Finding(tool="capa", rule_id=regola,
                           message=M_("{cosa} (capa: {prove}){attack}: da verificare che serva",
                                      cosa=unisci("; ", g["cosa"]), prove=prove, attack=attack),
                           severity=g["sev"], category=Category.SECURITY, path=rel, cwe=["CWE-506"]))
    return out


def _memoria(file: Path, versione: str) -> Path | None:
    """Dove si tiene il risultato di capa per questo file (impronta del contenuto + versione di capa): un
    programma grande si analizza una volta sola, finche' non cambia."""
    import hashlib

    from tcv import luoghi
    try:
        h = hashlib.sha256()
        with file.open("rb") as fh:
            for blocco in iter(lambda: fh.read(1 << 20), b""):
                h.update(blocco)
    except OSError:
        return None
    sicura = "".join(c for c in versione if c.isalnum() or c in ".-_")[:40] or "x"  # niente caratteri strani nel nome
    return luoghi.cache() / "capa" / f"{h.hexdigest()}-{sicura}.json"


class Capa(Tool):
    name = "capa"
    description = N_("Programmi compilati: legge il codice macchina e riconosce iniezioni, registrazione dei tasti, " \
                  "avvio automatico, anti-analisi")
    executables = ("capa",)
    cacheable = True
    license = "Apache-2.0"
    install = {"any": "tcv setup --only capa"}

    def applicable(self, ctx: ProjectContext):
        return any(f.lower().endswith(ESTENSIONI) for f in ctx.files), tr("nessun programma compilato (.exe, .dll, .so...)")

    def relevant(self, ctx: ProjectContext) -> bool:
        return ctx.touches([f for f in ctx.files if f.lower().endswith(ESTENSIONI)])

    def cache_options(self, cfg):
        return {"max_mb": cfg.capa_max_mb}

    def version(self, exe):
        res = run([exe, "--version"], timeout=120)
        return first_line(res.stdout or res.stderr, 40) or None

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        limite = cfg.capa_max_mb * 1024 * 1024
        candidati: list[tuple[str, int]] = []
        grandi: list[tuple[str, int]] = []
        for rel in ctx.scan_files:
            if not rel.lower().endswith(ESTENSIONI):
                continue
            p = ctx.root / rel
            try:
                dim = p.stat().st_size
                testa = p.open("rb").read(4)
            except OSError:
                continue
            if not (testa[:2] == b"MZ" or testa == b"\x7fELF"):
                continue
            (candidati if dim <= limite else grandi).append((rel, dim))
        out: list[Finding] = []
        letti, errori = 0, []
        versione = (self.version(exe) or "?").replace(" ", "_")
        for rel, _ in candidati[:MAX_FILE]:
            memo = _memoria(ctx.root / rel, versione)
            testo = memo.read_text(encoding="utf-8") if memo and memo.is_file() else None
            if testo is None:
                res = run([exe, "-j", str(ctx.root / rel)], cwd=workdir, timeout=min(cfg.timeout, 900))
                if res.timed_out or res.returncode != 0 or not res.stdout.strip().startswith("{"):
                    motivo = "tempo scaduto" if res.timed_out else first_line(res.stderr) or f"uscita {res.returncode}"
                    errori.append(f"{rel}: {motivo}")
                    continue
                testo = res.stdout
                if memo:
                    memo.parent.mkdir(parents=True, exist_ok=True)
                    memo.write_text(testo, encoding="utf-8")
            letti += 1
            out += parse_capa(testo, rel)
        if candidati and not letti:
            raise ToolFailure("; ".join(errori[:3]))
        dettagli = [f"{letti} programmi letti"]
        if grandi or len(candidati) > MAX_FILE:
            saltati = [f"{r} ({d // 1048576} MB)" for r, d in grandi] + [r for r, _ in candidati[MAX_FILE:]]
            dettagli.append(f"saltati (oltre [capa].max_mb = {cfg.capa_max_mb} o piu' di {MAX_FILE}): "
                            + ", ".join(saltati[:5]))
        if errori:
            dettagli.append("non letti: " + "; ".join(errori[:3]))
        return out, "; ".join(dettagli)
