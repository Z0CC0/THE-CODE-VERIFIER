"""Strumento interno `electron`: le impostazioni di sicurezza delle app Electron.

Nelle finestre (BrowserWindow, WebContentsView, webview) e nel preload:
- nodeIntegration attivo, contextIsolation spento, webSecurity spento, contenuti http misti,
  modulo remote, Node nei frame e nei worker: una pagina che riesce a eseguire JavaScript (un
  XSS, un sito esterno caricato nella finestra) arriva a Node e quindi al computer;
- sandbox spenta, tag webview attivo;
- shell.openExternal con un indirizzo non controllato: apre anche file:// o protocolli che
  avviano programmi;
- errori dei certificati ignorati;
- un preload che passa al renderer tutto ipcRenderer, o un canale qualsiasi;
- loadURL su http:// verso un altro computer (non cifrato).

Le impostazioni solo per lo sviluppo (`webSecurity: !isDev`) non contano. Gravita' piu' alta
quando la stessa finestra carica un sito esterno.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.tools.base import Tool

_JS = (".js", ".cjs", ".mjs", ".ts", ".cts", ".mts", ".jsx", ".tsx")
_IMPOSTAZIONI = [
    (re.compile(r"\bnodeIntegration\s*:\s*true\b"), "nodeintegration",
     "nodeIntegration: true: il JavaScript della pagina usa Node (file, processi)", Severity.MEDIUM),
    (re.compile(r"\bcontextIsolation\s*:\s*false\b"), "context-isolation",
     "contextIsolation: false: la pagina puo' toccare gli oggetti del preload e di Electron", Severity.MEDIUM),
    (re.compile(r"\bwebSecurity\s*:\s*false\b"), "web-security",
     "webSecurity: false: niente stessa origine, la pagina legge file e siti che non sono suoi", Severity.MEDIUM),
    (re.compile(r"\ballowRunningInsecureContent\s*:\s*true\b"), "contenuti-misti",
     "allowRunningInsecureContent: true: script http dentro una pagina https", Severity.MEDIUM),
    (re.compile(r"\benableRemoteModule\s*:\s*true\b"), "remote",
     "enableRemoteModule: true: il renderer chiama il processo principale senza filtri", Severity.MEDIUM),
    (re.compile(r"\bnodeIntegrationIn(?:SubFrames|Worker)\s*:\s*true\b"), "nodeintegration",
     "Node attivo nei frame o nei worker", Severity.MEDIUM),
    (re.compile(r"\bsandbox\s*:\s*false\b"), "sandbox",
     "sandbox: false: il renderer non e' isolato dal sistema", Severity.LOW),
    (re.compile(r"\bwebviewTag\s*:\s*true\b"), "webview",
     "webviewTag: true: le pagine possono creare webview con impostazioni proprie", Severity.LOW),
]
_ESTERNO = re.compile(r"\.loadURL\(\s*[`'\"]https?://(?!127\.0\.0\.1|localhost|\[::1\])", re.I)
_HTTP_REMOTO = re.compile(r"\.loadURL\(\s*[`'\"]http://(?!127\.0\.0\.1|localhost|\[::1\])", re.I)
_OPEN_EXTERNAL = re.compile(r"\bopenExternal\(\s*(?P<arg>[^)]*)\)")
_CONTROLLO_URL = re.compile(r"startsWith\(\s*['\"`]https?:|/\^https\??:|\^https\?|new URL\(|\.protocol\s*[!=]==?"
                            r"|consentit|ammess|allowed|valid|sicur|safe|whitelist|permess|trusted", re.I)
_CERTIFICATI = re.compile(r"ignore-certificate-errors|setCertificateVerifyProc\([^)]*\)\s*=>\s*\w+\(\s*0\s*\)"
                          r"|['\"]certificate-error['\"][\s\S]{0,300}?callback\(\s*true\s*\)")
_PRELOAD_TUTTO = re.compile(r"exposeInMainWorld\([^,]+,\s*(?:ipcRenderer\s*\)|\{\s*ipcRenderer\s*[,}])")
_PRELOAD_CANALE = re.compile(r"\(\s*(?P<c>\w+)\s*,[^)]*\)\s*=>\s*ipcRenderer\.(?:send|invoke|on|sendSync)\(\s*(?P=c)\b")


def _riga(testo: str, pos: int) -> int:
    return testo.count("\n", 0, pos) + 1


def _zone_esposte(testo: str) -> list[tuple[int, int]]:
    """Dove stanno gli argomenti di exposeInMainWorld (cio' che la pagina riceve davvero)."""
    zone = []
    for m in re.finditer(r"exposeInMainWorld\(", testo):
        livello, j = 0, m.end() - 1
        for j in range(m.end() - 1, min(len(testo), m.end() + 20000)):
            livello += {"(": 1, ")": -1}.get(testo[j], 0)
            if livello == 0:
                break
        zone.append((m.start(), j))
    return zone


def usa_electron(ctx: ProjectContext) -> bool:
    try:
        pkg = json.loads((ctx.root / "package.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    tutte = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})} if isinstance(pkg, dict) else {}
    return "electron" in tutte


def analizza(rel: str, testo: str) -> list[Finding]:
    out = []
    esterno = bool(_ESTERNO.search(testo))

    def f(regola, msg, pos, sev, cwe=None, cat=Category.SECURITY):
        out.append(Finding(tool="electron", rule_id=f"electron-{regola}", message=msg, severity=sev, category=cat,
                           path=rel, line=_riga(testo, pos), cwe=list(cwe or ["CWE-1188"])))

    for schema, regola, msg, sev in _IMPOSTAZIONI:
        for m in schema.finditer(testo):
            grave = esterno and sev is Severity.MEDIUM
            f(regola, msg + ("; la finestra carica anche un sito esterno" if grave else ""), m.start(),
              Severity.HIGH if grave else sev)
    for m in _OPEN_EXTERNAL.finditer(testo):
        arg = m.group("arg").strip()
        if not arg or re.match(r"[`'\"]https?://", arg):
            continue  # lo schema e' scritto nel codice: resta https anche con un pezzo variabile dopo
        prima = testo[max(0, m.start() - 400):m.start()].splitlines()[-4:]
        if _CONTROLLO_URL.search("\n".join(prima) + testo[m.start():m.end()]):
            continue
        f("open-external", "shell.openExternal con un indirizzo non controllato: apre anche file://, smb:// o "
          "protocolli che avviano programmi; controllare che sia https:// prima", m.start(), Severity.MEDIUM,
          ["CWE-939"])
    for m in _CERTIFICATI.finditer(testo):
        f("certificati", "errori dei certificati ignorati: chi sta in mezzo alla rete legge e cambia il traffico",
          m.start(), Severity.HIGH, ["CWE-295"])
    for m in _PRELOAD_TUTTO.finditer(testo):
        f("preload-ipc", "il preload passa al renderer tutto ipcRenderer: la pagina manda qualsiasi messaggio al "
          "processo principale", m.start(), Severity.MEDIUM, ["CWE-749"])
    esposti = _zone_esposte(testo)
    for m in _PRELOAD_CANALE.finditer(testo):
        if not any(a <= m.start() < b for a, b in esposti):
            continue  # una funzione d'aiuto del preload, usata con canali scritti nel codice
        f("preload-ipc", "il preload inoltra un canale IPC scelto dalla pagina: meglio una funzione per ogni "
          "canale permesso", m.start(), Severity.MEDIUM, ["CWE-749"])
    for m in _HTTP_REMOTO.finditer(testo):
        f("http", "loadURL su http:// verso un altro computer: la pagina arriva senza cifratura e si puo' cambiare",
          m.start(), Severity.MEDIUM, ["CWE-319"])
    return out


class Electron(Tool):
    name = "electron"
    description = "Interno: app Electron, nodeIntegration, contextIsolation, webSecurity, openExternal, preload, certificati"
    builtin = True
    cacheable = True

    def applicable(self, ctx: ProjectContext):
        return usa_electron(ctx), "il progetto non usa Electron (package.json)"

    def relevant(self, ctx: ProjectContext) -> bool:
        return ctx.touches([f for f in ctx.files if f.lower().endswith(_JS)])

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        out: list[Finding] = []
        file = [f for f in ctx.scan_files if f.lower().endswith(_JS)]
        for rel in file:
            try:
                testo = (ctx.root / rel).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if len(testo) < 2_000_000 and re.search(r"electron|BrowserWindow|ipcRenderer|webPreferences", testo):
                out += analizza(rel, testo)
        return out, f"{len(file)} file"
