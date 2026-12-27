"""Strumento interno `server-aperti`: programmi che ascoltano su tutta la rete invece che solo su questo PC.

`0.0.0.0` (o `::`, o nessun indirizzo in Node) vuol dire: chiunque sulla stessa rete (il Wi-Fi di casa, quello di
un albergo, gli altri PC dell'ufficio) puo' collegarsi. Per un motore o un'interfaccia usati solo da questo PC
basta `127.0.0.1`. Se il server deve essere raggiungibile da altri, serve almeno un token. Bandit lo segnala gia'
come B104, ma per ogni stringa "0.0.0.0": qui si guarda il server vero e se nel file c'e' un controllo d'accesso.

Anche un server su 127.0.0.1 riceve richieste da fuori, dalle pagine web aperte nel browser: se scrive file o avvia
programmi senza guardare chi chiama lo dice `server-locale-senza-controllo` (in `locali.py`).
"""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.tools import locali
from tcv.tools.base import Tool
from tcv.lingua import M_, N_, tr

_TUTTI = r"""(?:['"](?:0\.0\.0\.0|::|)['"])"""
_PY = [
    re.compile(r"\b(?:uvicorn\.(?:run|Config)|\.run|run_simple|serve|web\.run_app|create_server|start_server)\s*\("
               r"[^\n]*?\bhost\s*=\s*[^,\n]*?" + _TUTTI),
    re.compile(r"\.bind\s*\(\s*\(\s*" + _TUTTI + r"\s*,"),
    re.compile(r"\b(?:HTTPServer|ThreadingHTTPServer|TCPServer|ThreadingTCPServer|UDPServer)\s*\(\s*\(\s*"
               + _TUTTI + r"\s*,"),
    re.compile(r"--host[ =]+0\.0\.0\.0"),
]
_JS_ASCOLTA = re.compile(r"\.listen\s*\(\s*(?P<args>[^()]*(?:\([^()]*\)[^()]*)*)\)")
_JS_SERVER = re.compile(r"\bcreateServer\s*\(|\bexpress\s*\(|\bfastify\s*\(|\bnew\s+Koa\b|\bnew\s+Hono\b"
                        r"|\bWebSocketServer\b|\bnet\s*\.\s*createServer\b|\bhttp\s*\.\s*Server\b")
_JS = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts")
_ACCESSO = re.compile(r"authorization|bearer|\btoken\b|api[_-]?key|x-api-key|HTTPBearer|APIKeyHeader|OAuth2|"
                      r"Depends\s*\(\s*\w*(?:auth|token|verif|utente|user)|compare_digest|timingSafeEqual|jwt|"
                      r"password|passport|basicAuth|login_required|@requires_auth|segreto|chiave", re.I)
_SCRIPT = re.compile(r"""["'](?:dev|start|serve|preview)["']\s*:\s*["'][^"']*--(?:host(?:name)?)[ =]+0\.0\.0\.0""")


def _riga(testo: str, pos: int) -> int:
    return testo.count("\n", 0, pos) + 1


def _js_tutta_la_rete(args: str) -> bool:
    """Gli argomenti di listen(): porta da sola (Node ascolta su tutte le interfacce), oppure host 0.0.0.0 / ::."""
    parti = [a.strip() for a in re.split(r",(?![^{]*\})", args) if a.strip()]
    if not parti:
        return False
    if parti[0].startswith("{"):  # listen({ port, host })
        host = re.search(r"\bhost\s*:\s*([^,}]+)", parti[0])
        return host is None or bool(re.fullmatch(_TUTTI, host.group(1).strip()))
    if re.match(r"""^['"]?[/\\]|^['"]\\\\""", parti[0]) or parti[0].startswith(("path", "socket", "pipe")):
        return False  # socket di file o named pipe: non e' rete
    if len(parti) == 1 or parti[1].startswith(("(", "function", "async", "()")) or "=>" in parti[1]:
        return True
    return bool(re.fullmatch(_TUTTI, parti[1]))


class ServerAperti(Tool):
    name = "server-aperti"
    description = N_("Interno: server che ascoltano su tutta la rete (0.0.0.0, ::, listen senza indirizzo) e se hanno un token, e "
                     "server su 127.0.0.1 che scrivono file o avviano programmi senza controllare chi chiama")
    builtin = True
    cacheable = True

    def applicable(self, ctx: ProjectContext):
        return any(f.endswith((".py", *_JS)) or PurePosixPath(f).name == "package.json" for f in ctx.files), \
            tr("nessun file Python o JavaScript")

    def relevant(self, ctx: ProjectContext) -> bool:
        return ctx.touches([f for f in ctx.files if f.endswith((".py", *_JS, "package.json"))])

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        contenitore = any(PurePosixPath(f).name.lower().startswith(("dockerfile", "docker-compose", "compose."))
                          for f in ctx.files)
        out: list[Finding] = []
        for rel in ctx.scan_files:
            if ctx.is_test_path(rel) or not rel.endswith((".py", *_JS, "package.json")):
                continue
            try:
                testo = (ctx.root / rel).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if len(testo) > 2_000_000:
                continue
            punti: list[int] = []
            if rel.endswith(".py"):
                for r in _PY:
                    punti += [m.start() for m in r.finditer(testo)]
            elif rel.endswith("package.json"):
                punti += [m.start() for m in _SCRIPT.finditer(testo)]
            elif _JS_SERVER.search(testo):
                punti += [m.start() for m in _JS_ASCOLTA.finditer(testo) if _js_tutta_la_rete(m.group("args"))]
            for pos in sorted(set(punti)):
                out.append(self._risultato(rel, _riga(testo, pos), bool(_ACCESSO.search(testo)), contenitore))
        return out + locali.server_senza_controllo(ctx), ""

    @staticmethod
    def _risultato(rel: str, riga: int, accesso: bool, contenitore: bool) -> Finding:
        base = M_("ascolta su tutta la rete (0.0.0.0): chiunque sulla stessa rete (Wi-Fi di casa, albergo, ufficio) "
                  "puo' collegarsi")
        if contenitore:
            sev, coda = Severity.LOW, M_("; nel progetto c'e' un container, dove 0.0.0.0 serve: se gira anche fuori "
                                         "dal container, li' basta 127.0.0.1")
        elif accesso:
            sev, coda = Severity.LOW, M_("; nel file c'e' un controllo d'accesso: se il server serve solo a questo "
                                         "PC, 127.0.0.1 toglie anche il resto del rischio")
        else:
            sev, coda = Severity.MEDIUM, M_("; nel file non c'e' nessun token o password: se serve solo a questo PC "
                                            "usare 127.0.0.1, se serve ad altri aggiungere un token")
        return Finding(tool="server-aperti", rule_id="server-tutta-la-rete", severity=sev, category=Category.SECURITY,
                       path=rel, line=riga, cwe=["CWE-605"], message=base + coda)
