"""Chi puo' dare ordini a un programma che gira su questo computer: due regole usate da `server-aperti` e da `electron`.

- `server-locale-senza-controllo`: un server o un WebSocket su 127.0.0.1 che scrive file o avvia programmi senza guardare
  `Origin`, `Host` o un token. L'indirizzo locale tiene fuori gli altri computer, non le pagine web aperte nel browser di
  questo: una pagina qualsiasi puo' collegarsi a un WebSocket locale e mandargli messaggi;
- `electron-ipc-senza-mittente`: in un'app Electron le cui finestre possono finire su un sito qualsiasi, i canali di
  `ipcMain` che scrivono file, avviano programmi o aprono indirizzi senza guardare quale pagina chiama.

Per tutte e due serve sapere che cosa fa un gestore: si seguono le chiamate alle funzioni dello stesso file e dei file del
progetto che importa, per pochi passi.
"""

from __future__ import annotations

import ast
import posixpath
import re
from collections.abc import Iterator
from dataclasses import dataclass, field

from tcv.context import ProjectContext
from tcv.lingua import M_, unisci
from tcv.models import Category, Finding, Severity
from tcv.tools.sorgente import (CodiceJs, FunzioneJs, argomenti, js_senza_commenti, leggi, py_alias, py_completo, py_nome, riga,
                                stringa_js, tutti_i_nodi)

_PASSI = 3
_JS = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx")

# ================================================================= JavaScript: che cosa fa un pezzo di codice
_SCRIVE_JS = re.compile(r"(?:\b(?:fs|fsp|fse|fsPromises|promises)\s*\.\s*|(?<![\w$.]))(?:writeFile|appendFile|unlink|rename|copyFile|rm|cp"
                        r"|outputFile|outputJson)(?:Sync)?\s*\(|\bcreateWriteStream\s*\(|\bBun\s*\.\s*write\s*\(")
_LANCIA_JS = re.compile(r"(?:\b(?:cp|child|childProcess|child_process|proc)\s*\.\s*|(?<![\w$.]))(?:exec|execFile|spawn)(?:Sync)?\s*\("
                        r"|\bBun\s*\.\s*spawn(?:Sync)?\s*\(")
_APRE_JS = re.compile(r"\bshell\s*\.\s*(?:openExternal|openPath)\s*\(|(?<![\w$.])(?:openExternal|openPath)\s*\(")
_SCRIVE, _LANCIA, _APRE = M_("scrive file"), M_("avvia programmi"), M_("apre indirizzi o file")

_IMPORTA_JS = (
    re.compile(r"\b(?:const|let|var)\s+(?P<n>[A-Za-z_$][\w$]*|\{[^{}]*\})\s*=\s*(?:await\s+)?(?:require|import)\(\s*['\"](?P<m>\.[^'\"]+)['\"]"),
    re.compile(r"\bimport\s+(?:type\s+)?(?P<n>(?:[A-Za-z_$][\w$]*|\{[^{}]*\}|\*\s*as\s+[A-Za-z_$][\w$]*)(?:\s*,\s*\{[^{}]*\})?)"
               r"\s+from\s*['\"](?P<m>\.[^'\"]+)['\"]"),
)
_CHIAMA_JS = re.compile(r"(?<![\w$.])(?:([A-Za-z_$][\w$]*)\s*\.\s*)?([A-Za-z_$][\w$]*)\s*\(")


@dataclass
class ModuliJs:
    """I file JavaScript del progetto, letti quando servono."""
    ctx: ProjectContext
    letti: dict[str, CodiceJs | None] = field(default_factory=dict)
    file: set[str] = field(default_factory=set)
    _nomi: dict[str, dict[str, FunzioneJs]] = field(default_factory=dict)
    _importati: dict[str, dict[str, tuple[str, str]]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.file = set(self.ctx.files)

    def js(self, rel: str) -> CodiceJs | None:
        if rel not in self.letti:
            testo = leggi(self.ctx.root / rel)
            self.letti[rel] = CodiceJs(js_senza_commenti(testo)) if testo and len(testo) < 1_000_000 else None
        return self.letti[rel]

    def _file(self, rel: str, modulo: str) -> str | None:
        """Il file del progetto a cui porta `./modulo`, con o senza estensione."""
        base = posixpath.normpath(posixpath.join(posixpath.dirname(rel), modulo))
        senza = re.sub(r"\.[cm]?js$", "", base)
        prove = [base, *(senza + e for e in _JS), *(f"{base}/index{e}" for e in _JS)]
        return next((p for p in prove if p in self.file), None)

    def importati(self, rel: str) -> dict[str, tuple[str, str]]:
        """Nome usato nel file -> (file del progetto, nome la' dentro; "" se e' il modulo intero)."""
        if rel not in self._importati:
            out: dict[str, tuple[str, str]] = {}
            js = self.js(rel)
            for m in (x for schema in _IMPORTA_JS for x in schema.finditer(js.codice)) if js else ():
                file = self._file(rel, m.group("m"))
                if file is None:
                    continue
                for pezzo in re.findall(r"\*\s*as\s+[\w$]+|[\w$]+(?:\s*(?::|\bas\b)\s*[\w$]+)?", m.group("n")):
                    nomi = re.findall(r"[\w$]+", re.sub(r"\*\s*as\b", "", pezzo))
                    intero = "*" in pezzo or "{" not in m.group("n").split(pezzo)[0]
                    out[nomi[-1]] = (file, "" if intero else nomi[0])
            self._importati[rel] = out
        return self._importati[rel]

    def funzione(self, rel: str, oggetto: str, nome: str) -> tuple[str, FunzioneJs] | None:
        """La funzione chiamata con `nome(...)` o `oggetto.nome(...)`, se e' scritta nel progetto."""
        js = self.js(rel)
        if js is None:
            return None
        nomi = self._nomi.setdefault(rel, js.per_nome())
        if nome in nomi and oggetto in ("", "this", "self", "exports"):
            return rel, nomi[nome]
        altrove = self.importati(rel).get(oggetto or nome)
        if altrove is None or (altra := self.js(altrove[0])) is None:
            return None
        f = self._nomi.setdefault(altrove[0], altra.per_nome()).get(nome if oggetto else altrove[1] or nome)
        return (altrove[0], f) if f else None

    def raggiunto(self, rel: str, da: int, a: int, passi: int = _PASSI) -> list[tuple[str, int, int]]:
        """(file, da, a) dei pezzi di codice che girano partendo da rel[da:a]: lui e le funzioni che chiama."""
        fatti: list[tuple[str, int, int]] = []
        giro = [(rel, da, a)]
        for _ in range(passi + 1):
            prossimi = []
            for r, x, y in giro:
                js = self.js(r)
                if js is None or any(r == p and u <= x and y <= v for p, u, v in fatti):
                    continue
                fatti.append((r, x, y))
                for m in _CHIAMA_JS.finditer(js.maschera, x, y):
                    trovata = self.funzione(r, m.group(1) or "", m.group(2))
                    if trovata:
                        prossimi.append((trovata[0], trovata[1].da, trovata[1].a))
                # una funzione passata per nome: ipcMain.handle("salva", salva)
                for nome in re.findall(r"(?:^|,)\s*([A-Za-z_$][\w$]*)\s*(?=[,)]|$)", js.codice[x:y]) if y - x < 200 else ():
                    trovata = self.funzione(r, "", nome)
                    if trovata:
                        prossimi.append((trovata[0], trovata[1].da, trovata[1].a))
            giro = prossimi
        return fatti

    def testo(self, pezzi: list[tuple[str, int, int]]) -> str:
        return "\n".join(js.codice[x:y] for r, x, y in pezzi if (js := self.js(r)))

    def azione(self, pezzi: list[tuple[str, int, int]], schemi) -> tuple[str, str, int] | None:
        """(che cosa fa, file, riga) della prima azione trovata nei pezzi di codice."""
        for r, x, y in pezzi:
            js = self.js(r)
            if js is None:
                continue
            for schema, cosa in schemi:
                for m in schema.finditer(js.codice, x, y):
                    if not _innocua(js, m, cosa) and not _piu_tardi(js, m.start(), x):
                        return cosa, r, riga(js.codice, m.start())
        return None


def _innocua(js: CodiceJs, m: re.Match, cosa: str) -> bool:
    """Non e' un ordine di chi chiama: si scrive un registro, si avvia un programma scritto per intero nel codice, si apre
    una cartella dell'app."""
    args, _ = argomenti(js.codice, m.end() - 1)
    primo = args[0].strip() if args else ""
    if cosa is _LANCIA:
        fissi = len(args) < 2 or re.fullmatch(r"\s*(?:\[(?:\s*(['\"])[^'\"]*\1\s*,?)*\s*\]|\{.*|\(.*)", args[1], re.DOTALL)
        return ("child_process" not in js.codice and "Bun" not in m.group()) or (stringa_js(primo) is not None and bool(fissi))
    if cosa is _APRE:
        return stringa_js(primo) is not None or re.fullmatch(r"[\w$.]+\(\s*\)", primo) is not None
    return re.match(r"[^,\n]{0,60}\b\w*log", primo, re.IGNORECASE) is not None


def _piu_tardi(js: CodiceJs, pos: int, da: int) -> bool:
    """La posizione sta in una funzione che il pezzo di codice registra soltanto (setWindowOpenHandler, .on("close", ...)):
    non gira quando arriva il messaggio."""
    return any(f.inizio > da and re.search(r"(?:\bsetWindowOpenHandler|(?<!ipcMain)\.\s*(?:on|once|addListener|addEventListener))\s*\(\s*"
                                           r"(?:(['\"`])[^'\"`]*\1\s*,\s*)?(?:async\s*)?$", js.codice[max(0, f.inizio - 90):f.inizio])
               for f in js.attorno(pos) if not re.search(r"['\"`](?:message|data|request|connection|end)['\"`]\s*,\s*(?:async\s*)?$",
                                                         js.codice[max(0, f.inizio - 40):f.inizio]))


# ================================================================= server locale: JavaScript
_QUI = r"['\"`](?:127\.0\.0\.1|localhost|::1)['\"`]"
_SERVER_JS = re.compile(r"\bhttps?\s*\.\s*createServer\s*\(|(?<![\w$.])create(?:Http)?Server\s*\(|\bWebSocket(?:Server|\s*\.\s*Server)\b"
                        r"|\bexpress\s*\(|\bfastify\s*\(|\bFastify\s*\(|\bnew\s+(?:Koa|Hono)\b|\bBun\s*\.\s*serve\s*\(|\bDeno\s*\.\s*serve\s*\(")
_ASCOLTA_JS = re.compile(r"\.\s*listen\s*\(|\bnew\s+WebSocket(?:Server|\s*\.\s*Server)\s*\(|\b(?:Bun|Deno)\s*\.\s*serve\s*\(")
_GESTORI_JS = re.compile(r"\bcreate(?:Http)?Server\s*\(|\.\s*on\s*\(\s*['\"`](?:connection|message|request)['\"`]\s*,|\b(?:Bun|Deno)\s*\.\s*serve\s*\("
                         r"|(?<![\w$.])[A-Za-z_$][\w$]*\s*\.\s*(?:get|post|put|patch|delete|all)\s*\(\s*['\"`]/")
# chi chiama si riconosce da un'intestazione che una pagina web non puo' scrivere, o da un token
_CONTROLLO_JS = re.compile(r"(?i)headers\s*(?:\??\.\s*|\[\s*['\"`])(?:origin|host|authorization|cookie|x-|sec-)|\.\s*get\(\s*['\"`](?:origin|host"
                           r"|authorization|x-)|getHeader\(\s*['\"`](?:origin|host|authorization|x-)|verifyClient|timingSafeEqual|jwt\s*\.\s*verify"
                           r"|(?:query|body|params|msg|message|data|payload|m)\s*\??\.\s*(?:token|secret|auth|key)\b"
                           r"|get\(\s*['\"`](?:token|key|auth|secret)|token\s*[!=]==?|[!=]==?\s*[\w$.]*token\b|\{[^{}\n]*\b(?:origin|host)\b[^{}\n]*\}"
                           r"\s*=\s*\w+\.headers|passport|basicAuth|requireAuth|csrf|isAllowed(?:Origin|Host)|checkOrigin|\borigin\s*[!=]==?"
                           r"|(?:req|request)\s*\.\s*hostname")


def _ascolta_qui_js(codice: str) -> int | None:
    """Dove il file apre un server sull'indirizzo di questo computer, anche con l'indirizzo in una costante."""
    for m in _ASCOLTA_JS.finditer(codice):
        args, _ = argomenti(codice, m.end() - 1)
        for a in args[:3]:
            nome = re.fullmatch(r"\s*([A-Za-z_$][\w$]*)\s*", a) or re.search(r"\bhost(?:name)?\s*(?::\s*([A-Za-z_$][\w$]*)|(?=[,}]))", a)
            costante = nome and re.search(rf"\b(?:const|let|var)\s+{re.escape(nome.group(1) or 'host')}\s*=[^;\n]*{_QUI}", codice)
            if re.search(rf"^\s*{_QUI}|\bhost(?:name)?\s*:[^,}}]*{_QUI}", a) or costante:
                return m.start()
    return None


def _gruppo_js(moduli: ModuliJs, rel: str) -> list[str]:
    """Il file del server e quelli del progetto che importa, per due passi: le route stanno spesso in file a parte."""
    gruppo = [rel]
    for _ in range(2):
        gruppo += [f for r in list(gruppo) for f, _ in moduli.importati(r).values() if f not in gruppo]
    return list(dict.fromkeys(gruppo))


def _server_js(moduli: ModuliJs, rel: str) -> Finding | None:
    js = moduli.js(rel)
    pos = _ascolta_qui_js(js.codice) if js and _SERVER_JS.search(js.codice) else None
    if js is None or pos is None:
        return None
    gruppo = _gruppo_js(moduli, rel)
    if any(_CONTROLLO_JS.search(x.codice) for r in gruppo if (x := moduli.js(r))):
        return None
    for r in gruppo:
        altro = moduli.js(r)
        if altro is None:
            continue
        for m in _GESTORI_JS.finditer(altro.codice):
            aperta = m.start() + m.group().index("(")
            fatto = moduli.azione(moduli.raggiunto(r, aperta + 1, altro.fine(aperta) - 1),
                                  ((_SCRIVE_JS, _SCRIVE), (_LANCIA_JS, _LANCIA)))
            if fatto:
                return _server_locale(rel, riga(js.codice, pos), "WebSocket" in js.codice, *fatto)
    return None


def _server_locale(rel: str, riga_: int, websocket: bool, cosa: str, dove: str, riga_azione: int) -> Finding:
    punto = M_("riga {riga}", riga=riga_azione) if dove == rel else f"{dove}:{riga_azione}"
    if websocket:
        msg = M_("il WebSocket su 127.0.0.1 {cosa} ({punto}) senza controllare chi si collega: anche una pagina web aperta nel "
                 "browser di questo computer puo' collegarsi e mandargli ordini. Controllare l'intestazione Origin quando "
                 "qualcuno si collega, o chiedere un token creato all'avvio", cosa=cosa, punto=punto)
    else:
        msg = M_("il server su 127.0.0.1 {cosa} ({punto}) senza controllare chi chiama: anche una pagina web aperta nel browser di "
                 "questo computer puo' mandargli richieste. Controllare le intestazioni Host e Origin, o chiedere un token "
                 "creato all'avvio", cosa=cosa, punto=punto)
    return Finding(tool="server-aperti", rule_id="server-locale-senza-controllo", severity=Severity.MEDIUM, category=Category.SECURITY,
                   path=rel, line=riga_, cwe=["CWE-1385" if websocket else "CWE-346", "CWE-306"], message=msg)


# ================================================================= server locale: Python
_SERVER_PY = re.compile(r"HTTPServer|websockets|uvicorn|run_app|run_simple|make_server|app\.run\(")
_INIZIA_PY = re.compile(r"(?:^|\.)(?:HTTPServer|ThreadingHTTPServer|run_app|run_simple|make_server|serve)$|^uvicorn\.(?:run|Config)$|^\w*app\.run$")
_CONTROLLO_PY = re.compile(r"(?i)['\"](?:origin|host|authorization|x-[\w-]+|sec-fetch-\w+)['\"]|TrustedHost|compare_digest|\bDepends\(|\bHeader\("
                           r"|APIKey|HTTPBearer|login_required|before_request|\btoken\s*[!=]=|[!=]=\s*[\w.]*token\b|\borigins\s*=|request\.(?:host|origin)\b"
                           r"|csrf|jwt\.decode|@\w*\.?middleware")
_LOCALI = {"127.0.0.1", "localhost", "::1"}
_LANCIA_PY = re.compile(r"^(?:subprocess\.(?:run|Popen|call|check_call|check_output)|os\.(?:system|popen|startfile)|asyncio\.create_subprocess_\w+)$")
_SCRIVE_PY = re.compile(r"^(?:os\.(?:remove|unlink|rename|replace|rmdir)|shutil\.(?:rmtree|move|copy\w*))$")


@dataclass
class _FilePy:
    albero: ast.Module
    alias: dict[str, str]
    testo: str
    funzioni: dict[str, ast.FunctionDef | ast.AsyncFunctionDef]


@dataclass
class ModuliPy:
    """I file Python del progetto, letti quando servono."""
    ctx: ProjectContext
    letti: dict[str, _FilePy | None] = field(default_factory=dict)
    nomi: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        self.nomi = set(self.ctx.files)

    def file(self, rel: str) -> _FilePy | None:
        if rel not in self.letti:
            testo = leggi(self.ctx.root / rel)
            try:
                albero = ast.parse(testo) if testo else None
            except (SyntaxError, ValueError, RecursionError):
                albero = None
            self.letti[rel] = None if albero is None else _FilePy(albero, py_alias(albero), testo or "", {
                n.name: n for n in reversed(tutti_i_nodi(albero)) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))})
        return self.letti[rel]

    def modulo(self, rel: str, nome: str) -> tuple[str, str] | None:
        """`pacchetto.modulo.funzione` -> (file del progetto, funzione), cercando accanto al file e poi dalla radice."""
        pezzi = nome.strip(".").split(".")
        cartella = posixpath.dirname(rel)
        for taglio in (len(pezzi), len(pezzi) - 1):
            percorso = "/".join(pezzi[:taglio])
            for base in (cartella, posixpath.dirname(cartella), "", "src"):
                file = posixpath.join(base, percorso + ".py")
                if percorso and file in self.nomi:
                    return file, ".".join(pezzi[taglio:])
        return None

    def importati(self, rel: str) -> list[str]:
        f = self.file(rel)
        trovati = [self.modulo(rel, v) for v in f.alias.values()] if f else []
        return list(dict.fromkeys(t[0] for t in trovati if t))


def _apre_scrivendo(n: ast.Call) -> bool:
    modo = n.args[1] if len(n.args) > 1 else next((k.value for k in n.keywords if k.arg == "mode"), None)
    return isinstance(modo, ast.Constant) and isinstance(modo.value, str) and bool(set(modo.value) & set("wax"))


def _cosa_fa_py(n: ast.Call, alias: dict[str, str]) -> str | None:
    nome = py_completo(n.func, alias) or ""
    if _LANCIA_PY.match(nome):
        return _LANCIA
    scrive = _SCRIVE_PY.match(nome) or (nome == "open" and _apre_scrivendo(n)) or (
        isinstance(n.func, ast.Attribute) and (n.func.attr in ("write_text", "write_bytes", "unlink")
                                               or (n.func.attr == "open" and len(n.args) == 1 and _modo_scrive(n.args[0]))))
    return _SCRIVE if scrive and not re.search(r"(?i)\blog|_log\b", ast.unparse(n.func) + ast.unparse(n)[:120]) else None


def _modo_scrive(a: ast.expr) -> bool:
    return isinstance(a, ast.Constant) and isinstance(a.value, str) and bool(re.fullmatch(r"[wax]b?\+?t?", a.value))


def _azione_py(moduli: ModuliPy, rel: str, fn: ast.AST) -> tuple[str, str, int] | None:
    """(che cosa fa, file, riga) della prima azione raggiunta dalla funzione."""
    fatti: set[int] = set()
    giro: list[tuple[str, ast.AST]] = [(rel, fn)]
    for _ in range(_PASSI + 1):
        prossimi: list[tuple[str, ast.AST]] = []
        for r, nodo in giro:
            f = moduli.file(r)
            if f is None or id(nodo) in fatti:
                continue
            fatti.add(id(nodo))
            for n in ast.walk(nodo):
                if not isinstance(n, ast.Call):
                    continue
                cosa = _cosa_fa_py(n, f.alias)
                if cosa:
                    return cosa, r, n.lineno
                prossimi += _chiamata_py(moduli, r, f, n)
        giro = prossimi
    return None


def _chiamata_py(moduli: ModuliPy, rel: str, f: _FilePy, n: ast.Call) -> list[tuple[str, ast.AST]]:
    """La funzione del progetto che la chiamata esegue: dello stesso file (anche self.nome) o di un file importato."""
    nome = py_nome(n.func) or ""
    corto = nome.split(".")[-1]
    if nome in (corto, f"self.{corto}", f"cls.{corto}") and corto in f.funzioni:
        return [(rel, f.funzioni[corto])]
    trovata = moduli.modulo(rel, py_completo(n.func, f.alias) or "") if nome.split(".")[0] in f.alias else None
    altro = moduli.file(trovata[0]) if trovata else None
    if trovata and altro and trovata[1] in altro.funzioni:
        return [(trovata[0], altro.funzioni[trovata[1]])]
    return []


_DECORATORE = re.compile(r"(?:^|\.)(?:route|get|post|put|patch|delete|websocket|api_route)$")


def _gestori_py(f: _FilePy) -> Iterator[ast.AST]:
    """Le funzioni che rispondono a chi chiama: route, do_GET e do_POST, il gestore passato a websockets.serve."""
    for n in tutti_i_nodi(f.albero):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if re.match(r"do_[A-Z]+$", n.name) or any(
                    isinstance(d, ast.Call) and _DECORATORE.search(py_nome(d.func) or "") for d in n.decorator_list):
                yield n
        elif isinstance(n, ast.Call) and (py_completo(n.func, f.alias) or "").endswith("websockets.serve") and n.args:
            gestore = f.funzioni.get((py_nome(n.args[0]) or "").split(".")[-1])
            if gestore:
                yield gestore


def _indirizzo_py(n: ast.Call, f: _FilePy) -> bool:
    """La chiamata apre il server su questo computer: ("127.0.0.1", porta), host="127.0.0.1", o app.run() di Flask."""
    def locale(v: ast.AST | None) -> bool:
        if isinstance(v, ast.Tuple) and v.elts:
            v = v.elts[0]
        if isinstance(v, ast.Name):
            v = next((a.value for a in f.albero.body if isinstance(a, ast.Assign) and py_nome(a.targets[0]) == v.id), None)  # type: ignore[union-attr]
        return isinstance(v, ast.Constant) and v.value in _LOCALI
    host = next((k.value for k in n.keywords if k.arg in ("host", "hostname", "bind")), None)
    if host is not None:
        return locale(host)
    if (py_nome(n.func) or "").endswith("app.run"):
        return "flask" in f.testo.lower() and not n.args
    return any(locale(a) for a in n.args[:3])


def _avvio_py(f: _FilePy) -> ast.Call | None:
    """La chiamata che apre il server su questo computer."""
    return next((n for n in tutti_i_nodi(f.albero) if isinstance(n, ast.Call)
                 and _INIZIA_PY.search(py_completo(n.func, f.alias) or "") and _indirizzo_py(n, f)), None)


def _gruppo_py(moduli: ModuliPy, rel: str) -> list[tuple[str, _FilePy]]:
    """Il file e quelli del progetto che importa, fino a due passaggi."""
    gruppo = [rel]
    for _ in range(2):
        gruppo += [x for r in list(gruppo) for x in moduli.importati(r) if x not in gruppo]
    return [(r, x) for r in dict.fromkeys(gruppo) if (x := moduli.file(r))]


def _server_py(moduli: ModuliPy, rel: str) -> Finding | None:
    f = moduli.file(rel)
    if f is None or not _SERVER_PY.search(f.testo) or _CONTROLLO_PY.search(f.testo):
        return None
    avvio = _avvio_py(f)
    if avvio is None:
        return None
    file = _gruppo_py(moduli, rel)
    if any(_CONTROLLO_PY.search(x.testo) for _, x in file):
        return None
    for r, x in file:
        for gestore in _gestori_py(x):
            fatto = _azione_py(moduli, r, gestore)
            if fatto:
                return _server_locale(rel, avvio.lineno, "websockets" in f.testo, *fatto)
    return None


def server_senza_controllo(ctx: ProjectContext) -> list[Finding]:
    """Un risultato per ogni file che apre un server locale. Con --changed si guardano solo i file dati."""
    js, py = ModuliJs(ctx), ModuliPy(ctx)
    out = []
    for rel in ctx.scan_files:
        if ctx.is_test_path(rel) or not rel.endswith((*_JS, ".py")) or rel.endswith((".min.js", ".d.ts")):
            continue
        testo = leggi(ctx.root / rel)
        if not testo or not (re.search(_QUI, testo) or "app.run(" in testo):
            continue
        if rel.endswith(".py"):
            trovato = _server_py(py, rel) if _SERVER_PY.search(testo) else None
        else:
            trovato = _server_js(js, rel) if _SERVER_JS.search(testo) else None
        if trovato:
            out.append(trovato)
    return out


# ================================================================= Electron: chi manda il messaggio
_IPC = re.compile(r"\bipcMain\s*\.\s*(?:handle|on|handleOnce|once)\s*\(")
_AZIONI_IPC = ((_SCRIVE_JS, _SCRIVE), (_LANCIA_JS, _LANCIA), (_APRE_JS, _APRE))
# `BrowserWindow.fromWebContents(event.sender)` dice da quale finestra arriva, ma non se la pagina e' quella dell'app
_MITTENTE = re.compile(r"\bsenderFrame\b|\bsender\s*(?:[!=]==?|\.\s*(?:getURL|id|mainFrame|hostWebContents|session)\b)|[!=]==?\s*[\w$.]+\.\s*sender\b"
                       r"|\.\s*getURL\s*\(\s*\)")


def _canali(moduli: ModuliJs, rel: str) -> Iterator[tuple[str, int, int, int]]:
    """(canale, posizione, da, a) di ogni ricevitore: ipcMain.handle("salva", ...) e, se il file ha una sua funzione che
    lo registra (`function gestisci(canale, fn) { ipcMain.handle(canale, ...) }`), le chiamate a quella."""
    js = moduli.js(rel)
    if js is None:
        return
    for m in _IPC.finditer(js.codice):
        args, _ = argomenti(js.codice, m.end() - 1)
        canale = stringa_js(args[0]) if args else None
        if canale is not None:
            yield canale, m.start(), m.end(), js.fine(m.end() - 1) - 1
            continue
        involucro = next((f for f in js.attorno(m.start()) if f.nome and args and re.search(rf"\b{re.escape(args[0].strip())}\b", f.parametri)), None)
        if involucro is None or _MITTENTE.search(moduli.testo(moduli.raggiunto(rel, involucro.da, involucro.a))):
            continue
        for c in re.finditer(rf"(?<![\w$.]){re.escape(involucro.nome)}\s*\(\s*(['\"`])([^'\"`\n]+)\1", js.codice):
            aperta = js.codice.index("(", c.start())
            yield c.group(2), c.start(), aperta + 1, js.fine(aperta) - 1


def ipc_senza_mittente(ctx: ProjectContext, testi: dict[str, str]) -> list[Finding]:
    """Un risultato per progetto, con l'elenco dei canali. Va chiamata solo se le finestre possono finire altrove."""
    moduli = ModuliJs(ctx)
    trovati: list[tuple[str, int, str, str]] = []  # (file, riga, canale, che cosa fa)
    for rel, testo in testi.items():
        if ctx.is_test_path(rel) or ctx.is_example_path(rel) or "ipcMain" not in testo:
            continue
        for canale, pos, da, a in _canali(moduli, rel):
            pezzi = moduli.raggiunto(rel, da, a, 2)
            fatto = moduli.azione(pezzi, _AZIONI_IPC)
            if fatto and not _MITTENTE.search(moduli.testo(pezzi)):
                trovati.append((rel, riga(moduli.js(rel).codice, pos), canale, fatto[0]))  # type: ignore[union-attr]
    if not trovati:
        return []
    rel, riga_, _, _ = trovati[0]
    elenco = ", ".join(dict.fromkeys(c for _, _, c, _ in trovati[:8])) + (" ..." if len(trovati) > 8 else "")
    fa = unisci(", ", dict.fromkeys(cosa for _, _, _, cosa in trovati))
    return [Finding(tool="electron", rule_id="electron-ipc-senza-mittente", severity=Severity.LOW, category=Category.SECURITY, path=rel,
                    line=riga_, cwe=["CWE-346"], message=M_(
                        "canali IPC che fanno cose sul computer ({fa}) senza guardare quale pagina chiama: {canali}. Le finestre "
                        "possono finire su un altro sito, e quel sito, con il preload della finestra, usa gli stessi canali. "
                        "Controllare event.senderFrame.url all'inizio di ogni gestore", canali=elenco, fa=fa))]
