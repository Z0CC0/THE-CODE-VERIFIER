"""Dove ascoltano i server web Python del progetto: per un file con le route, se tutti gli avvii che lo servono
ascoltano solo su questo computer (127.0.0.1, localhost, ::1). Serve a flow (punto 58 della 1.1.4): una richiesta
web che arriva solo da questo computer pesa un livello in meno.

Avvii letti:
- nel codice Python: uvicorn.run / uvicorn.Config (host predefinito 127.0.0.1), app.run di Flask, Quart e Sanic
  (127.0.0.1), SocketIO.run (127.0.0.1), waitress.serve e aiohttp web.run_app (tutta la rete se non si dice);
  hypercorn.asyncio.serve (host in una configurazione a parte: non leggibile); HTTPServer((host, porta), Gestore) e
  simili della libreria di Python;
- nelle righe di comando (script, Dockerfile, Procfile, launch.json, liste di argomenti in Python):
  uvicorn mod:app [--host H] (127.0.0.1), gunicorn e hypercorn mod:app [-b H:P] (127.0.0.1:8000).
Un host scritto in un modo che non si legge (una variabile, un'espressione) vale come tutta la rete. I collaudi
non contano: avviano server di prova.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from tcv.letture import leggi_testo
from tcv.letture import righe as righe_di

_COMANDI = ("uvicorn", "gunicorn", "hypercorn")
_SCRIPT = (".cmd", ".bat", ".ps1", ".sh", ".bash", ".zsh", ".json", ".toml", ".yml", ".yaml", ".ini", ".cfg",
           ".service", ".conf", ".env")
_NOMI = ("dockerfile", "procfile", "makefile", "containerfile")
_BERSAGLIO = re.compile(r"^[A-Za-z_][\w.]*:[A-Za-z_]\w*(?:\(\))?$")
_PEZZI = re.compile(r"[^\s\"'`,\[\](){}=]+")
_FINE_COMANDO = {"&&", "||", ";", "|", "&"}
_APP_CON_RUN = ("Flask", "Quart", "Sanic", "APIFlask", "SocketIO")
# chiamata -> (host predefinito, posizione dell'host tra gli argomenti o None); None: tutta la rete
_AVVII_PY = {
    "uvicorn.run": ("127.0.0.1", None), "uvicorn.main.run": ("127.0.0.1", None),
    "uvicorn.Config": ("127.0.0.1", 1), "uvicorn.config.Config": ("127.0.0.1", 1),
    "waitress.serve": (None, None), "aiohttp.web.run_app": (None, None),
    "hypercorn.asyncio.serve": ("", None), "hypercorn.trio.serve": ("", None),
}
# server della libreria di Python: l'indirizzo e' la coppia (host, porta), poi la classe che risponde
_SERVER_PY = {f"{m}.{c}" for m, classi in (("http.server", ("HTTPServer", "ThreadingHTTPServer")),
                                          ("socketserver", ("TCPServer", "ThreadingTCPServer"))) for c in classi}
MAX_BYTE = 512 * 1024


def host_locale(host: str | None) -> bool:
    """127.x, localhost, ::1 o un socket unix: si raggiunge solo da questo computer."""
    if not host:
        return False
    h = host.strip().lower()
    if h.startswith("unix:"):
        return True
    if h.startswith("["):
        h = h[1:].split("]", 1)[0]
    elif h.count(":") == 1:  # host:porta
        h = h.split(":", 1)[0]
    return h in ("localhost", "::1") or bool(re.fullmatch(r"127(?:\.\d{1,3}){3}", h))


@dataclass
class Avvio:
    file: str
    riga: int
    bersagli: list[str]  # i file Python serviti ([] = non trovati, piu' di uno = nome ambiguo)
    host: str  # come e' scritto, o il valore predefinito
    locale: bool

    @property
    def dove(self) -> str:
        return f"{self.file}:{self.riga}"


@dataclass
class _InfoPy:
    definiti: set[str] = field(default_factory=set)  # nomi definiti nel modulo (assegnati, def, class)
    da_dove: dict[str, tuple[str, str | None]] = field(default_factory=dict)  # nome -> (modulo, attributo)
    chiamati: dict[str, str] = field(default_factory=dict)  # nome -> ultima parte della chiamata che lo crea
    importati: set[str] = field(default_factory=set)  # moduli importati (nomi assoluti)
    classi: dict[str, ast.ClassDef] = field(default_factory=dict)


class Ascolti:
    """Gli avvii dei server web trovati nel progetto, e per ogni file chi lo serve."""

    def __init__(self, root, files: list[str], sources: dict[str, str], is_test=None):
        self.root = root
        self.sources = {r: t for r, t in sources.items() if not (is_test and is_test(r))}
        self.moduli = _moduli(sources)
        self._info: dict[str, _InfoPy | None] = {}
        self.avvii: list[Avvio] = []
        derivati = [f"{c}(" for t in self.sources.values() if "HTTPServer" in t or "TCPServer" in t
                    for c in re.findall(r"^[ \t]*class[ \t]+(\w+)\([^)]*(?:HTTP|TCP)Server\b", t, re.MULTILINE)]
        for rel, testo in self.sources.items():
            if any(c in testo for c in (*_COMANDI, "waitress", "aiohttp", ".run(", "HTTPServer", "TCPServer", *derivati)):
                self._avvii_python(rel, testo)
        gunicorn_conf = next((f for f in files if f in ("gunicorn.conf.py", "gunicorn_conf.py")), None)
        self._bind_gunicorn = _bind_da_conf(sources.get(gunicorn_conf, "")) if gunicorn_conf else None
        for rel in files:
            nome = PurePosixPath(rel).name.lower()
            if (is_test and is_test(rel)) or rel.endswith(".md"):
                continue
            if not (nome.endswith(_SCRIPT) or nome.startswith(_NOMI) or nome.startswith("docker-compose")):
                continue
            testo = leggi_testo(root / rel, MAX_BYTE)
            if testo and any(c in testo for c in _COMANDI):
                self._avvii_testo(rel, testo)

    # ------------------------------------------------------------------ chi serve un file
    def servito_solo_qui(self, rel: str) -> list[Avvio] | None:
        """Gli avvii che servono `rel`, se ce n'e' almeno uno e ascoltano tutti solo su questo computer; altrimenti
        None (nessun avvio trovato, uno su tutta la rete, o un avvio su tutta la rete di cui non si sa cosa serve)."""
        if any(not a.locale and not a.bersagli for a in self.avvii):
            return None
        diretti = [a for a in self.avvii if rel in a.bersagli]
        legati = diretti or [a for a in self.avvii if any(rel in self._importa(t) for t in a.bersagli)]
        if not legati or any(not a.locale for a in legati):
            return None
        certi = [a for a in legati if len(a.bersagli) == 1]  # un nome ambiguo non basta a dire che e' locale
        return certi or None

    def _info_di(self, rel: str) -> _InfoPy | None:
        if rel not in self._info:
            try:
                self._info[rel] = _leggi_info(ast.parse(self.sources.get(rel, "")), rel)
            except (SyntaxError, ValueError):
                self._info[rel] = None
        return self._info[rel]

    def _importa(self, rel: str) -> set[str]:
        info = self._info_di(rel)
        if info is None:
            return set()
        out = set()
        for m in info.importati:
            out.update(self._risolvi(m))
        return out

    # ------------------------------------------------------------------ Python
    def _avvii_python(self, rel: str, testo: str) -> None:
        try:
            albero = ast.parse(testo)
        except (SyntaxError, ValueError):
            return
        info = self._info[rel] = _leggi_info(albero, rel)
        for nodo in ast.walk(albero):
            self._comando_scritto(rel, nodo)
            if not isinstance(nodo, ast.Call):
                continue
            nome = _nome_pieno(nodo.func, info)
            if nome in _AVVII_PY:
                self._avvio_noto(rel, nodo, nome, info)
            elif nodo.args and self._e_server(nodo.func, rel, info):
                self._avvio_di_python(rel, nodo, info)
            elif (isinstance(nodo.func, ast.Attribute) and nodo.func.attr == "run"
                  and isinstance(nodo.func.value, ast.Name) and self._app_con_run(nodo.func.value.id, rel, info)):
                self._avvio_con_run(rel, nodo, info)

    def _comando_scritto(self, rel: str, nodo: ast.AST) -> None:
        """Una riga di comando scritta nel codice, come lista di parole o come testo con spazi."""
        if isinstance(nodo, (ast.List, ast.Tuple)):
            pezzi = [p for e in nodo.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)
                     for p in _PEZZI.findall(e.value)]
            self._da_comando(rel, nodo.lineno, pezzi)
        elif isinstance(nodo, ast.Constant) and isinstance(nodo.value, str) and " " in nodo.value:
            self._da_comando(rel, nodo.lineno, _PEZZI.findall(nodo.value))

    def _avvio_noto(self, rel: str, nodo: ast.Call, nome: str, info: _InfoPy) -> None:
        """uvicorn.run, waitress.serve e simili: l'app e l'indirizzo dagli argomenti, se no quello predefinito."""
        predefinito, pos = _AVVII_PY[nome]
        app = nodo.args[0] if nodo.args else _kw(nodo, "app")
        host = _kw(nodo, "host")
        if host is None and pos is not None and len(nodo.args) > pos:
            host = nodo.args[pos]
        if host is None and nome == "waitress.serve":
            host = _kw(nodo, "listen")
        if _kw(nodo, "uds") is not None:
            valore = "unix:"
        elif host is None:
            valore = predefinito
        else:
            valore = _testo_fisso(host)
        self._aggiungi(rel, nodo.lineno, self._bersagli(app, rel, info), valore)

    def _classe(self, nodo: ast.expr, rel: str, info: _InfoPy) -> tuple[ast.ClassDef | None, str, _InfoPy]:
        """La classe del progetto di cui parla un nome, con il file dove sta."""
        if isinstance(nodo, ast.Name) and nodo.id in info.classi:
            return info.classi[nodo.id], rel, info
        modulo, _, nome = _nome_pieno(nodo, info).rpartition(".")
        for f in self._risolvi(modulo) if modulo else ():
            altro = self._info_di(f)
            if altro is not None and nome in altro.classi:
                return altro.classi[nome], f, altro
        return None, rel, info

    def _e_server(self, nodo: ast.expr, rel: str, info: _InfoPy, passi: int = 0) -> bool:
        """HTTPServer, o una classe del progetto che viene da li' (`class Server(ThreadingHTTPServer)`)."""
        if _nome_pieno(nodo, info) in _SERVER_PY:
            return True
        classe, f, dove = self._classe(nodo, rel, info)
        return classe is not None and passi < 5 and any(self._e_server(b, f, dove, passi + 1) for b in classe.bases)

    def _avvio_di_python(self, rel: str, nodo: ast.Call, info: _InfoPy) -> None:
        """HTTPServer(("127.0.0.1", 8000), Gestore): il file del Gestore, o questo se la classe e' scritta in una funzione.
        Una classe che scrive l'indirizzo nel suo `__init__` lo passa a `super().__init__`."""
        classe, f, dove = self._classe(nodo.func, rel, info)
        for n in ast.walk(classe) if classe is not None and not isinstance(nodo.args[0], ast.Tuple) else ():
            if isinstance(n, ast.Call) and n.args and isinstance(n.func, ast.Attribute) and n.func.attr == "__init__" \
                    and isinstance(n.func.value, ast.Call) and getattr(n.func.value.func, "id", "") == "super":
                nodo, rel, info = n, f, dove
                break
        indirizzo = nodo.args[0]
        host = _testo_fisso(indirizzo.elts[0]) if isinstance(indirizzo, ast.Tuple) and indirizzo.elts else ""
        gestore = nodo.args[1] if len(nodo.args) > 1 else _kw(nodo, "RequestHandlerClass")
        self._aggiungi(rel, nodo.lineno, self._bersagli(gestore, rel, info) or [rel], host)

    def _avvio_con_run(self, rel: str, nodo: ast.Call, info: _InfoPy) -> None:
        """app.run(...) di Flask e simili, socketio.run(app, ...): senza host ascolta su 127.0.0.1."""
        ricevente = nodo.func.value.id
        socketio = info.chiamati.get(ricevente) == "SocketIO"
        app = (nodo.args[0] if nodo.args else _kw(nodo, "app")) if socketio else nodo.func.value
        host = _kw(nodo, "host")
        if host is None and nodo.args and not socketio:
            host = nodo.args[0]
        valore = "127.0.0.1" if host is None else _testo_fisso(host)
        self._aggiungi(rel, nodo.lineno, self._bersagli(app, rel, info), valore)

    def _app_con_run(self, nome: str, rel: str, info: _InfoPy) -> bool:
        if info.chiamati.get(nome) in _APP_CON_RUN:
            return True
        if nome in info.da_dove:  # importata: si guarda come la crea il modulo da cui viene
            modulo, attr = info.da_dove[nome]
            for f in self._risolvi(modulo):
                t = self.sources.get(f, "")
                if re.search(rf"^{re.escape(attr or nome)}\s*=\s*(?:\w+\.)*(?:{'|'.join(_APP_CON_RUN)})\(", t, re.M):
                    return True
        return False

    def _bersagli(self, nodo, rel: str, info: _InfoPy) -> list[str]:
        """Il file Python dell'app passata all'avvio."""
        if isinstance(nodo, ast.Call):
            nodo = nodo.func
        if isinstance(nodo, ast.Constant) and isinstance(nodo.value, str) and _BERSAGLIO.match(nodo.value):
            return self._risolvi(nodo.value.split(":", 1)[0])
        if isinstance(nodo, ast.Name):
            if nodo.id in info.da_dove:
                modulo, attr = info.da_dove[nodo.id]
                return self._risolvi(modulo)
            if nodo.id in info.definiti:
                return [rel]
        if isinstance(nodo, ast.Attribute) and isinstance(nodo.value, ast.Name):
            base = nodo.value.id
            if base in info.da_dove:
                modulo, attr = info.da_dove[base]
                return (self._risolvi(f"{modulo}.{attr}") if attr else []) or self._risolvi(modulo)
        return []

    # ------------------------------------------------------------------ righe di comando
    def _avvii_testo(self, rel: str, testo: str) -> None:
        righe = righe_di(testo)
        strutturato = rel.lower().endswith((".json", ".toml", ".yml", ".yaml"))
        for n, riga in enumerate(righe, 1):
            if not any(c in riga for c in _COMANDI):
                continue
            if strutturato:  # una lista di argomenti puo' andare a capo: fino alla parentesi che la chiude
                seguito = "\n".join(righe[n - 1:n + 8])
                inizio = min((seguito.find(c) for c in _COMANDI if c in seguito), default=0)
                fine = min((i for i in (seguito.find("]", inizio), seguito.find("}", inizio)) if i >= 0),
                           default=len(seguito))
                seguito = seguito[:fine]
            else:  # uno script: la riga, piu' quelle dopo se finisce con \ ^ o ` (continua a capo)
                pezzi, k = [riga], n
                while pezzi[-1].rstrip().endswith(("\\", "^", "`")) and k < len(righe):
                    pezzi.append(righe[k])
                    k += 1
                seguito = "\n".join(pezzi)
            self._da_comando(rel, n, _PEZZI.findall(seguito), solo_il_primo=True)

    def _da_comando(self, rel: str, riga: int, pezzi: list[str], solo_il_primo: bool = False) -> None:
        for i, p in enumerate(pezzi):
            comando = PurePosixPath(p.replace("\\", "/")).name.lower().removesuffix(".exe")
            if comando not in _COMANDI:
                continue
            bersaglio, hosts, ignoto = None, [], False
            for j in range(i + 1, min(i + 20, len(pezzi))):
                t, dopo = pezzi[j], (pezzi[j + 1] if j + 1 < len(pezzi) else "")
                if t in _FINE_COMANDO:
                    break
                if (comando == "uvicorn" and t == "--host") or (comando != "uvicorn" and t in ("-b", "--bind")):
                    hosts.append(dopo)
                elif t == "--uds":
                    hosts.append("unix:")
                elif t in ("--fd", "-c", "--config", "--env-file"):
                    ignoto = True
                elif bersaglio is None and _BERSAGLIO.match(t):
                    bersaglio = t
            if bersaglio is None:  # non e' un avvio (import uvicorn, un testo che lo nomina)
                continue
            if ignoto:
                hosts = [""]
            elif not hosts:
                hosts = [self._bind_gunicorn if comando == "gunicorn" and self._bind_gunicorn is not None
                         else "127.0.0.1"]
            self._aggiungi(rel, riga, self._risolvi(bersaglio.split(":", 1)[0]), ", ".join(hosts),
                           locale=all(host_locale(h) for h in hosts))
            if solo_il_primo:
                return

    # ------------------------------------------------------------------ comune
    def _aggiungi(self, rel: str, riga: int, bersagli: list[str], host: str | None, locale: bool | None = None):
        host = host or ""
        a = Avvio(rel, riga, bersagli, host or "?", host_locale(host) if locale is None else locale)
        if not any(x.file == a.file and x.riga == a.riga and x.bersagli == a.bersagli for x in self.avvii):
            self.avvii.append(a)

    def _risolvi(self, modulo: str) -> list[str]:
        if modulo in self.moduli:
            return [self.moduli[modulo]]
        return sorted(r for m, r in self.moduli.items() if m.endswith("." + modulo))


def _moduli(sources: dict[str, str]) -> dict[str, str]:
    out = {}
    for rel in sources:
        parti = list(PurePosixPath(rel).with_suffix("").parts)
        if parti and parti[-1] == "__init__":
            parti.pop()
        if parti:
            out[".".join(parti)] = rel
    return out


def _leggi_info(albero: ast.Module, rel: str) -> _InfoPy:
    info = _InfoPy()
    pacchetto = list(PurePosixPath(rel).parent.parts)
    for nodo in ast.walk(albero):
        if isinstance(nodo, ast.ClassDef):
            info.classi.setdefault(nodo.name, nodo)
        elif isinstance(nodo, ast.Import):
            for a in nodo.names:
                info.importati.add(a.name)
                info.da_dove[a.asname or a.name.split(".")[0]] = (a.name if a.asname else a.name.split(".")[0], None)
        elif isinstance(nodo, ast.ImportFrom):
            base = nodo.module or ""
            if nodo.level:
                su = pacchetto[:len(pacchetto) - (nodo.level - 1)] if nodo.level > 1 else pacchetto
                base = ".".join([*su, *([base] if base else [])])
            for a in nodo.names:
                info.da_dove[a.asname or a.name] = (base, a.name)
                info.importati.add(base)
                info.importati.add(f"{base}.{a.name}" if base else a.name)
    for nodo in albero.body:
        if isinstance(nodo, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            info.definiti.add(nodo.name)
        elif isinstance(nodo, (ast.Assign, ast.AnnAssign)):
            bersagli = nodo.targets if isinstance(nodo, ast.Assign) else [nodo.target]
            for b in bersagli:
                if isinstance(b, ast.Name):
                    info.definiti.add(b.id)
                    if isinstance(nodo.value, ast.Call):
                        f = nodo.value.func
                        info.chiamati[b.id] = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
    return info


def _nome_pieno(nodo, info: _InfoPy) -> str:
    """uvicorn.run, anche scritto run (from uvicorn import run) o uv.run (import uvicorn as uv)."""
    parti = []
    while isinstance(nodo, ast.Attribute):
        parti.append(nodo.attr)
        nodo = nodo.value
    if not isinstance(nodo, ast.Name):
        return ""
    if nodo.id in info.da_dove:
        modulo, attr = info.da_dove[nodo.id]
        testa = f"{modulo}.{attr}" if attr else modulo
    else:
        testa = nodo.id
    return ".".join([testa, *reversed(parti)])


def _testo_fisso(nodo) -> str:
    """Il testo scritto nel codice; "" se l'indirizzo viene da una variabile o da un calcolo."""
    return nodo.value if isinstance(nodo, ast.Constant) and isinstance(nodo.value, str) else ""


def _kw(nodo: ast.Call, nome: str):
    return next((k.value for k in nodo.keywords if k.arg == nome), None)


def _bind_da_conf(testo: str) -> str:
    """bind di gunicorn.conf.py; "" se c'e' ma non si legge (vale come tutta la rete)."""
    m = re.search(r"^bind\s*=\s*\[?\s*[\"']([^\"']+)[\"']\s*\]?\s*$", testo, re.M)
    if m:
        return m.group(1)
    return "" if re.search(r"^bind\s*=", testo, re.M) else "127.0.0.1:8000"
