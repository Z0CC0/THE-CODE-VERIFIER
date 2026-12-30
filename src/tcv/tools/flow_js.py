"""Built-in data-flow analysis for JavaScript and TypeScript, across functions, callbacks, classes and files.

The same idea as `flow` (Python): data that comes from outside (web requests in Express, Koa, Fastify and Next.js,
Electron IPC messages and functions exposed by a preload, the page address, network responses, the command line,
Discord messages and events reaching a plugin of a modified client such as Vencord)
is followed until it reaches an operation that can be abused: shell commands, eval, SQL text, file paths,
addresses to contact or to open, redirects, HTML.

The files are read by @babel/parser, installed by `tcv setup --only flow-js` in a folder of THE CODE VERIFIER,
through a small Node script shipped with TCV (rules/flow-js.mjs) that writes a simplified tree; the project code
is never run. The analysis is here: every function gets a summary (which parameters reach a dangerous operation,
the return value, the attributes it stores, the callbacks it calls with its parameters) recomputed until nothing
changes, so chains through several modules (CommonJS and ESM, `require` and `import`) are followed whatever their
length. Callbacks given to known APIs (route handlers, ipcMain.handle, then, map, event listeners) receive the
data the API passes them; nested functions see the variables of the function around them.

It is static and approximate: no aliasing between variables, dynamic property names and calls decided at run time
are not followed, library functions are assumed to return data derived from their arguments.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Iterable
from pathlib import Path, PurePosixPath
from typing import Any

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.lingua import M_, N_, tr
from tcv.models import Category, Finding, ToolState
from tcv.runner import first_line, run, which
from tcv.tools.base import Tool, ToolFailure
from tcv.tools.flow_base import (
    SQL_TEXT,
    Param,
    Source,
    _cut,
    merge_envs,
)
from tcv.tools.flow_deboli import (
    CARICATO,
    FORZATO,
    LETTO,
    PROTOCOLLO,
    SOLO_TESTO,
    Debole,
    comuni,
    debole,
    note,
    per_chi_chiama,
    racconto,
    unite,
)
from tcv.tools.flow_js_base import (
    ALL,
    GLOBAL_OBJECTS,
    HTML_HELPER,
    HTML_TEXT,
    LAMBDA,
    MARKERS,
    MAX_PARAMS,
    MSGEVENT,
    REQUEST,
    RESPONSE,
    Class,
    Env,
    Function,
    Module,
    Node,
    Step,
    Summary,
    Value,
    _constant,
    _dotted,
    _empty,
    _is_location,
    _param_name,
    _pattern_names,
    _root,
    _safe_param,
    _special,
    _text,
    join,
    shape,
    trim,
)
from tcv.tools.flow_js_controlli import ControlliJS
from tcv.tools.flow_js_librerie import LibrerieJS
from tcv.tools.flow_js_operazioni import (
    API_FILE,
    CARICATI,
    CLEAN_ATTRS,
    CONVERTONO,
    CWE,
    DECORATORI,
    DECORATORI_LIB,
    DECORATORI_TESTO,
    DOCUMENT_ATTRS,
    EVENTO_LAMBDA,
    EXITS,
    HANDLERS,
    KOA_ATTRS,
    LOCATION_ATTRS,
    MESSAGE,
    MONGO,
    MONGO_PULITO,
    NOMI_COMUNI,
    NON_DA_QUI,
    PAGE_FILE,
    PROTO_GUARD,
    REQ_ATTRS,
    ROTTE_DECORATE,
    SCELTI_DAL_SERVER,
    SEVERITY,
    SOLO_TESTI,
    SVELTE_FILE,
    OperazioniJS,
)
from tcv.tools.flow_testi import NIENTE

SCRIPT = Path(__file__).resolve().parent.parent / "rules" / "flow-js.mjs"
JS_EXT = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts")
SKIP_DIRS = {"out", ".next", ".nuxt", ".output", "coverage", "vendor", "bower_components", "storybook-static",
             ".svelte-kit", ".turbo", ".cache", ".parcel-cache", "__snapshots__"}
MAX_FILE_BYTES = 512 * 1024
MAX_LINE = 5000          # a longer line: minified or generated code
MAX_FILES = 4000
MAX_ROUNDS = 12
MAX_SECONDS = 240        # analysis time; past it the results found so far are kept
MAX_INLINE = 8           # nested functions walked inside the function that contains them
MAX_UNIT_STEPS = 200_000  # statements walked for one function (nested ones included) before giving up on it

_DOPO_IL_SITO = frozenset({"url", "redirect", "external", PROTOCOLLO})     # cio' che sta dopo il sito non lo cambia


class TooLong(Exception):
    """One function asked for too much work (or the time is over): its summary stays as it was."""


# ------------------------------------------------------------------ values


# ------------------------------------------------------------- the project


class Resolver:
    """Finds the file of `import "./x"` or of an alias of tsconfig.json (`@utils/x`). `versioni`: pacchetto -> versione
    principale scritta nei package.json del progetto."""

    def __init__(self, files: Iterable[str], configs: dict[str, dict] | None = None, versioni: dict[str, int] | None = None):
        self.versioni = versioni or {}
        self.files = set(files)
        self.configs = []  # (folder, baseUrl folder, [(prefix, suffix, targets)])
        for path, data in (configs or {}).items():
            opts = data.get("compilerOptions") if isinstance(data, dict) else None
            if not isinstance(opts, dict):
                continue
            folder = str(PurePosixPath(path).parent)
            folder = "" if folder == "." else folder
            base = _norm(f"{folder}/{opts.get('baseUrl') or '.'}") if folder else _norm(str(opts.get("baseUrl") or "."))
            aliases = []
            for pattern, targets in (opts.get("paths") or {}).items():
                if isinstance(targets, list):
                    prefix, star, suffix = str(pattern).partition("*")
                    aliases.append((prefix, suffix if star else None, [str(t) for t in targets]))
            aliases.sort(key=lambda a: -len(a[0]))
            self.configs.append((folder, base, aliases, "baseUrl" in opts))
        self.configs.sort(key=lambda c: -len(c[0]))

    def resolve(self, spec: str, importer: str) -> str | None:
        if spec.startswith("."):
            return self._file(_norm(f"{PurePosixPath(importer).parent}/{spec}"))
        for folder, base, aliases, has_base in self.configs:
            if folder and not importer.startswith(folder + "/"):
                continue
            for prefix, suffix, targets in aliases:
                if suffix is None and spec != prefix:
                    continue
                if suffix is not None and not (spec.startswith(prefix) and spec.endswith(suffix)
                                               and len(spec) >= len(prefix) + len(suffix)):
                    continue
                middle = spec[len(prefix):len(spec) - len(suffix)] if suffix is not None else ""
                for t in targets:
                    found = self._file(_norm(f"{base}/{t.replace('*', middle)}"))
                    if found:
                        return found
            if has_base:
                found = self._file(_norm(f"{base}/{spec}"))
                if found:
                    return found
            break
        return None

    def _file(self, base: str) -> str | None:
        base = base.removeprefix("./")
        stem = re.sub(r"\.[cm]?jsx?$", "", base)
        for cand in (base, *(base + e for e in JS_EXT), *(stem + e for e in (".ts", ".tsx", ".mts", ".cts")),
                     *(f"{base}/index{e}" for e in JS_EXT)):
            if cand in self.files:
                return cand
        return None


def _norm(path: str) -> str:
    parts: list[str] = []
    for p in path.replace("\\", "/").split("/"):
        if p in ("", "."):
            continue
        if p == "..":
            if parts and parts[-1] != "..":
                parts.pop()
            else:
                parts.append("..")
        else:
            parts.append(p)
    return "/".join(parts)


def lib_name(spec: str) -> str:
    spec = spec.removeprefix("node:")
    if spec in ("fs/promises",):
        return "fs.promises"
    if spec in ("path/posix", "path/win32"):
        return "path"
    if spec.startswith("electron/"):
        return "electron"
    if spec.startswith("@"):
        return spec
    return spec.replace("/", ".")


class Analysis:
    def __init__(self, files: dict[str, dict], resolver: Resolver | None = None):
        self.resolver = resolver or Resolver(files)
        self.versioni = self.resolver.versioni
        self.modules: dict[str, Module] = {}
        self.functions: dict[str, Function] = {}
        self.classes: dict[str, Class] = {}
        self.attrs: dict[tuple, Value] = {}
        self.globals: dict[tuple, Value] = {}
        self.exports: dict[tuple, Value] = {}
        self.seeds: dict[tuple, Value] = {}
        self.hits: dict[tuple, tuple] = {}
        self.dopo: dict[tuple, Debole] = {}     # (operazione, file, riga) -> il controllo che arriva dopo
        self.classi_per_nome: dict[tuple[str, str], str] = {}
        self._per_nome: dict[tuple[str, str], list[str]] | None = None
        self.changed: set[tuple] = set()
        self.reads: dict[str, set] = {}
        self.wanted: set[str] = set()
        self.walked: set[str] = set()
        self.too_deep: set[str] = set()
        self.too_long: set[str] = set()
        self.interrupted = False
        self._su_disco: bool | None = None
        self.proto_guard: dict[int, bool] = {}  # funzione -> si difende gia' dalla prototype pollution
        self.deadline = float("inf")
        self.steps = 0
        handlers = [f for path, data in files.items() for f in self._file(path, data)]
        for mod in self.modules.values():
            self._prepass(mod)
        librerie = set().union(*(m.librerie for m in self.modules.values())) if self.modules else set()
        self.mongo = bool(librerie & MONGO) and not librerie & MONGO_PULITO
        self.pipe = any(imp[1] in ("@nestjs/common.ValidationPipe", "nestjs-zod.ZodValidationPipe")
                        for m in self.modules.values() for imp in m.imports.values() if imp[0] == "lib")
        self._dalla_finestra(handlers)

    def _file(self, path: str, data: dict) -> list[Function]:
        """Le funzioni e le classi di un file; restituisce quelle che ricevono un evento di ipcMain."""
        mod = self.modules[path] = Module(path, data.get("b") or [], direttive=data.get("d") or [])
        handlers: list[Function] = []
        for i, f in enumerate(data.get("f") or []):
            name, flags, parent, cls, kind, static, params, body, line, *altro = f
            fid = f"{path}#{i}"
            self.functions[fid] = Function(
                fid, mod, name, bool(flags & 2), f"{path}#{parent}" if parent >= 0 else None,
                f"{path}#c{cls}" if cls >= 0 else None, kind or "", bool(static), params or [], body or [], line,
                altro[0] if altro else None, bool(flags & 16))
            if flags & 8 and parent < 0 and name:
                handlers.append(self.functions[fid])
        for i, c in enumerate(data.get("c") or []):
            self._class(f"{path}#c{i}", mod, c)
        return handlers

    def _dalla_finestra(self, handlers: list[Function]) -> None:
        """export function f(event: IpcMainInvokeEvent, ...): registered by ipcMain.handle somewhere, the other
        parameters come from the page (plugins of Vencord, tables of handlers)."""
        exported = {path: _exported_names(mod.body) for path, mod in self.modules.items()}
        for fn in handlers:
            if fn.name in exported[fn.module.path]:
                src = Value({Source("ipc", M_("messaggio dalla finestra (parametri di {nome})", nome=fn.name),
                                    fn.module.path, fn.line): (frozenset(), ())})
                for k in range(1, min(len(fn.params), MAX_PARAMS)):
                    self.seeds[(fn.fid, k)] = src

    def nomi_dei_caricati(self) -> bool:
        """Il progetto sceglie da se' il nome dei file caricati (multer.diskStorage): puo' essere quello che arriva."""
        if self._su_disco is None:
            corpi = [m.body for m in self.modules.values() if "multer" in m.librerie]
            corpi += [f.body for f in self.functions.values() if "multer" in f.module.librerie]
            self._su_disco = any("diskStorage" in json.dumps(b) for b in corpi)
        return self._su_disco

    def _class(self, cid: str, mod: Module, data: list) -> None:
        name, base, members, parent, line = data
        cls = Class(cid, mod, name, base, f"{mod.path}#{parent}" if parent >= 0 else None, line)
        for m in members:
            if m[0] == "m" and m[1]:
                fid = f"{mod.path}#{m[5]}"
                table = cls.statics if m[4] else cls.getters if m[3] == "get" else cls.methods
                if m[3] != "set":
                    table[m[1]] = fid
            elif m[0] == "f" and m[1]:
                (cls.static_fields if m[3] else cls.fields).append((m[1], m[4]))
                if len(m) > 5 and m[5]:
                    cls.tipi[m[1]] = m[5]
            elif m[0] == "sb":
                cls.blocks.append(m[1])
        self.classes[cid] = cls
        if name:
            self.classi_per_nome.setdefault((mod.path, name), cid)

    def classe_di(self, nome: str | None, mod: Module, passi: int = 0) -> str | None:
        """La classe del progetto con quel nome, vista da un file (anche importata solo come tipo)."""
        if not nome or passi > 5:
            return None
        if (mod.path, nome) in self.classi_per_nome:
            return self.classi_per_nome[(mod.path, nome)]
        imp = mod.imports.get(nome)
        dove = (imp[1], imp[2]) if imp and imp[0] == "mod" else mod.tipi.get(nome) or mod.reexports.get(nome)
        if dove and dove[0] in self.modules:
            altro = self.modules[dove[0]]
            if dove[1] == "default":
                nomi = [st[3] or st[2][0] for st in altro.body if st[0] == "expdef" and st[2] and st[2][0] == "class"]
                return self.classi_per_nome.get((altro.path, nomi[0])) if nomi else None
            return self.classe_di(dove[1], altro, passi + 1)
        return next((c for t in mod.star if t in self.modules and (c := self.classe_di(nome, self.modules[t], passi + 1))), None)

    def metodo_unico(self, nome: str, vicino: Module) -> str | None:
        """Il metodo con quel nome, se ce n'e' uno solo nello stesso file o nel progetto e il nome non e' di quelli che
        hanno anche i testi, le liste o le librerie: serve quando l'oggetto arriva da un framework."""
        if self._per_nome is None:
            self._per_nome = {}
            for f in self.functions.values():
                if f.cls and f.kind == "method" and f.name and f.name not in NOMI_COMUNI:
                    for dove in ("", f.module.path):
                        self._per_nome.setdefault((dove, f.name), []).append(f.fid)
        for dove in (vicino.path, ""):
            trovati = self._per_nome.get((dove, nome), [])
            if len(trovati) == 1:
                return trovati[0]
        return None

    def _prepass(self, mod: Module) -> None:
        """Imports and re-exports (fixed before running), and the handlers that frameworks call."""
        for st in mod.body:
            kind = st[0]
            if kind in ("imp", "impt"):
                target = self.resolver.resolve(st[2], mod.path)
                if target:
                    mod.tipi.update({local: (target, imported) for local, imported in (st[3] if kind == "impt" else st[4] if len(st) > 4 else ())})
                elif kind == "imp":
                    mod.librerie.add(st[2].removeprefix("node:"))
                for local, imported in st[3] if kind == "imp" else ():
                    if target:
                        mod.imports[local] = ("mod", target, imported)
                    else:
                        base = lib_name(st[2])
                        mod.imports[local] = ("lib", base if imported in ("default", "*") else f"{base}.{imported}")
            elif kind == "exp" and st[4]:
                target = self.resolver.resolve(st[4], mod.path)
                for local, exported in st[3]:
                    if target:
                        mod.reexports[exported] = (target, local)
            elif kind == "expall":
                target = self.resolver.resolve(st[2], mod.path)
                if target:
                    mod.star.append(target)
            else:
                self._costanti_di(mod, st[2] if kind == "exp" else st)
        self._framework_seeds(mod)

    def _costanti_di(self, mod: Module, st: Node) -> None:
        """I `const` del file (e i nomi in maiuscolo), e i pacchetti caricati con require."""
        for pat, init in st[2] if st and st[0] == "var" else ():
            if pat and pat[0] == "id" and init and (st[3:] == ["const"] or pat[2].isupper()):
                mod.costanti[pat[2]] = init
            while init and init[0] in ("mem", "call") and init[2] and init[2][0] in ("mem", "call"):
                init = init[2]
            if init and init[0] == "mem":
                init = init[2]
            if init and init[0] == "call" and _dotted(init[2]) == "require" and init[3] and (spec := _text(init[3][0])):
                mod.librerie.add(spec.removeprefix("node:"))

    def _framework_seeds(self, mod: Module) -> None:
        """Le funzioni che chiama il framework: GET/POST di Next.js, SvelteKit e Astro, l'export predefinito di pages/api,
        getServerSideProps, loader e action di Remix, le azioni del server, handler di una funzione nel cloud."""
        web_params = Value({Source("web", M_("parametri dell'indirizzo (params)"), mod.path, 1): (frozenset({"nosql"}), ())})
        rotta = Value(name=REQUEST, props={"params": web_params, "request": Value(name=REQUEST)})
        for name, fid in self._esportate(mod):
            fn = self.functions[fid]
            primo = fn.params[0] if fn.params else None
            if name in HANDLERS and primo:
                if primo[0] == "opat" or SVELTE_FILE.search(mod.path):    # ({ request, params, url }) => ...
                    self.seeds[(fid, 0)] = Value(props={**(rotta.props or {}), "url": web_params, "cookies": web_params})
                else:
                    self.seeds[(fid, 0)] = Value(name=REQUEST)
                    self.seeds[(fid, 1)] = Value(web_params.labels, props={"params": web_params})
            elif name == "default" and API_FILE.search(mod.path):
                self.seeds[(fid, 0)] = Value(name=REQUEST)
            elif name in ("getServerSideProps", "generateMetadata") and PAGE_FILE.search(mod.path):
                self.seeds[(fid, 0)] = Value(web_params.labels, name="@nextctx")
            elif name in ("loader", "action") and primo and "request" in _opat_keys(primo):
                self.seeds[(fid, 0)] = rotta
            elif name == "handler" and primo and _param_name(primo) in ("event", "evt", "_event"):
                self.seeds[(fid, 0)] = Value(name=LAMBDA)
            elif fn.azione or "use server" in mod.direttive:
                src = Value({Source("web", M_("parametri di un'azione del server ({nome})", nome=name), mod.path, fn.line): (
                    frozenset({FORZATO}), ())})
                for k in range(min(len(fn.params), MAX_PARAMS)):
                    self.seeds[(fid, k)] = src

    def _esportate(self, mod: Module) -> list[tuple[str, str]]:
        """Le funzioni che il file offre: (nome, funzione), con export di ESM e con exports.nome = di CommonJS."""
        def fid_of(node) -> str | None:
            return f"{mod.path}#{node[2]}" if node and node[0] == "fn" else None

        found: list[tuple[str, str]] = []
        for st in mod.body:
            d = st[2] if st[0] in ("exp", "expr", "expdef") else None
            if not d:
                continue
            if st[0] == "exp" and d[0] == "fndecl" and d[3]:
                found.append((d[3], f"{mod.path}#{d[2]}"))
                continue
            offerti: list[tuple[str, Node]] = []
            if st[0] == "exp" and d[0] == "var":
                offerti = [(p[2], init) for p, init in d[2] if p and p[0] == "id"]
            elif st[0] == "expdef":     # export default { async fetch(request, env) {...} }
                offerti = [("GET", p[3]) for p in d[2] if p[0] == "p" and p[1] == "fetch"] if d[0] == "obj" else [("default", d)]
            elif st[0] == "expr" and d[0] == "assign" and (_dotted(d[3]) or "").startswith(("exports.", "module.exports.")):
                offerti = [((_dotted(d[3]) or "").rpartition(".")[2], d[4])]
            found += [(nome, f) for nome, nodo in offerti if (f := fid_of(nodo))]
        return found

    # ------------------------------------------------------------ fixed point
    def run(self, max_seconds: float = MAX_SECONDS) -> None:
        start = time.monotonic()
        self.deadline = start + max_seconds
        units: list[tuple[str, Module, Function | None]] = [(f"<module> {m.path}", m, None)
                                                              for m in self.modules.values()]
        units += [(f.fid, f.module, f) for f in self.functions.values() if f.parent is None]
        listed = {u[0] for u in units}
        before: set | None = None
        for _ in range(MAX_ROUNDS):
            self.changed = set()
            for name, mod, fn in list(units):
                if before is not None and not (self.reads.get(name, set()) & (before | self.changed)):
                    continue
                if time.monotonic() > self.deadline:
                    self.interrupted = True
                    return
                walker = Walker(self, mod, fn)
                self._guard(name, walker.function if fn else walker.module)
                if self.interrupted:
                    return
                self.reads[name] = walker.reads
                if fn:
                    self.walked.add(fn.fid)
            for fid in sorted(self.wanted - listed):
                units.append((fid, self.functions[fid].module, self.functions[fid]))
                listed.add(fid)
                self.changed.add(("new", fid))
                self.reads[fid] = {("new", fid)}
            if not self.changed:
                return
            before = self.changed

    def _guard(self, name: str, step) -> None:
        if name in self.too_deep or name in self.too_long:
            return
        self.steps = 0
        try:
            step()
        except RecursionError:
            self.too_deep.add(name)
        except TooLong:
            if time.monotonic() > self.deadline:
                self.interrupted = True
            else:
                self.too_long.add(name)

    def tick(self) -> None:
        self.steps += 1
        if self.steps > MAX_UNIT_STEPS or (not self.steps % 4096 and time.monotonic() > self.deadline):
            raise TooLong

    def want(self, fid: str) -> None:
        if fid not in self.wanted and self.functions[fid].parent is not None:
            self.wanted.add(fid)

    def merge_into(self, table: dict, key, value: Value, fact: tuple) -> None:
        value = trim(value.sources())
        old = table.get(key)
        new = join([old, value]) if old is not None else value
        if old is None or shape(old) != shape(new):
            table[key] = new
            if old is not None or new.labels or new.funcs or new.name or new.cls or new.ctor or new.props:
                self.changed.add(fact)

    def report(self, origin: Source, kind: str, path: str, line: int, trace: tuple, deboli: frozenset = frozenset()) -> None:
        sev = SEVERITY[kind].get(origin.who)
        if sev is None:
            return
        key = (kind, path, line)
        old = self.hits.get(key)
        if old is None or (sev.rank, -len(trace)) > (SEVERITY[kind][old[0].who].rank, -len(old[1])):
            self.hits[key] = (origin, trace, note(deboli))

    def export_value(self, path: str, name: str, reads: set, depth: int = 0) -> Value:
        if depth > 8:
            return Value()
        if name == "*":
            return Value(name=f"@mod:{path}")
        reads.add(("export", path, name))
        found = self.exports.get((path, name))
        mod = self.modules.get(path)
        if found is None and mod is not None:
            if name in mod.reexports:
                target, local = mod.reexports[name]
                found = self.export_value(target, local, reads, depth + 1)
            elif name != "default":
                for target in mod.star:
                    v = self.export_value(target, name, reads, depth + 1)
                    if v.labels or v.funcs or v.name or v.ctor or v.props:
                        found = v
                        break
        if found is None:
            reads.add(("export", path, "*"))
            whole = self.exports.get((path, "*"))
            if whole is not None:
                found = whole if name == "default" else (whole.props or {}).get(name)
        return found or Value()


# ------------------------------------------------------------------- walker


def _merge_env(envs: list[Env | None]) -> Env | None:
    out = merge_envs(envs, join)
    if out is not None:  # `req.query.x` controllato su una strada sola: sulle altre vale ancora il valore di prima
        vive = [e for e in envs if e is not None]
        for n in [n for n in out if "." in n and any(n not in e for e in vive)]:
            del out[n]
    return out


class Walker(ControlliJS, OperazioniJS, LibrerieJS):
    """Walks one function (or the top level of a module). A nested function is walked inside the one that
    contains it (`parent`), seeing its variables; what it finds about their parameters goes in their summary."""

    def __init__(self, an: Analysis, mod: Module, fn: Function | None, parent: Walker | None = None,
                 depth: int = 0):
        self.an, self.mod, self.fn, self.parent, self.depth = an, mod, fn, parent, depth
        self.summary: Summary = parent.summary if parent else Summary()
        self.reads: set = parent.reads if parent else set()
        self.returns = Value()
        self.loops: list[list[Env]] = []
        self.params: set[str] = set(parent.params) if parent else set()
        self.prepara(parent)
        self.stack: set[str] = set(parent.stack) if parent else set()
        self.top = fn is None
        if fn:
            self.stack.add(fn.fid)

    # ------------------------------------------------------------- entries
    def module(self) -> None:
        env: Env = {}
        self.block(self.mod.body, env, hoist=True)

    def function(self) -> None:
        fn = self.fn
        if fn is None:
            return
        env: Env = {}
        self._this(fn, env)
        for i, p in enumerate(fn.params[:MAX_PARAMS]):
            v = join([_param_value(p, i), self._dichiarato(fn, i), self.seed(fn.fid, i)])
            if p and p[0] == "def" and _riga_di_comando(p[3]):   # function main(argv = process.argv.slice(2)): vedi flow
                v = v.cleaned(NON_DA_QUI)
            self.bind_param(p, v, env)
        env["arguments"] = join(env.get(_param_name(p) or "", Value()) for p in fn.params)
        fine = self.block(fn.body, env, hoist=True)
        if fine is not None:
            self.verita(None, fine)
        self.summary.returns = self.returns
        if self.summary.key() != fn.summary.key():
            fn.summary = self.summary
            self.an.changed.add(("function", fn.fid))

    def _dichiarato(self, fn: Function, i: int) -> Value:
        """Cio' che i decoratori e il tipo dicono di un parametro: `@Query('q') q`, `private servizio: Servizio`."""
        p = ((fn.dichiarato or {}).get("p") or [])
        if i >= len(p):
            return Value()
        decoratori, tipo = p[i]
        classe = self.an.classe_di(tipo, fn.module)
        for nome, testo, altri in decoratori:
            imp = fn.module.imports.get(nome)
            if nome is None or not imp or imp[0] != "lib" or not imp[1].startswith(DECORATORI_LIB):
                continue
            if nome in ("Req", "Request", "request"):
                return Value(name=REQUEST)
            if nome in ("Res", "Response", "response"):
                return Value(name=RESPONSE)
            if nome in DECORATORI:
                if CONVERTONO & set(altri):
                    return Value()
                prove = {"nosql"} if nome in DECORATORI_TESTO or (self.an.pipe and classe) else set()
                prove |= set() if self.an.pipe or altri[0 if testo is None else 1:] else {FORZATO}
                cosa = M_("parametro della richiesta (@{nome})", nome=nome + (f"('{testo}')" if testo else "()"))
                return self._src("web", cosa, fn.line, frozenset(prove))
        return Value(cls=classe) if classe and self.an.classes[classe].methods else Value()

    def _this(self, fn: Function, env: Env) -> None:
        if fn.cls:
            env["this"] = Value(ctor=fn.cls) if fn.static else Value(cls=fn.cls)
        elif not fn.arrow:
            env.pop("this", None)

    def seed(self, fid: str, index: int) -> Value:
        self.reads.add(("seed", fid))
        return self.an.seeds.get((fid, index), Value())

    def inline(self, fid: str, env: Env, seeds: dict[int, Value]) -> Value:
        """Walk a nested function where it is defined, with the variables around it."""
        fn = self.an.functions[fid]
        if self.depth >= MAX_INLINE or fid in self.stack:
            self.an.want(fid)
            return Value()
        child = Walker(self.an, fn.module, fn, self, self.depth + 1)
        inner = dict(env)
        if fn.cls:
            child._this(fn, inner)
        elif not fn.arrow:
            inner.pop("this", None)
        for i, p in enumerate(fn.params[:MAX_PARAMS]):
            v = join([seeds.get(i), self.seed(fid, i)])
            child.bind_param(p, self._promesso(v, p, fn.line) if _safe_param(p) else v, inner)
        if not fn.arrow:
            inner["arguments"] = join(inner.get(_param_name(p) or "", Value()) for p in fn.params)
        child.block(fn.body, inner, hoist=True)
        return child.returns

    def _promesso(self, v: Value, p: Node, riga: int) -> Value:
        """Un valore passato a un parametro dichiarato `number` o `"asc" | "desc"`: ci si fida, tranne quando il dato arriva da
        fuori senza che nessuno lo abbia controllato (`req.body.n`, `x as number`)."""
        nota = debole("tipo-dichiarato", self.mod.path, riga)
        return Value({o: (c | {nota}, t) for o, (c, t) in v.labels.items() if FORZATO in c})

    def bind_param(self, p: Node, v: Value, env: Env) -> None:
        if not p:
            return
        if p[0] == "tsprop":
            self.bind_param(p[2], v, env)
            name = _param_name(p)
            this = env.get("this")
            if name and this and this.cls:
                self._store(this.cls, name, env.get(name, v))
            return
        for name in _pattern_names(p):
            self.params.add(name)
        self.bind(p, v, env)

    # ---------------------------------------------------------- statements
    def block(self, body: list, env: Env | None, hoist: bool = False) -> Env | None:
        if env is None:
            return None
        if hoist or any(st[0] in ("fndecl", "classdecl") for st in body):
            self._hoist(body, env)
        for st in body:
            if env is None:
                return None
            env = self.stmt(st, env)
        return env

    def _hoist(self, body: list, env: Env) -> None:
        nested = []
        for st in body:
            if st[0] == "fndecl" and st[3]:
                fid = f"{self.mod.path}#{st[2]}"
                self.set_name(st[3], Value(funcs=frozenset({fid})), env)
                if not self.top:
                    nested.append(fid)
            elif st[0] == "exp" and st[2] and st[2][0] == "fndecl" and st[2][3]:
                self.set_name(st[2][3], Value(funcs=frozenset({f"{self.mod.path}#{st[2][2]}"})), env)
        for fid in nested:
            self.inline(fid, env, {})

    def stmt(self, s: Node, env: Env) -> Env | None:
        self.an.tick()
        handler = _STATEMENTS.get(s[0])
        return handler(self, s, env) if handler else env

    def _s_var(self, s, env: Env) -> Env | None:
        for pat, init in s[2]:
            v = self.eval(init, env) if init else Value()
            self.bind(pat, v, env, init, declare=True)
            self._track(pat, init, env, s[3:] == ["const"])
            if init and init[0] in ("call", "await"):
                self.dopo_chiamata(init, env)
        return env

    def _s_expr(self, s, env: Env) -> Env | None:
        e = s[2]
        self.eval(e, env)
        chiamata = e[2] if e and e[0] == "await" else e
        if chiamata and chiamata[0] == "call":
            if EXITS & {self.callee_name(chiamata[2], env), _dotted(chiamata[2])}:
                return None
            self.dopo_chiamata(chiamata, env, ignorata=True)
        return env

    def _s_ret(self, s, env: Env) -> Env | None:
        v = self.eval(s[2], env) if s[2] else Value()
        self.returns = join([self.returns, v])
        if v.html and v.labels and self._pagina_di_nest():
            self.sink_value("html", v, s[1])
        self.verita(s[2], env)
        return None

    def _pagina_di_nest(self) -> bool:
        """Il testo restituito da un metodo con @Get() o @Post() di NestJS e' la pagina."""
        m = (self.fn.dichiarato or {}).get("m") if self.fn else None
        return bool(m) and any(d[0] in ROTTE_DECORATE and (self.mod.imports.get(d[0]) or ("", ""))[1].startswith("@nestjs/") for d in m or ())


    def _s_throw(self, s, env: Env) -> Env | None:
        self.eval(s[2], env)
        return None

    def _s_if(self, s, env: Env) -> Env | None:
        self.eval(s[2], env)
        yes, no = self.prove_di(s[2], env)
        si = self.block(s[3], self._apply(env, yes))
        altro = self.block(s[4], self._apply(env, no)) if s[4] is not None else self._apply(env, no)
        out = _merge_env([si, altro])
        if out is not None and si is not None and altro is not None:
            self._solo_un_ramo({**no, **yes}, s[1], out)
        return out

    def _s_block(self, s, env: Env) -> Env | None:
        return self.block(s[2], env)

    def _s_for(self, s, env: Env) -> Env | None:
        start = self.block(s[2], env)
        if start is None:
            return None
        return self.loop(s, start, test=s[3], update=s[4], body=s[5])

    def _s_forin(self, s, env: Env) -> Env | None:
        right = self.eval(s[3], env)
        item = right.iterated() if s[5] else right.plain()
        return self.loop(s, env, target=s[2], item=item, body=s[4])

    def _s_while(self, s, env: Env) -> Env | None:
        return self.loop(s, env, test=s[2], body=s[3])

    def loop(self, s, env: Env, test=None, update=None, body=(), target=None, item=None) -> Env | None:
        self.loops.append([])
        out: Env | None = dict(env)
        for _ in range(2):  # the second pass sees what the first one assigned
            inner = dict(out or env)
            if test is not None:
                self.eval(test, inner)
            if target is not None:
                self.bind(target, item or Value(), inner)
            after = self.block(list(body), inner)
            if after is not None and update is not None:
                self.eval(update, after)
            out = _merge_env([out, after, *self.loops[-1]])
        self.loops.pop()
        return out

    def _s_try(self, s, env: Env) -> Env | None:
        before = dict(env)
        after = self.block(s[2], env)
        start = _merge_env([before, after]) or before
        ends: list[Env | None] = [after]
        if s[4] is not None:
            inner = dict(start)
            if s[3]:
                self.bind(s[3], Value(), inner)
            ends.append(self.block(s[4], inner))
        end = _merge_env(ends)
        if s[5] is None:
            return end
        if end is None:
            self.block(s[5], start)
            return None
        return self.block(s[5], end)

    def _s_switch(self, s, env: Env) -> Env | None:
        self.eval(s[2], env)
        self.riga = s[1]
        name = self.soggetto(s[2], env)
        self.loops.append([])
        ends: list[Env | None] = []
        fall: Env | None = None
        has_default = False
        for test, body in s[3]:
            inner = dict(env)
            if test is None:
                has_default = True
            else:
                self.eval(test, inner)
                if _constant(test) and not _empty(test):
                    inner = self._apply(inner, self._su_soggetto(name, ALL))
            merged = _merge_env([inner, fall]) if fall is not None else inner
            fall = self.block(body, merged)
        ends.append(fall)
        ends += self.loops.pop()
        if not has_default:
            ends.append(env)
        return _merge_env(ends)

    def _s_jump(self, s, env: Env) -> Env | None:
        if self.loops:
            self.loops[-1].append(dict(env))
        return None

    def _s_skip(self, s, env: Env) -> Env | None:
        return env

    def _s_classdecl(self, s, env: Env) -> Env | None:
        v = self.define_class(f"{self.mod.path}#c{s[2]}", env)
        if s[3]:
            self.set_name(s[3], v, env)
        return env

    def _s_exp(self, s, env: Env) -> Env | None:
        decl, pairs, source = s[2], s[3], s[4]
        if decl is not None:
            env = self.stmt(decl, env) or env
        if source:
            return env  # re-export: resolved by the prepass
        for local, exported in pairs:
            v = env[local] if local in env else self.name_value(local, env)
            self.an.merge_into(self.an.exports, (self.mod.path, exported), v, ("export", self.mod.path, exported))
        return env

    def _s_expdef(self, s, env: Env) -> Env | None:
        v = self.eval(s[2], env)
        if s[3]:
            self.set_name(s[3], v, env)
        self.an.merge_into(self.an.exports, (self.mod.path, "default"), v, ("export", self.mod.path, "default"))
        return env

    # ----------------------------------------------------------- assignment
    def set_name(self, name: str, v: Value, env: Env) -> None:
        if self.top:
            env[name] = v
            self.an.merge_into(self.an.globals, (self.mod.path, name), v, ("global", (self.mod.path, name)))
            return
        if name not in env and name not in self.params:
            key = (self.mod.path, name)
            if key in self.an.globals:  # assignment to a variable of the module
                self.an.merge_into(self.an.globals, key, v, ("global", key))
        env[name] = v
        for k in [k for k in env if k.startswith(name + ".")]:
            env.pop(k, None)

    def bind(self, pat: Node, v: Value, env: Env, value_node: Node = None, declare: bool = False) -> None:
        if not pat:
            return
        kind = pat[0]
        if kind == "id":
            if (pat[2] == "location" and not declare and "location" not in env
                    and (self.mod.path, "location") not in self.an.globals):
                self.sink_value("redirect", v, pat[1])
            self.set_name(pat[2], v, env)
        elif kind == "opat":
            for prop in pat[2]:
                if prop[0] == "rest":
                    self.bind(prop[2], v.plain(), env, declare=declare)
                else:
                    key = prop[1]
                    if prop[2] is not None:
                        self.eval(prop[2], env)
                    part = v.props[key] if key is not None and v.props and key in v.props else self.member_value(
                        v, key, None, value_node, prop[3][1] if prop[3] else 0, env)
                    self.bind(prop[3], part, env, declare=declare)
        elif kind == "apat":
            for i, el in enumerate(pat[2]):
                if el is None:
                    continue
                if el[0] == "rest":
                    self.bind(el[2], v.plain(), env, declare=declare)
                else:
                    self.bind(el, v.items[i] if v.items and i < len(v.items) else v.iterated(), env, declare=declare)
        elif kind == "def":
            self.bind(pat[2], join([v, self.eval(pat[3], env)]), env, value_node, declare)
        elif kind in ("rest", "tsprop"):
            self.bind(pat[2], v, env, value_node, declare)
        elif kind == "mem":
            self.assign_member(pat, v, env)


    def assign_member(self, target: Node, v: Value, env: Env) -> None:
        _, line, obj, key, comp = target
        if comp is not None:
            self.eval(comp, env)
        dotted = _dotted(target)
        root = _root(obj)
        if self._assegna_export(obj, key, dotted, v, env):
            return
        if comp is not None and obj[0] == "mem" and obj[4] is not None and not self._proto_guard():
            # obj[a][b] = v: con a = "__proto__" la scrittura finisce in Object.prototype
            self.sink_value("prototype", self.eval(obj[4], env), line)
        elif comp is not None and v.labels and self._unione_ricorsiva() and not self._proto_guard():
            # unisci(a[k], b[k]) che richiama se stessa e scrive a[k] = b[k]: con k = "__proto__" si finisce li'
            self.sink_value("prototype", self.eval(comp, env), line)
        self._assegna_pozzi(obj, key, dotted, root, v, env, line)
        if key == "onmessage" and v.funcs:
            owner = self.eval(obj, env)
            seeds = {0: Value(name=MSGEVENT)} if root in GLOBAL_OBJECTS else {0: owner.plain()}
            for fid in v.funcs:
                self.call_function(fid, line, seeds, env, quiet=True)
        owner = self.eval(obj, env)
        if owner.cls and key:
            self._store(owner.cls, key, v)
            return
        if owner.ctor and key:
            self.an.merge_into(self.an.attrs, (owner.ctor, f"static:{key}"), v, ("attr", owner.ctor, f"static:{key}"))
            return
        self.absorb(obj, v.cleaned(_DOPO_IL_SITO) if key in ("pathname", "search", "hash") else v, env, key)

    def _assegna_export(self, obj: Node, key: str | None, dotted: str | None, v: Value, env: Env) -> bool:
        """module.exports = ..., module.exports.x = ..., exports.x = ...: True se l'assegnazione era un export."""
        if obj[0] == "id" and obj[2] == "module" and key == "exports" and "module" not in env:
            self.export_whole(v)
            return True
        if dotted and (dotted.startswith("module.exports.") or (dotted.startswith("exports.") and "exports" not in env)):
            name = dotted.split(".")[-1]
            if dotted.count(".") == (2 if dotted.startswith("module.") else 1):
                self.an.merge_into(self.an.exports, (self.mod.path, name), v, ("export", self.mod.path, name))
                return True
        return False

    def _assegna_pozzi(self, obj: Node, key: str | None, dotted: str | None, root: str | None, v: Value, env: Env,
                       line: int) -> None:
        """Le proprieta' che, assegnate, scrivono HTML o spostano la pagina."""
        if key in ("innerHTML", "outerHTML", "srcdoc"):
            self.sink_value("html", v, line)
        if key == "href" and dotted and _is_location(dotted, env):
            self.sink_value("redirect", v, line)
        if key == "location" and obj[0] == "id" and obj[2] in ("window", "document", "top", "self") and obj[2] not in env:
            self.sink_value("redirect", v, line)
        if key == "body" and root in ("ctx", "context") and v.html:
            self.sink_value("html", v, line)

    def _proto_guard(self) -> bool:
        """La funzione (o il modulo) nomina __proto__, constructor, hasOwnProperty, Object.create...: di solito per
        rifiutare le chiavi pericolose o creare oggetti senza prototipo."""
        corpo = self.fn.body if self.fn is not None else self.mod.body
        chiave = id(corpo)
        if chiave not in self.an.proto_guard:
            self.an.proto_guard[chiave] = bool(PROTO_GUARD.search(json.dumps(corpo)))
        return self.an.proto_guard[chiave]

    def _unione_ricorsiva(self) -> bool:
        """La funzione richiama se stessa passando `a[k]`: scende negli oggetti con le chiavi del dato."""
        if self.fn is None or not self.fn.name:
            return False
        chiave = -id(self.fn.body)
        if chiave not in self.an.proto_guard:
            self.an.proto_guard[chiave] = _richiama(self.fn.body, self.fn.name)
        return self.an.proto_guard[chiave]

    def _store(self, cls: str, key: str, v: Value) -> None:
        self.an.merge_into(self.an.attrs, (cls, key), v, ("attr", cls, key))
        for o, (clean, _) in v.labels.items():
            if isinstance(o, Param):
                k = (o.name, cls, key)
                self.summary.stores[k] = comuni(self.summary.stores[k], clean) if k in self.summary.stores else clean

    def absorb(self, container: Node, v: Value, env: Env, key: str | None = None) -> None:
        """`container` now also holds `v` (obj.x = v, obj[k] = v, list.push(v))."""
        if container[0] == "id":
            name = container[2]
            old = env[name] if name in env else self.name_value(name, env)
            if not (v.labels or v.funcs or v.props or old.props is not None or key):
                return
            props = dict(old.props or {})
            if key:
                props[key] = join([props[key], v]) if key in props else v
            new = Value({**old.labels, **v.plain().labels} if v.labels else dict(old.labels), old.funcs | v.funcs, old.name,
                        old.cls, old.ctor, props if key or old.props else None, None, old.sql or v.sql,
                        old.html or v.html)
            if name in env or self.top or (self.mod.path, name) in self.an.globals:
                self.set_name(name, new, env)
        elif container[0] == "mem" and (v.labels or v.funcs):
            self.absorb(container[2], Value(props={container[3]: v} if container[3] else None,
                                            labels=v.plain().labels), env, None)

    def export_whole(self, v: Value) -> None:
        self.an.merge_into(self.an.exports, (self.mod.path, "*"), v, ("export", self.mod.path, "*"))
        for k, x in (v.props or {}).items():
            self.an.merge_into(self.an.exports, (self.mod.path, k), x, ("export", self.mod.path, k))

    def define_class(self, cid: str, env: Env) -> Value:
        cls = self.an.classes.get(cid)
        if cls is None:
            return Value()
        if cls.base_node is not None:
            base = self.eval(cls.base_node, env)
            if base.ctor and base.ctor != cid and cls.base != base.ctor:
                cls.base = base.ctor
                self.an.changed.add(("class", cid))
        inner = dict(env)
        inner["this"] = Value(cls=cid)
        for name, expr in cls.fields:
            if expr is not None:
                self._store(cid, name, self.eval(expr, inner))
        inner["this"] = Value(ctor=cid)
        for name, expr in cls.static_fields:
            if expr is not None:
                v = self.eval(expr, inner)
                self.an.merge_into(self.an.attrs, (cid, f"static:{name}"), v, ("attr", cid, f"static:{name}"))
        for body in cls.blocks:
            self.block(body, dict(inner))
        return Value(ctor=cid)


    # ------------------------------------------------------------ expressions
    def eval(self, e: Node, env: Env) -> Value:
        if not e:
            return Value()
        handler = _EXPRESSIONS.get(e[0])
        return handler(self, e, env) if handler else Value()

    def _e_nothing(self, e, env: Env) -> Value:
        return Value()

    def _e_id(self, e, env: Env) -> Value:
        return env[e[2]] if e[2] in env else self.name_value(e[2], env)

    def name_value(self, name: str, env: Env) -> Value:
        imp = self.mod.imports.get(name)
        if imp:
            if imp[0] == "lib":
                return Value(name=imp[1])
            return self.an.export_value(imp[1], imp[2], self.reads)
        key = (self.mod.path, name)
        self.reads.add(("global", key))
        found = self.an.globals.get(key)
        if found is not None:
            return found
        return Value(name="window.open" if name == "open" else name)

    def _e_this(self, e, env: Env) -> Value:
        return env.get("this", Value())

    def _e_super(self, e, env: Env) -> Value:
        return Value(name="@super")

    def _e_str(self, e, env: Env) -> Value:
        text = e[2]
        return Value(sql=bool(SQL_TEXT.search(text)), html=bool(HTML_TEXT.search(text)))

    def _e_regex(self, e, env: Env) -> Value:
        return Value(name=f"@regex:{e[2]}/{e[3]}")

    def _e_tpl(self, e, env: Env) -> Value:
        self.riga = e[1]
        return self.componi(self._pezzi(e, env))

    def _pezzi(self, e, env: Env) -> list[str | Value]:
        """I pezzi di `a${x}b` e di "a" + x + "b", in fila: i testi scritti nel codice e i valori."""
        if e and e[0] == "bin" and e[2] == "+":
            return [*self._pezzi(e[3], env), *self._pezzi(e[4], env)]
        if e and e[0] == "tpl":
            out: list[str | Value] = []
            for i, q in enumerate(e[2]):
                out += [q, *self._pezzi(e[3][i], env)] if i < len(e[3]) else [q]
            return out
        testo = self.testo_di(e)
        return [testo] if testo is not None else [self.eval(e, env)]


    def _e_tag(self, e, env: Env) -> Value:
        tag, tpl = e[2], e[3]
        exprs = [self.eval(x, env).plain() for x in (tpl[3] if tpl else [])]
        name = _dotted(tag) or ""
        last = name.split(".")[-1]
        if last in ("$queryRaw", "$executeRaw", "$queryRawTyped"):
            return Value()  # Prisma: the values become parameters of the query
        if last in ("sql", "SQL", "fragment", "raw_sql") or name.endswith("Prisma.sql"):
            return join(exprs).cleaned({"sql"}) if exprs else Value()
        if last in ("html", "svg", "css"):
            return join(exprs).cleaned({"html", "nosql"}) if exprs else Value()
        if name == "String.raw" and tpl:
            return self._e_tpl(tpl, env)
        self.eval(tag, env)
        return join(exprs)

    def _e_bin(self, e, env: Env) -> Value:
        if e[2] == "+":
            self.riga = e[1]
            return self.componi(self._pezzi(e, env))
        self.eval(e[3], env)
        self.eval(e[4], env)
        return Value()  # comparisons and arithmetic: a boolean or a number

    def _e_log(self, e, env: Env) -> Value:
        left = self.eval(e[3], env)
        yes, no = self.prove_di(e[3], env)
        if e[2] == "&&":
            return self.eval(e[4], self._apply(env, yes))
        return join([left, self.eval(e[4], self._apply(env, no))])

    def _e_un(self, e, env: Env) -> Value:
        self.eval(e[3], env)
        return Value()

    def _e_cond(self, e, env: Env) -> Value:
        self.eval(e[2], env)
        yes, no = self.prove_di(e[2], env)
        return join([self.eval(e[3], self._apply(env, yes)), self.eval(e[4], self._apply(env, no))])

    def _e_assign(self, e, env: Env) -> Value:
        op, target, value = e[2], e[3], e[4]
        v = self.eval(value, env)
        if op in ("+=", "||=", "??=", "&&="):
            old = self.eval(target, env) if target and target[0] in ("id", "mem") else Value()
            v = join([old, v]) if op != "+=" else self.componi([old, v])
        elif op != "=":
            v = Value()
        self.bind(target, v, env)
        if op == "=" and target and target[0] == "id":
            self._track(target, value, env)
        return v

    def _e_seq(self, e, env: Env) -> Value:
        out = Value()
        for x in e[2]:
            out = self.eval(x, env)
        return out

    def _e_arr(self, e, env: Env) -> Value:
        items = []
        spread = False
        for x in e[2]:
            if x is None:
                items.append(Value())
            elif x[0] == "spread":
                spread = True
                items.append(self.eval(x[2], env).iterated())
            else:
                items.append(self.eval(x, env))
        v = join(i.plain() for i in items)
        return Value(v.labels, frozenset().union(*(i.funcs for i in items)) if items else frozenset(),
                     items=None if spread or not items else tuple(items), sql=v.sql, html=v.html)

    def _e_obj(self, e, env: Env) -> Value:
        props: dict = {}
        labels: list[Value] = []
        for p in e[2]:
            if p[0] == "spread":
                v = self.eval(p[2], env)
                props.update(v.props or {})
                labels.append(v.plain())
                continue
            key, comp, value = p[1], p[2], p[3]
            if comp is not None:
                labels.append(self.eval(comp, env).plain())  # a key chosen from outside is part of the data
            v = self.eval(value, env)
            if key is not None:
                props[key] = v
            labels.append(v.plain())
        if "dangerouslySetInnerHTML" in props:
            inner = props["dangerouslySetInnerHTML"]
            self.sink_value("html", (inner.props or {}).get("__html", inner), e[1])
        joined = join(labels)
        return Value(joined.labels, props=props, sql=joined.sql, html=joined.html)

    def _e_inner(self, e, env: Env) -> Value:  # await x, ...x
        return self.eval(e[2], env)

    def _e_yield(self, e, env: Env) -> Value:
        self.returns = join([self.returns, self.eval(e[2], env)])
        return Value()

    def _e_fn(self, e, env: Env) -> Value:
        fid = f"{self.mod.path}#{e[2]}"
        if not self.top and self.an.functions[fid].parent is not None:
            self.inline(fid, env, {})
        return Value(funcs=frozenset({fid}))

    def _e_class(self, e, env: Env) -> Value:
        return self.define_class(f"{self.mod.path}#c{e[2]}", env)

    def _e_jsx(self, e, env: Env) -> Value:
        for attr in e[3]:
            if attr[0] == "spread":
                self.eval(attr[2], env)
                continue
            v = self.eval(attr[2], env)
            if attr[1] == "dangerouslySetInnerHTML":
                self.sink_value("html", (v.props or {}).get("__html", v), e[1])
        for child in e[4]:
            self.eval(child, env)
        return Value()

    def _e_import(self, e, env: Env) -> Value:
        spec = _text(e[2])
        if spec is not None:
            target = self.an.resolver.resolve(spec, self.mod.path)
            return Value(name=f"@mod:{target}") if target else Value(name=lib_name(spec))
        v = self.eval(e[2], env)
        self.sink_value("module", v, e[1])
        return Value()

    def _e_mem(self, e, env: Env) -> Value:
        dotted = _dotted(e)
        if dotted and dotted in env:
            return env[dotted]
        owner = self.eval(e[2], env)
        key = e[3]
        if e[4] is not None:
            self.eval(e[4], env)
            if key is None:  # obj[chiave]: uno dei valori dell'oggetto (la chiave sceglie, non entra)
                if owner.props:
                    return join([Value(dict(owner.labels)), *owner.props.values()])
                if owner.items is None:
                    return Value(dict(owner.labels), sql=owner.sql, html=owner.html)
                return owner.iterated()
        return self.member_value(owner, key, e, e[2], e[1], env)

    def member_value(self, owner: Value, key: str | None, node: Node, obj_node: Node, line: int, env: Env) -> Value:
        src = self._member_source(owner, key, node, obj_node, line)
        if src is not None:
            return src
        if key is None:
            return owner.iterated()
        if key in CLEAN_ATTRS:
            return Value()
        if owner.items is not None and key.isdigit():
            i = int(key)
            return owner.items[i] if i < len(owner.items) else Value()
        if owner.props is not None and key in owner.props:
            return owner.props[key]
        if owner.cls:
            return self._instance_attr(owner, key, line)
        if owner.ctor:
            return self._static_attr(owner.ctor, key)
        name = owner.name
        if name:
            if name.startswith("@mod:"):
                return self.an.export_value(name[5:], key, self.reads)
            if name == "@super":
                return self._super_member(key)
            if _special(name):
                return Value(dict(owner.labels), sql=owner.sql)
            full = key if name in GLOBAL_OBJECTS and key != "open" else f"{name}.{key}"
            return Value(dict(owner.labels), name=full, sql=owner.sql, html=owner.html)
        v = Value(dict(owner.labels), funcs=frozenset(), sql=owner.sql, html=owner.html)
        if key in SCELTI_DAL_SERVER and not self.an.nomi_dei_caricati():
            v = v.map(lambda o, c, t: (o, c | (ALL | {CARICATO} if CARICATI.search(str(getattr(o, "what", ""))) else NIENTE), t))
        return v

    def _member_source(self, owner: Value, key: str | None, node: Node, obj_node: Node, line: int) -> Value | None:
        """process.argv, location.search, req.query, ctx.request.body, event.data: data from outside."""
        name = owner.name or ""
        text = _dotted(node) if node else None
        root = obj_node[2] if obj_node and obj_node[0] == "id" else None
        found = self._global_source(name, key, text, line)
        if found is None:
            found = self._request_source(owner, name, key, text, root, line)
        if found is None:
            found = self._framework_source(name, key, text, line)
        return found

    def _global_source(self, name: str, key: str | None, text: str | None, line: int) -> Value | None:
        """process.argv, env e stdin; l'indirizzo della pagina (location, document.URL...); window.name."""
        if name == "process" and key in ("argv", "env", "stdin"):
            what = {"argv": M_("argomenti del comando"), "env": M_("variabile d'ambiente"),
                    "stdin": M_("testo in ingresso")}[key]
            return Value(self._src("local", what, line).labels, name=f"process.{key}")
        if name == "process.argv" and key in ("0", "1"):
            return Value()
        if key in LOCATION_ATTRS and name in ("location", "window.location", "document.location"):
            return self._src("page", M_("indirizzo della pagina ({codice})", codice=text or "location." + key), line)
        if name == "document" and key in DOCUMENT_ATTRS:
            return self._src("page", M_("indirizzo della pagina ({codice})", codice=f"document.{key}"), line)
        if name == "document" and key == "location":
            return Value(name="location")
        if name in GLOBAL_OBJECTS and key == "name":
            return self._src("page", M_("nome della finestra (window.name)"), line)
        return None

    def _request_source(self, owner: Value, name: str, key: str | None, text: str | None, root: str | None,
                        line: int) -> Value | None:
        """La richiesta web di Express (req, request) e di Koa (ctx, context), anche come parametro qualunque."""
        request_like = name == REQUEST or (root in ("req", "request") and root in self.params and not owner.cls)
        if request_like and key:
            if key in REQ_ATTRS and not (key == "header" and name == REQUEST and root == "c"):
                prove = frozenset({"nosql"}) if key in SOLO_TESTI else frozenset({FORZATO}) if key == "body" else frozenset()
                return self._src("web", M_("richiesta web ({codice})", codice=text or "req." + key), line, prove)
            if key in ("request", "req"):
                return Value(name=REQUEST)
        if root in ("ctx", "context") and root in self.params and key and not owner.cls:
            if key == "request" or key == "req":
                return Value(name=REQUEST)
            if key in KOA_ATTRS and name != "@nextctx":
                return self._src("web", M_("richiesta web ({codice})", codice=text or "ctx." + key), line)
        return None

    def _framework_source(self, name: str, key: str | None, text: str | None, line: int) -> Value | None:
        """Il contesto di getServerSideProps, i messaggi fra finestre (event.data), il router di Next.js."""
        if name == "@nextctx" and key in ("query", "params", "searchParams", "resolvedUrl"):
            return self._src("web", M_("richiesta web ({codice})", codice=text or "context." + key), line)
        if name == "@nextctx" and key == "req":
            return Value(name=REQUEST)
        if name == LAMBDA and key in EVENTO_LAMBDA:
            prove = frozenset({FORZATO}) if key == "body" else frozenset({"nosql"})
            return self._src("web", M_("richiesta web ({codice})", codice=text or "event." + key), line, prove)
        if name == MSGEVENT and key == "data":
            return self._src("page", M_("messaggio da un'altra finestra (postMessage)"), line)
        if name == "@router" and key in ("query", "asPath"):
            return self._src("page", M_("indirizzo della pagina ({codice})", codice=f"router.{key}"), line)
        return None

    def _src(self, who: str, what: str, line: int, prove: frozenset = frozenset()) -> Value:
        return Value({Source(who, what, self.mod.path, line): (prove, ())})

    def _instance_attr(self, owner: Value, key: str, line: int) -> Value:
        cls = owner.cls or ""
        seen: list[Value] = []
        for name in self._lineage(cls):
            self.reads.add(("attr", name, key))
            if (name, key) in self.an.attrs:
                seen.append(self.an.attrs[(name, key)])
            c = self.an.classes[name]
            if (name, key) not in self.an.attrs and (tipo := self.an.classe_di(c.tipi.get(key), c.module)):
                seen.append(Value(cls=tipo))      # @Inject() servizio: Servizio
            if key in c.getters:
                v, _ = self.apply(c.getters[key], line, [], {}, this=owner)
                seen.append(v)
                break
            if key in c.methods:
                seen.append(Value(funcs=frozenset({c.methods[key]})))
                break
        return join([*seen, Value(dict(owner.labels))]) if owner.labels else join(seen)

    def _static_attr(self, cid: str, key: str) -> Value:
        seen: list[Value] = []
        for name in self._lineage(cid):
            self.reads.add(("attr", name, f"static:{key}"))
            if (name, f"static:{key}") in self.an.attrs:
                seen.append(self.an.attrs[(name, f"static:{key}")])
            c = self.an.classes[name]
            if key in c.statics:
                seen.append(Value(funcs=frozenset({c.statics[key]})))
                break
        return join(seen)

    def _super_member(self, key: str) -> Value:
        if not (self.fn and self.fn.cls):
            return Value()
        lineage = self._lineage(self.fn.cls)[1:]
        if not lineage:
            return Value()
        c = self.an.classes[lineage[0]]
        if self.fn.static:
            return self._static_attr(c.cid, key)
        for name in self._lineage(c.cid):
            m = self.an.classes[name].methods.get(key)
            if m:
                return Value(funcs=frozenset({m}))
        return Value()

    def _lineage(self, cls: str) -> list[str]:
        out: list[str] = []
        name: str | None = cls
        while name and name not in out and name in self.an.classes and len(out) < 20:
            out.append(name)
            self.reads.add(("class", name))
            name = self.an.classes[name].base
        return out

    def _method(self, cls: str, key: str) -> str | None:
        for name in self._lineage(cls):
            m = self.an.classes[name].methods.get(key)
            if m:
                return m
        return None

    # ----------------------------------------------------------------- calls
    def callee_name(self, callee: Node, env: Env) -> str | None:
        if not callee:
            return None
        if callee[0] == "id":
            if callee[2] in env:
                return env[callee[2]].name
            imp = self.mod.imports.get(callee[2])
            if imp:
                return imp[1] if imp[0] == "lib" else None
            return self.name_value(callee[2], env).name or callee[2]
        if callee[0] == "call" and _dotted(callee[2]) == "require" and callee[3] and "require" not in env and (spec := _text(callee[3][0])):
            return lib_name(spec) if not spec.startswith(".") else None     # require("dns").promises.lookup(...)
        if callee[0] == "mem" and callee[3]:
            base = self.callee_name(callee[2], env)
            if base and not _special(base):
                return callee[3] if base in GLOBAL_OBJECTS and callee[3] != "open" else f"{base}.{callee[3]}"
        return None

    def _e_call(self, e, env: Env) -> Value:
        _, line, callee, arg_nodes, is_new = e
        if callee and callee[0] == "super":
            return self._super_call(line, [self.eval(a, env) for a in arg_nodes], env)
        fval, owner, owner_node, method = self._callee_value(callee, line, env)
        args, deferred, spread_at = self._call_args(arg_nodes, env)
        full = fval.name or ""
        if full == "require" and not is_new and "require" not in env:
            return self._require(arg_nodes, args, line)
        if method in ("call", "apply", "bind") and owner is not None and owner.funcs:
            return self._call_apply_bind(method, owner, args, line, env)
        if method and not fval.funcs and owner is not None and self._senza_classe(owner, owner_node):
            unico = self.an.metodo_unico(method, self.mod)
            fval = Value(funcs=frozenset({unico})) if unico else fval
        progetto = self._call_project(e, fval, owner, method, args, deferred, spread_at, env)
        if progetto is None:
            seeds = self._call_outside(e, fval, owner, owner_node, method, args, spread_at, env)
        else:
            seeds = progetto[1]
        returns = self._callback_returns(arg_nodes, args, deferred, seeds, progetto is not None, line, env)
        if progetto is not None:
            return join(progetto[0])
        return self.library_result(e, full, method, owner, args, returns, line, env)

    def _senza_classe(self, owner: Value, nodo: Node) -> bool:
        """Un oggetto ricevuto da fuori della funzione (`this.servizio`, un parametro) di cui non si sa la classe."""
        ricevuto = nodo and (nodo[0] == "mem" and nodo[2] and nodo[2][0] == "this" or nodo[0] == "id" and nodo[2] in self.params)
        return bool(ricevuto) and not (owner.name or owner.cls or owner.ctor or owner.funcs or owner.props) and all(
            isinstance(o, Param) for o in owner.labels)

    def _callee_value(self, callee: Node, line: int, env: Env) -> tuple[Value, Value | None, Node, str | None]:
        """Cosa si chiama: il valore della funzione e, per obj.metodo(...), l'oggetto, il suo nodo e il metodo."""
        if not (callee and callee[0] == "mem"):
            return self.eval(callee, env), None, None, None
        owner_node, method = callee[2], callee[3]
        owner = self.eval(owner_node, env)
        if callee[4] is not None:
            self.eval(callee[4], env)
        fval = self.member_value(owner, method, callee, owner_node, line, env) if method else Value()
        return fval, owner, owner_node, method

    def _call_args(self, arg_nodes: list, env: Env) -> tuple[list[Value], dict[int, Node], int | None]:
        """Gli argomenti; una funzione scritta li' si percorre dopo, con cio' che riceve (deferred); dove comincia
        il primo ...x (spread_at)."""
        args: list[Value] = []
        deferred: dict[int, Node] = {}
        spread_at: int | None = None
        for i, a in enumerate(arg_nodes):
            if a is None:
                args.append(Value())
            elif a[0] == "fn":
                deferred[i] = a
                args.append(Value(funcs=frozenset({f"{self.mod.path}#{a[2]}"})))
            elif a[0] == "spread":
                spread_at = i if spread_at is None else spread_at
                args.append(self.eval(a[2], env).iterated())
            else:
                args.append(self.eval(a, env))
        return args, deferred, spread_at

    def _call_project(self, e: Node, fval: Value, owner: Value | None, method: str | None, args: list[Value],
                      deferred: dict, spread_at: int | None, env: Env) -> tuple[list[Value], dict] | None:
        """Una funzione o una classe del progetto: i risultati dai riassunti e cio' che le funzioni chiamate danno a
        quelle passate come argomento. None se non e' del progetto."""
        _, line, callee, _, is_new = e
        if not fval.funcs and not (fval.ctor and is_new):
            return None
        result: list[Value] = []
        seeds: dict[int, dict[int, Value]] = {}
        if fval.funcs:
            for fid in sorted(fval.funcs):
                v, cb = self.apply(fid, line, args, deferred, this=owner, spread_at=spread_at)
                result.append(v)
                self._callbacks_from_summary(cb, args, deferred, seeds, line, env)
            if HTML_HELPER.match((method or _dotted(callee) or "").split(".")[-1]):   # il nome vale, se il corpo non dice altro
                result = [join(result).prove(lambda c: c if "html" in c or any("html" in d.tipi for d in note(c)) else
                                             unite(c, frozenset({"html", SOLO_TESTO})))]
        if fval.ctor and is_new:
            result.append(self._construct(fval.ctor, line, args, deferred))
        return result, seeds

    def _call_outside(self, e: Node, fval: Value, owner: Value | None, owner_node: Node, method: str | None,
                      args: list[Value], spread_at: int | None, env: Env) -> dict[int, dict[int, Value]]:
        """Una chiamata fuori dal progetto: un parametro chiamato come funzione, push e set su una variabile, i pozzi
        e cio' che la libreria da' alle funzioni passate come argomento."""
        _, line, _, arg_nodes, is_new = e
        full = fval.name or ""
        if fval.labels and not fval.name:
            self._record_param_call(fval, args, spread_at)
        if owner_node is not None and owner_node[0] in ("id", "mem") and owner is not None \
                and not owner.cls and not _special(owner.name):
            fermo = _DOPO_IL_SITO if owner_node[0] == "mem" and owner_node[3] == "searchParams" else NIENTE   # url.searchParams.set(k, x)
            if method in ("push", "unshift", "add", "append") and args:
                self.absorb(owner_node, join(args).cleaned(fermo), env)
            elif method == "set" and len(args) == 2:
                self.absorb(owner_node, args[1].cleaned(fermo), env)
        self.check_sinks(line, full, method, owner, owner_node, args, arg_nodes, bool(is_new), env)
        return self.library_callbacks(full, method, owner, owner_node, args, arg_nodes, line, env)

    def _callback_returns(self, arg_nodes: list, args: list[Value], deferred: dict, seeds: dict, handled: bool,
                          line: int, env: Env) -> dict[int, Value]:
        """Le funzioni passate come argomento, chiamate con cio' che ricevono: cosa restituiscono."""
        returns: dict[int, Value] = {}
        for i, a in enumerate(arg_nodes):
            if not args[i].funcs or a is None:
                continue
            s = seeds.get(i, {})
            if i in deferred:
                returns[i] = self.call_literal(a, line, s, env, quiet=True)
            elif s and not handled:
                returns[i] = join(self.call_function(fid, line, s, env, quiet=True) for fid in sorted(args[i].funcs))
        return returns

    def call_literal(self, node: Node, line: int, seeds: dict[int, Value], env: Env, quiet: bool = False) -> Value:
        """A function written as an argument: walked here, with what the callee gives it."""
        fid = f"{self.mod.path}#{node[2]}"
        fn = self.an.functions[fid]
        if fn.parent is not None and not self.top:
            return self.inline(fid, env, seeds)
        return self.call_function(fid, line, seeds, env, quiet)

    def call_function(self, fid: str, line: int, seeds: dict[int, Value], env: Env, quiet: bool = False) -> Value:
        """Call a project function with these arguments. `quiet`: the arguments are data handed over by a known
        API (the request to a route handler), the trace needs no step for it."""
        if not seeds:
            return Value()
        args = [seeds.get(i, Value()) for i in range(min(max(seeds) + 1, MAX_PARAMS))]
        v, _ = self.apply(fid, line, args, {}, this=None, quiet=quiet)
        return v

    def _callbacks_from_summary(self, cb: dict, args: list[Value], deferred: dict, seeds: dict, line: int,
                                env: Env) -> None:
        """The callee calls one of its parameters with data: the function passed there receives it."""
        for target, given in cb.items():
            idx = next((i for i, a in enumerate(args) if target in a.funcs and i in deferred), None)
            if idx is not None:
                d = seeds.setdefault(idx, {})
                for k, v in given.items():
                    d[k] = join([d.get(k), v])
            elif len(self.stack) < 40:
                self.call_function(target, line, given, env)

    def _record_param_call(self, fval: Value, args: list[Value], spread_at: int | None) -> None:
        for o in fval.labels:
            if not isinstance(o, Param):
                continue
            for i, a in enumerate(args[:MAX_PARAMS]):
                if not a.labels and a.name not in MARKERS:
                    continue
                for j in (range(i, MAX_PARAMS) if spread_at is not None and i >= spread_at else (i,)):
                    key = (o.name, j)
                    self.summary.calls[key] = trim(join([self.summary.calls.get(key), a]))

    def _require(self, arg_nodes: list, args: list[Value], line: int) -> Value:
        spec = _text(arg_nodes[0]) if arg_nodes else None
        if spec is None:
            if args:
                self.sink_value("module", args[0], line)
            return Value()
        target = self.an.resolver.resolve(spec, self.mod.path)
        return Value(name=f"@mod:{target}") if target else Value(name=lib_name(spec))

    def _call_apply_bind(self, method: str, owner: Value, args: list[Value], line: int, env: Env) -> Value:
        if method == "bind":
            return Value(funcs=owner.funcs)
        rest = args[1:] if method == "call" else [args[1].iterated()] * 4 if len(args) > 1 else []
        out = []
        for fid in sorted(owner.funcs):
            v, _ = self.apply(fid, line, rest, {}, this=args[0] if args else None)
            out.append(v)
        return join(out)

    def _super_call(self, line: int, args: list[Value], env: Env) -> Value:
        if not (self.fn and self.fn.cls):
            return Value()
        lineage = self._lineage(self.fn.cls)[1:]
        ctor = self._method(lineage[0], "constructor") if lineage else None
        if ctor:
            self.apply(ctor, line, args, {}, this=env.get("this"))
        return Value()

    def _construct(self, cid: str, line: int, args: list[Value], deferred: dict) -> Value:
        made = Value(cls=cid)
        ctor = self._method(cid, "constructor")
        if ctor:
            self.apply(ctor, line, args, deferred, this=made)
        return made

    def apply(self, fid: str, line: int, args: list[Value], deferred: dict, this: Value | None = None,
              spread_at: int | None = None, quiet: bool = False) -> tuple[Value, dict]:
        """Effect of calling a project function, from its summary. Also returns the data it gives to the
        functions passed as arguments (function id -> {parameter: value})."""
        fn = self.an.functions[fid]
        self.reads.add(("function", fid))
        self.an.want(fid)
        bound = _bind(fn, args, spread_at)
        for i, p in enumerate(fn.params[:MAX_PARAMS]):
            if _safe_param(p) and str(i) in bound:
                bound[str(i)] = self._promesso(bound[str(i)], p, fn.line)
        step = () if quiet else ((self.mod.path, line, fn.step_to),)
        for i, v in enumerate(args[:MAX_PARAMS]):
            if i in deferred:
                continue
            seed = v.sources().map(lambda o, c, t: (o, c, _cut((*t, *step)))) if fn.parent is not None else Value()
            if v.name in MARKERS:
                seed = Value(seed.labels, name=v.name)
            if seed.labels or seed.name:
                self.an.merge_into(self.an.seeds, (fid, i), seed, ("seed", fid))
        back = (self.mod.path, line, fn.step_back)
        via = (self.mod.path, line, fn.step_via)
        summary = fn.summary
        for (param, kind, path, ln), (tail, deboli) in summary.sinks.items():
            for o, (clean, trace) in (bound[param].labels.items() if param in bound else ()):
                tutte = unite(clean, deboli)
                if kind not in tutte:
                    self.usi.setdefault(o, []).append((kind, line))
                    self.sink(o, kind, path, ln, _cut((*trace, *step, *tail)), per_chi_chiama(tutte))
        for (param, cls, attr), safe in summary.stores.items():
            for o, (clean, trace) in (bound[param].labels.items() if param in bound else ()):
                if isinstance(o, Source):
                    self.an.merge_into(self.an.attrs, (cls, attr), Value({o: (unite(clean, safe), _cut((*trace, *step)))}),
                                       ("attr", cls, attr))
                else:
                    k = (o.name, cls, attr)
                    ora = unite(clean, safe)
                    self.summary.stores[k] = comuni(self.summary.stores[k], ora) if k in self.summary.stores else ora
        given: dict[str, dict[int, Value]] = {}
        for (param, idx), rec in summary.calls.items():
            target = bound.get(param)
            if target is None:
                continue
            value = self.returned(rec, bound, step, via)
            for t in target.funcs:
                d = given.setdefault(t, {})
                d[idx] = join([d.get(idx), value])
            if target.labels:
                self._record_param_call(target, [Value()] * idx + [value], None)
        out = self.returned(summary.returns, bound, step, back)
        return out, given

    def returned(self, v: Value, bound: dict[str, Value], step: tuple, back: Step) -> Value:
        """A value of the callee, with its parameters replaced by what was passed."""
        parts = []
        for o, (clean, trace) in v.labels.items():
            if isinstance(o, Source):
                parts.append(Value({o: (clean, _cut((*trace, back)))}))
            elif o.name in bound:
                b = bound[o.name]
                parts.append(Value({x: (unite(c, clean), _cut((*t, *step))) for x, (c, t) in b.labels.items()},
                                   name=b.name if b.name in MARKERS else None))
        joined = join(parts)
        return Value(joined.labels, v.funcs, v.name or joined.name, v.cls, v.ctor,
                     {k: self.returned(x, bound, step, back) for k, x in v.props.items()} if v.props else None,
                     tuple(self.returned(x, bound, step, back) for x in v.items) if v.items else None,
                     v.sql or joined.sql, v.html or joined.html)

    def sink(self, origin, kind: str, path: str, line: int, trace: tuple, deboli: frozenset) -> None:
        if isinstance(origin, Source):
            if LETTO not in deboli:
                self.an.report(origin, kind, path, line, trace, deboli)
        else:
            self.summary.sinks.setdefault((origin.name, kind, path, line), (trace, deboli))

    def sink_value(self, kind: str, value: Value, line: int) -> None:
        for o, (clean, trace) in value.labels.items():
            if kind not in clean:
                self.usi.setdefault(o, []).append((kind, line))
                self.sink(o, kind, self.mod.path, line, trace, per_chi_chiama(clean))


_STATEMENTS = {
    "var": Walker._s_var, "expr": Walker._s_expr, "ret": Walker._s_ret, "throw": Walker._s_throw,
    "if": Walker._s_if, "block": Walker._s_block, "for": Walker._s_for, "forin": Walker._s_forin,
    "while": Walker._s_while, "try": Walker._s_try, "switch": Walker._s_switch, "break": Walker._s_jump,
    "cont": Walker._s_jump, "fndecl": Walker._s_skip, "classdecl": Walker._s_classdecl, "imp": Walker._s_skip,
    "exp": Walker._s_exp, "expall": Walker._s_skip, "expdef": Walker._s_expdef,
}
_EXPRESSIONS = {
    "id": Walker._e_id, "this": Walker._e_this, "super": Walker._e_super, "str": Walker._e_str,
    "lit": Walker._e_nothing, "re": Walker._e_regex, "tpl": Walker._e_tpl, "tag": Walker._e_tag,
    "mem": Walker._e_mem, "call": Walker._e_call, "import": Walker._e_import, "spread": Walker._e_inner,
    "fn": Walker._e_fn, "class": Walker._e_class, "bin": Walker._e_bin, "log": Walker._e_log,
    "un": Walker._e_un, "upd": Walker._e_nothing, "cond": Walker._e_cond, "assign": Walker._e_assign,
    "seq": Walker._e_seq, "arr": Walker._e_arr, "obj": Walker._e_obj, "await": Walker._e_inner,
    "yield": Walker._e_yield, "jsx": Walker._e_jsx, "meta": Walker._e_nothing, "other": Walker._e_nothing,
}


def _exported_names(body: list) -> set[str]:
    """Local names a module exports with ESM syntax."""
    out: set[str] = set()
    for st in body:
        if st[0] == "exp" and not st[4]:
            d = st[2]
            if d is not None and d[0] in ("fndecl", "classdecl") and d[3]:
                out.add(d[3])
            elif d is not None and d[0] == "var":
                out.update(n for pat, _ in d[2] for n in _pattern_names(pat))
            out.update(local for local, _ in st[3])
        elif st[0] == "expdef" and st[3]:
            out.add(st[3])
    return out


def _richiama(corpo: Node, nome: str) -> bool:
    """Nel corpo c'e' una chiamata a `nome` con un argomento scritto `x[k]`."""
    if not isinstance(corpo, list):
        return False
    if len(corpo) == 5 and corpo[0] == "call" and (_dotted(corpo[2]) or "").rpartition(".")[2] == nome and any(
            a and a[0] in ("mem", "log") and _con_chiave(a) for a in corpo[3]):
        return True
    return any(_richiama(x, nome) for x in corpo)


def _con_chiave(node: Node) -> bool:
    if node and node[0] == "log":
        return _con_chiave(node[3])
    return bool(node) and node[0] == "mem" and node[4] is not None


def _bind(fn: Function, args: list[Value], spread_at: int | None) -> dict[str, Value]:
    """Parameter index -> value passed (a rest parameter gets all the remaining ones)."""
    bound: dict[str, Value] = {}
    for i, p in enumerate(fn.params[:MAX_PARAMS]):
        if p and p[0] == "rest":
            bound[str(i)] = join(args[i:])
            break
        if i < len(args):
            bound[str(i)] = args[i]
        elif spread_at is not None and args:
            bound[str(i)] = args[-1]
        given = bound.get(str(i))
        for k in _opat_keys(p) if given is not None else ():  # function f({ a, b }): ogni campo per conto suo
            bound[f"{i}.{k}"] = given.props[k] if given.props and k in given.props else given
    return bound


def _opat_keys(p: Node) -> list[str]:
    """I nomi dei campi di un parametro scritto come oggetto destrutturato (`{ a, b = 1 }`), senza il resto."""
    while p and p[0] in ("def", "tsprop"):
        p = p[2]
    if not p or p[0] != "opat":
        return []
    return [prop[1] for prop in p[2] if prop and prop[0] != "rest" and isinstance(prop[1], str)]


def _riga_di_comando(node: Node) -> bool:
    """L'espressione legge process.argv."""
    return isinstance(node, list) and (node[:1] == ["mem"] and _dotted(node) == "process.argv" or any(map(_riga_di_comando, node)))


def _param_value(p: Node, i: int) -> Value:
    """Il valore di un parametro nel riassunto: Param(i), e per un oggetto destrutturato un Param per ogni campo,
    cosi' un campo che arriva a un'operazione pericolosa non trascina gli altri campi dell'oggetto passato."""
    keys = _opat_keys(p)
    props = {k: Value({Param(f"{i}.{k}"): (frozenset(), ())}) for k in keys} if keys else None
    return Value({Param(str(i)): (frozenset(), ())}, props=props)


# ----------------------------------------------------------------- driver
def analyze(files: dict[str, dict], resolver: Resolver | None = None,
            max_seconds: float = MAX_SECONDS) -> tuple[list[Finding], Analysis]:
    an = Analysis(files, resolver)
    an.run(max_seconds)
    out = []
    for (kind, path, line), (origin, trace, deboli) in sorted(an.hits.items(), key=lambda x: x[0]):
        dopo = an.dopo.get((kind, path, line))
        testo, steps = racconto((kind, path, line), origin, trace, [*deboli, *([dopo] if dopo else [])], MESSAGE[kind])
        paths = {p for p, _, _ in steps}
        out.append(Finding(
            tool="flow-js", rule_id=f"external-to-{kind}", severity=SEVERITY[kind][origin.who],
            category=Category.SECURITY, message=testo, path=path,
            line=line, cwe=[CWE[kind], *(["CWE-94"] if kind == "template" else [])], confidence="high" if len(paths) == 1 and not trace else "medium",
            trace=[list(s) for s in steps]))
    return out, an


def _jsonc(text: str) -> Any:
    """tsconfig.json with comments and trailing commas."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        else:
            out.append(c)
            i += 1
    try:
        return json.loads(re.sub(r",(\s*[}\]])", r"\1", "".join(out)))
    except ValueError:
        return None


def parser_dir() -> Path:
    from tcv.setup import node_dir
    return node_dir("flow-js")


def parser_version() -> str | None:
    try:
        data = json.loads((parser_dir() / "node_modules" / "@babel" / "parser" / "package.json").read_text(
            encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return str(data.get("version") or "") or None


def select_files(ctx: ProjectContext) -> tuple[list[str], list[str]]:
    """JavaScript/TypeScript files worth reading, and the ones left out (minified, too big)."""
    chosen, skipped = [], []
    for rel in ctx.files:
        low = rel.lower()
        if not low.endswith(JS_EXT) or low.endswith((".d.ts", ".d.mts", ".d.cts")) or ".min." in low:
            continue
        if SKIP_DIRS & set(PurePosixPath(rel).parts[:-1]):
            continue
        try:
            data = (ctx.root / rel).read_bytes()
        except OSError:
            continue
        if len(data) > MAX_FILE_BYTES or max((len(x) for x in data.split(b"\n")), default=0) > MAX_LINE:
            skipped.append(rel)
            continue
        chosen.append(rel)
    return chosen, skipped


def tsconfigs(ctx: ProjectContext) -> dict[str, dict]:
    out = {}
    for rel in ctx.files:
        if PurePosixPath(rel).name in ("tsconfig.json", "jsconfig.json"):
            try:
                data = _jsonc((ctx.root / rel).read_text(encoding="utf-8-sig", errors="replace"))
            except OSError:
                continue
            if isinstance(data, dict):
                out[rel] = data
    return out


def versioni(ctx: ProjectContext) -> dict[str, int]:
    """La versione principale dei pacchetti di cui conta (js-yaml fino alla 3 legge anche le funzioni)."""
    out: dict[str, int] = {}
    for rel in ctx.files:
        if PurePosixPath(rel).name != "package.json" or "node_modules" in PurePosixPath(rel).parts:
            continue
        try:
            data = json.loads((ctx.root / rel).read_text(encoding="utf-8-sig", errors="replace"))
        except (OSError, ValueError):
            continue
        dipendenze = data.get("dependencies") if isinstance(data, dict) else None
        for nome in ("js-yaml",):
            m = re.match(r"[\^~>=v\s]*(\d+)", str(dipendenze.get(nome) or "")) if isinstance(dipendenze, dict) else None
            if m:
                out[nome] = min(int(m.group(1)), out.get(nome, 99))
    return out


class FlowJS(Tool):
    name = "flow-js"
    description = (N_("Segue i dati esterni tra funzioni, callback e file JavaScript/TypeScript fino alle operazioni "
                   "pericolose (legge i file con @babel/parser)"))
    executables = ("node",)
    cacheable = True
    license = "MIT"
    versione_di = "@babel/parser"
    install = {"any": N_("tcv setup --only flow-js (npm in una cartella di TCV, senza script; serve Node.js)")}

    def availability(self) -> tuple[ToolState, str]:
        if not which("node"):
            return ToolState.MISSING, tr("serve Node.js (https://nodejs.org), poi tcv setup --only flow-js")
        if parser_version() is None:
            return ToolState.MISSING, (tr("manca il lettore di JavaScript (@babel/parser): tcv setup --only flow-js "
                                       "(npm in una cartella di TCV, senza script)"))
        return ToolState.OK, ""

    def version(self, exe):
        v = parser_version()
        return f"@babel/parser {v}" if v else None

    def applicable(self, ctx):
        return ctx.has_language("javascript") or ctx.has_language("typescript"), tr("nessun file JavaScript/TypeScript")

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        files, skipped = select_files(ctx)
        more = len(files) > MAX_FILES
        files = files[:MAX_FILES]
        workdir.mkdir(parents=True, exist_ok=True)
        listing = workdir / "flow-js-file.json"
        output = workdir / "flow-js-alberi.jsonl"
        listing.write_text(json.dumps([[r, str(ctx.root / r)] for r in files]), encoding="utf-8")
        start = time.monotonic()
        res = run([exe, str(SCRIPT), str(parser_dir()), str(listing), str(output)], timeout=cfg.timeout)
        if res.timed_out:
            raise ToolFailure(tr("la lettura dei file con @babel/parser non e' finita entro {secondi} s", secondi=cfg.timeout))
        if res.returncode != 0 or not output.is_file():
            raise ToolFailure(first_line(res.stderr) or first_line(res.stdout) or f"exit code {res.returncode}")
        parsed, unreadable = {}, []
        with output.open(encoding="utf-8") as fh:
            for line in fh:
                try:
                    data = json.loads(line)
                except (ValueError, RecursionError):
                    continue
                if data.get("e"):
                    unreadable.append(data.get("p", "?"))
                else:
                    parsed[data["p"]] = data
        read_s = time.monotonic() - start
        findings, an = analyze(parsed, Resolver(parsed, tsconfigs(ctx), versioni(ctx)))
        detail = (f"{len(an.functions)} funzioni in {len(an.modules)} file (lettura {read_s:.0f} s, analisi "
                  f"{time.monotonic() - start - read_s:.0f} s)")
        if more:
            detail += f"; letti solo i primi {MAX_FILES} file"
        if skipped:
            detail += f"; saltati perche' minimizzati o troppo grandi: {', '.join(skipped[:5])}"
        if unreadable:
            detail += f"; non leggibili: {', '.join(unreadable[:5])}"
        if an.too_deep or an.too_long:
            detail += f"; non seguite perche' troppo annidate o lunghe: {len(an.too_deep | an.too_long)} funzioni"
        if an.interrupted:
            detail += f"; analisi fermata dopo {MAX_SECONDS} s (risultati parziali)"
        return findings, detail
