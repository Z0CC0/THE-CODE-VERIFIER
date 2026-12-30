"""I controlli scritti nel codice Python, visti da `flow`: cosa si sa di un dato dopo un if, un assert o una funzione
che controlla, e dove finisce un pezzo quando si compone un testo.

Un controllo vale per certe operazioni e non per altre, e a volte sembra valere e non basta (`startswith` senza il
separatore, `endswith` senza il punto davanti, un'espressione che non copre tutto il testo): in quel caso il dato si
porta dietro una nota (vedi flow_deboli) e il messaggio dice perche'.
"""

from __future__ import annotations

import ast
import re
import string
from dataclasses import dataclass

from tcv.tools.flow_base import (
    ALL,
    SQL_TEXT,
    TAG,
    Env,
    Function,
    Module,
    Param,
    Parte,
    Source,
    Summary,
    Value,
    _constant_list,
    _dotted,
    _is_constant,
    _is_none,
    _key,
    _letters,
    _risolve,
    _safe_with,
    contesto_html,
    espressione,
    fra_virgolette,
    join,
)
from tcv.tools.flow_deboli import (
    CON_BARRA,
    IN_JSON,
    NON_ASSOLUTO,
    PROTOCOLLO,
    PUBBLICO,
    QUOTATO,
    RISOLTO,
    SENZA_PUNTI,
    SITO,
    SOLO_TESTO,
    TRA_APICI,
    Debole,
    comuni,
    debole,
    fine,
    inizio,
    unite,
)

Prove = dict[str, frozenset]
NIENTE: frozenset = frozenset()

# Nomi di funzioni che dicono di controllare un indirizzo (is_safe_url, url_has_allowed_host_and_scheme): valgono per
# le funzioni di libreria; di quelle del progetto si legge il corpo.
VALIDATOR_NAME = re.compile(r"(?i)safe|allowed|trusted|valid_(?:url|redirect|next)|whitelist|ammess|consentit")
VALIDATORS = {"isdigit", "isalpha", "isalnum", "isidentifier", "isnumeric", "isdecimal"}
NEUTRI = {"lower", "upper", "strip", "rstrip", "lstrip", "casefold", "removeprefix", "encode", "decode", "expanduser",
          "as_posix", "absolute"}
HOST = re.compile(r"(?i)(?:^|_)(?:host|hostname|domain|dominio|netloc|sito|site|origin)$")
INDIRIZZO = re.compile(r"(?i)url|uri|link|href|next|redirect|return_to|target|dest|address|indirizzo|origin|callback|webhook|endpoint")
UN_SITO = re.compile(r"^\.?[a-z0-9-]+(?:\.[a-z0-9-]+)+$", re.IGNORECASE)
VIETATI = re.compile(r"(?i)block|black|den(?:y|ied)|forbid|banned|bad|danger|unsafe|illegal|viet|proib|blocc|interdett|negat|nera")
IP_BUONI = {"is_global"}
IP_CATTIVI = {"is_private", "is_loopback", "is_link_local", "is_reserved", "is_multicast", "is_unspecified"}
SEPARATORI = {"os.sep", "os.path.sep", "os.altsep"}
RISOLVONO = {"realpath", "abspath", "normpath", "resolve"}
ATTRIBUTI_INDIRIZZO = {"href", "src", "action", "formaction", "xlink:href", "data", "poster"}


@dataclass(frozen=True)
class Soggetto:
    """Di cosa parla un controllo: i posti (`url`, `link.url`, `dati['nome']`), il pezzo di indirizzo, e se il
    confronto e' fatto sul percorso gia' risolto (`os.path.realpath(p).startswith(...)`)."""
    luoghi: tuple[str, ...] = ()
    parte: Parte | None = None
    risolto: bool = False


def luogo(e: ast.AST | None) -> str | None:
    """Il posto dove sta un valore, come testo: `url`, `link.url`, `dati['nome']` (anche `dati.get("nome")`)."""
    if isinstance(e, ast.Name):
        return e.id
    if isinstance(e, ast.Attribute):
        base = luogo(e.value)
        return f"{base}.{e.attr}" if base else None
    chiave = None
    if isinstance(e, ast.Subscript):
        chiave, base = _key(e.slice), luogo(e.value)
    elif isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute) and e.func.attr == "get" and e.args:
        chiave, base = _key(e.args[0]), luogo(e.func.value)
    return f"{base}['{chiave}']" if chiave is not None and base else None


def assegnati(radice: ast.AST, corpo: list[ast.stmt], a_fondo: bool) -> dict[str, list[ast.expr | None]]:
    """Nome -> tutto cio' che gli si assegna (None: un valore che non si legge qui, come in un for)."""
    out: dict[str, list[ast.expr | None]] = {}

    def segna(bersaglio: ast.AST, valore: ast.expr | None) -> None:
        if isinstance(bersaglio, ast.Name):
            out.setdefault(bersaglio.id, []).append(valore)
        elif isinstance(bersaglio, (ast.Tuple, ast.List)):
            for x in bersaglio.elts:
                segna(x, None)
        elif isinstance(bersaglio, ast.Starred):
            segna(bersaglio.value, None)

    nodi = ast.walk(radice) if a_fondo else iter(corpo)
    for n in nodi:
        if isinstance(n, ast.Assign):
            for b in n.targets:
                segna(b, n.value)
        elif isinstance(n, (ast.AnnAssign, ast.NamedExpr)):
            segna(n.target, n.value)
        elif isinstance(n, (ast.AugAssign, ast.For, ast.AsyncFor, ast.comprehension)):
            segna(n.target, None)
        elif isinstance(n, ast.withitem) and n.optional_vars is not None:
            segna(n.optional_vars, None)
        elif isinstance(n, ast.arg):
            out.setdefault(n.arg, []).append(None)
        elif isinstance(n, ast.ExceptHandler) and n.name:
            out.setdefault(n.name, []).append(None)
    return out


def insieme(prove: Prove, altre: Prove) -> Prove:
    """Valgono tutte e due."""
    out = dict(prove)
    for n, p in altre.items():
        out[n] = unite(out[n], p) if n in out else p
    return out


def una_delle(tante: list[Prove]) -> Prove:
    """Ne vale una, non si sa quale: resta cio' che provano tutte."""
    if not tante:
        return {}
    out = dict(tante[0])
    for altra in tante[1:]:
        out = {n: comuni(p, altra[n]) for n, p in out.items() if n in altra}
    return out


class Controlli:
    """La parte del Walker che legge i controlli. Il Walker mette `an`, `mod`, `fn`, `summary`, `eval`, `resolve`."""

    an: object
    mod: Module
    fn: Function | None
    summary: Summary

    def prepara(self) -> None:
        self.env: Env = {}
        self.nodi: dict[str, ast.expr] = {}            # posto -> l'espressione che lo legge
        self.aperti: set[str] = set()                  # variabili di cui si sta gia' leggendo il test
        self.riga = 0
        self.con_luoghi = False                        # env contiene anche posti come `link.url`
        self.fissi: dict[str, str] = {}                # variabile di un ciclo su un elenco scritto nel codice -> il testo
        self.usi: dict[object, list[tuple[str, int]]] = {}   # origine -> (operazione, riga) in questa funzione

    # ------------------------------------------------------------- testi scritti nel codice
    def valori_di(self, nome: str, mod: Module | None = None) -> tuple[list[ast.expr | None], Module]:
        """Tutto cio' che si assegna a un nome: nella funzione, se no nel modulo, se no nel modulo da cui arriva."""
        mod = mod or self.mod
        if self.fn is not None and mod is self.mod:
            if self.fn.valori is None:
                self.fn.valori = assegnati(self.fn.node, [], True)
            if nome in self.fn.valori:
                return self.fn.valori[nome], mod
        for _ in range(4):
            if not mod.valori:
                mod.valori = {**assegnati(mod.tree, mod.tree.body, False), "": [None]}
            if nome in mod.valori:
                return mod.valori[nome], mod
            testa, _, coda = self.an.canonical(mod.imports.get(nome, "")).rpartition(".")
            if testa not in self.an.modules:
                break
            mod, nome = self.an.modules[testa], coda
        return [], mod

    def valore_di(self, e: ast.expr, mod: Module | None = None, passi: int = 0) -> tuple[ast.expr, Module]:
        """L'espressione che sta dietro a un nome assegnato una volta sola (se no il nome stesso)."""
        mod = mod or self.mod
        while isinstance(e, (ast.Name, ast.Attribute)) and passi < 6:
            if isinstance(e, ast.Name):
                valori, dove = ([], mod) if e.id in self.fissi else self.valori_di(e.id, mod)
            else:
                valori, dove = self._di_classe(e, mod)
            if len(valori) != 1 or valori[0] is None:
                break
            e, mod, passi = valori[0], dove, passi + 1
        return e, mod

    def _di_classe(self, e: ast.Attribute, mod: Module) -> tuple[list[ast.expr | None], Module]:
        """`self.MODELLO`, `Config.CARTELLA`: una costante scritta nel corpo della classe; `config.CARTELLA`: di un altro modulo."""
        if not isinstance(e.value, ast.Name):
            return [], mod
        if e.value.id in ("self", "cls") and self.fn is not None and self.fn.cls:
            classe = self.an.classes.get(self.fn.cls)
        else:
            pieno = self.an.canonical(mod.imports.get(e.value.id, f"{mod.name}.{e.value.id}"))
            if pieno in self.an.modules:
                altro = self.an.modules[pieno]
                return assegnati(altro.tree, altro.tree.body, False).get(e.attr, []), altro
            classe = self.an.classes.get(pieno)
        if classe is None or classe.node is None:
            return [], mod
        return assegnati(classe.node, classe.node.body, False).get(e.attr, []), classe.module

    def testo_di(self, e: ast.expr | None, mod: Module | None = None, passi: int = 0) -> str | None:
        """Il testo di un'espressione scritta tutta nel codice; None se non si conosce."""
        if e is None or passi > 6:
            return None
        if isinstance(e, ast.Name) and e.id in self.fissi:
            return self.fissi[e.id]
        e, mod = self.valore_di(e, mod, passi)
        if isinstance(e, ast.Constant):
            return e.value if isinstance(e.value, str) else e.value.decode("latin-1") if isinstance(e.value, bytes) else None
        if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Add):
            a, b = self.testo_di(e.left, mod, passi + 1), self.testo_di(e.right, mod, passi + 1)
            return None if a is None or b is None else a + b
        if isinstance(e, ast.JoinedStr):
            pezzi = [self.testo_di(x.value if isinstance(x, ast.FormattedValue) else x, mod, passi + 1) for x in e.values]
            return None if any(p is None for p in pezzi) else "".join(p or "" for p in pezzi)
        if isinstance(e, ast.Attribute) and _dotted(e) in SEPARATORI:
            return "/"
        if isinstance(e, ast.Call) and _dotted(e.func) == "chr" and len(e.args) == 1 and isinstance(e.args[0], ast.Constant):
            return chr(e.args[0].value) if isinstance(e.args[0].value, int) and 0 <= e.args[0].value < 0x110000 else None
        return None

    def testi_di(self, e: ast.expr | None) -> list[str] | None:
        """Un testo o un elenco di testi scritti nel codice; None se non si conoscono tutti."""
        if e is None:
            return None
        testo = self.testo_di(e)
        if testo is not None:
            return [testo]
        e, mod = self.valore_di(e)
        if isinstance(e, ast.Call) and _dotted(e.func) in ("set", "frozenset", "tuple", "list") and len(e.args) == 1:
            e, mod = self.valore_di(e.args[0], mod)
        voci: list = e.keys if isinstance(e, ast.Dict) else e.elts if isinstance(e, (ast.Tuple, ast.List, ast.Set)) else []
        testi = [self.testo_di(x, mod) for x in voci]
        return [t for t in testi if t is not None] if testi and None not in testi else None

    def inizio_di(self, e: ast.expr | None) -> str:
        """Il testo scritto nel codice con cui comincia un'espressione (`"." + dominio`, f".{d}")."""
        if e is None:
            return ""
        testo = self.testo_di(e)
        if testo is not None:
            return testo
        if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Add):
            return self.inizio_di(e.left)
        if isinstance(e, ast.JoinedStr) and e.values and isinstance(e.values[0], ast.Constant):
            return str(e.values[0].value)
        return ""

    def con_separatore(self, e: ast.expr | None, mod: Module | None = None, passi: int = 0) -> bool:
        """Il nome di una cartella finisce con il separatore (`BASE + os.sep`, f"{BASE}/", os.path.join(BASE, ""))."""
        if e is None or passi > 6:
            return False
        e, mod = self.valore_di(e, mod, passi)
        testo = self.testo_di(e, mod, passi)
        if testo is not None:
            return testo.endswith(("/", "\\"))
        if isinstance(e, ast.Attribute):
            return self.resolve(e, {}) in SEPARATORI
        if isinstance(e, ast.Name):
            return mod.imports.get(e.id, "") in SEPARATORI
        if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Add):
            return self.con_separatore(e.right, mod, passi + 1)
        if isinstance(e, ast.JoinedStr) and e.values:
            ultimo = e.values[-1]
            return self.con_separatore(ultimo.value if isinstance(ultimo, ast.FormattedValue) else ultimo, mod, passi + 1)
        if isinstance(e, ast.Call) and e.args:
            nome = (_dotted(e.func) or "").split(".")[-1]
            return nome == "join" and self.testo_di(e.args[-1], mod) == ""
        return False

    # ------------------------------------------------------------- di cosa parla un controllo
    def soggetto(self, e: ast.expr | None) -> Soggetto:
        risolto = False
        for _ in range(8):
            if isinstance(e, ast.BoolOp) and isinstance(e.op, ast.Or):
                e = e.values[0]
            elif isinstance(e, (ast.NamedExpr, ast.Await)):
                e = getattr(e, "target", None) or e.value
            elif isinstance(e, ast.Call):
                dentro = self._dentro_chiamata(e)
                if dentro is None:
                    break
                risolto = risolto or _risolve(e)
                if isinstance(dentro, list):
                    return Soggetto(tuple(l for x in dentro for l in self.soggetto(x).luoghi), None, risolto)
                e = dentro
            elif isinstance(e, ast.BinOp) and isinstance(e.op, ast.Div):   # BASE / nome
                return Soggetto((*self.soggetto(e.left).luoghi, *self.soggetto(e.right).luoghi), None, risolto)
            else:
                break
        if e is None or isinstance(e, ast.Constant):
            return Soggetto()
        dove = luogo(e)
        if dove is not None and dove not in self.nodi:
            self.nodi[dove] = e
        parte = self.eval(e, self.env).parte if isinstance(e, (ast.Name, ast.Attribute, ast.Subscript, ast.Call)) else None
        return Soggetto((dove,) if dove else (), parte, risolto)

    def _dentro_chiamata(self, e: ast.Call) -> ast.expr | list[ast.expr] | None:
        """L'espressione controllata dentro `str(x)`, `x.lower()`, `os.path.realpath(x)`, `os.path.join(BASE, x)`."""
        f = e.func
        nome = (_dotted(f) or "").split(".")[-1]
        if isinstance(f, ast.Name) and nome in ("str", "Path", "PurePath", "PurePosixPath") and e.args:
            return e.args[0] if len(e.args) == 1 else list(e.args)
        if not isinstance(f, ast.Attribute):
            return e.args[0] if nome in RISOLVONO and e.args else None
        if nome in NEUTRI or (nome == "resolve" and not isinstance(f.value, ast.Call)) or (nome == "resolve" and not e.args):
            return f.value
        if nome in RISOLVONO | {"fspath", "Path"} and e.args:
            return e.args[0]
        if nome in ("join", "joinpath"):
            return list(e.args) if nome == "join" else [f.value, *e.args]
        return None

    def su(self, e: ast.expr | None, prove: frozenset) -> Prove:
        """Le prove messe sui posti di cui parla l'espressione, e sull'indirizzo intero se lei ne e' un pezzo."""
        s = self.soggetto(e)
        return self._su_soggetto(s, prove)

    def _su_soggetto(self, s: Soggetto, prove: frozenset) -> Prove:
        if not prove:
            return {}
        if s.risolto:
            prove = unite(frozenset({RISOLTO}), prove) - {RISOLTO}
        out: Prove = dict.fromkeys(s.luoghi, prove)
        if s.parte is not None and (intero := dalla_parte(s.parte.che, prove, self.mod.path)):
            for dove, origini in s.parte.di:
                v = self.valore_in(dove, self.env)
                if dove not in s.luoghi and v is not None and frozenset(v.labels) == origini:
                    out[dove] = unite(out.get(dove, NIENTE), intero)
        return out

    def valore_in(self, dove: str, env: Env) -> Value | None:
        if dove in env:
            return env[dove]
        nodo = self.nodi.get(dove)
        return self.eval(nodo, env) if nodo is not None and not dove.isidentifier() else None

    def applica(self, env: Env, prove: Prove) -> Env:
        """Le variabili dopo un controllo."""
        out = dict(env)
        self.applica_qui(out, prove)
        return out

    def applica_qui(self, env: Env, prove: Prove) -> None:
        for dove, p in prove.items():
            v = self.valore_in(dove, env)
            if v is None or not v.labels:
                continue
            self._dopo_l_uso(v, p)
            env[dove] = v.prove(lambda c, p=p: unite(c, p))
            self.con_luoghi = self.con_luoghi or not dove.isidentifier()

    def _dopo_l_uso(self, v: Value, prove: frozenset) -> None:
        """Il dato era gia' arrivato a un'operazione: questo controllo viene dopo."""
        for origine in v.labels:
            for tipo, riga in self.usi.get(origine, ()):
                if tipo in prove and self.riga > riga:
                    self.an.dopo.setdefault((tipo, self.mod.path, riga), debole("dopo", self.mod.path, self.riga))

    def dimentica(self, nome: str, env: Env) -> None:
        """`link` cambia: cio' che si sapeva di `link.url` non vale piu'."""
        for k in [k for k in env if k.startswith((nome + ".", nome + "["))]:
            del env[k]

    # ------------------------------------------------------------- i test
    def prove_di(self, test: ast.expr, env: Env) -> tuple[Prove, Prove]:
        """Cio' che si sa quando il test e' vero e quando e' falso."""
        prima, self.env = self.env, env
        self.riga = getattr(test, "lineno", 0)
        try:
            return self.guards(test)
        finally:
            self.env = prima

    def nota(self, nome: str, se_risolto: bool = False) -> Debole:
        return debole(nome, self.mod.path, self.riga, se_risolto)

    def guards(self, test: ast.expr, mixed: bool = False) -> tuple[Prove, Prove]:
        """Variables proven valid when the test is true / false.

        `mixed`: the test is one of several alternatives, as in `c.isalnum() or c == "/"`,
        so a single character may be one piece of a longer text.
        """
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            yes, no = self.guards(test.operand, mixed)
            return no, yes
        if isinstance(test, ast.BoolOp):
            return self._guards_bool(test, mixed)
        if isinstance(test, (ast.NamedExpr, ast.Await)):
            return self.guards(test.value, mixed)
        if isinstance(test, ast.Compare):
            return self._guards_compare(test, mixed) if len(test.ops) == 1 else ({}, {})
        if isinstance(test, ast.Call):
            return self._guards_call(test, mixed)
        if isinstance(test, ast.Attribute) and test.attr in IP_BUONI | IP_CATTIVI:
            found = self.su(test.value, frozenset({PUBBLICO, self.nota("indirizzo-ricontattato")}))
            return (found, {}) if test.attr in IP_BUONI else ({}, found)
        if isinstance(test, ast.Name) and test.id not in self.aperti:   # ok = host in AMMESSI; if not ok: ...
            valore, mod = self.valore_di(test)
            if mod is self.mod and isinstance(valore, (ast.Compare, ast.BoolOp, ast.UnaryOp, ast.Call)):
                self.aperti.add(test.id)
                try:
                    return self.guards(valore, mixed)
                finally:
                    self.aperti.discard(test.id)
        return {}, {}

    def _guards_bool(self, test: ast.BoolOp, mixed: bool) -> tuple[Prove, Prove]:
        conj = isinstance(test.op, ast.And)
        both: Prove = {}  # every part holds: what each one proves
        some: list[Prove] = []  # one holds: what all prove
        for v in test.values:
            both = insieme(both, self.guards(v, mixed)[0 if conj else 1])
            some.append(self.guards(v, True)[1 if conj else 0])
        either = una_delle(some)
        return (both, either) if conj else (either, both)

    # ------------------------------------------------------------- confronti
    def _guards_compare(self, test: ast.Compare, mixed: bool) -> tuple[Prove, Prove]:
        op, left, right = test.ops[0], test.left, test.comparators[0]
        radice = self._guards_stessa_radice(test)
        if radice is not None:
            return radice
        if isinstance(op, (ast.Lt, ast.LtE, ast.Gt, ast.GtE)):
            return self._guards_misura(op, left, right)
        if isinstance(op, (ast.Is, ast.IsNot, ast.Eq, ast.NotEq)) and isinstance(right, ast.Constant) \
                and (right.value is None or isinstance(right.value, bool)) and isinstance(left, (ast.Call, ast.NamedExpr, ast.Name)):
            yes, no = self.guards(left, mixed)   # RX.fullmatch(x) is not None, check(x) == True
            return (yes, no) if isinstance(op, (ast.Is, ast.Eq)) == (right.value is True) else (no, yes)
        if isinstance(op, (ast.In, ast.NotIn)):
            vero, falso = self._guards_in(left, right, mixed)
            return (vero, falso) if isinstance(op, ast.In) else (falso, vero)
        if isinstance(op, (ast.Eq, ast.NotEq)):
            if isinstance(left, ast.Constant):
                left, right = right, left
            vero, falso = self._guards_uguale(left, right, mixed)
            return (vero, falso) if isinstance(op, ast.Eq) else (falso, vero)
        return {}, {}

    def _guards_misura(self, op: ast.cmpop, left: ast.expr, right: ast.expr) -> tuple[Prove, Prove]:
        """`len(x) <= 80`, `set(x) <= AMMESSI`."""
        if not (isinstance(left, ast.Call) and isinstance(left.func, ast.Name) and len(left.args) == 1):
            return {}, {}
        if left.func.id == "len":
            found = self.su(left.args[0], frozenset({self.nota("lunghezza")}))
            return (found, {}) if isinstance(op, (ast.Lt, ast.LtE)) else ({}, found)
        if left.func.id in ("set", "frozenset") and isinstance(op, ast.LtE):
            chars = self.characters(right, True)
            return (self.su(left.args[0], _safe_with(chars)) if chars is not None else {}), {}
        return {}, {}

    def _guards_in(self, left: ast.expr, right: ast.expr, mixed: bool) -> tuple[Prove, Prove]:
        testo = self.testo_di(left)
        if testo is not None:
            return self._guards_contiene(testo, right)
        if isinstance(right, ast.Attribute) and right.attr == "parents":   # BASE in p.parents
            return self.su(right.value, frozenset({self.nota("non-risolto", se_risolto=True)})), {}
        s = self.soggetto(left)
        if not s.luoghi and s.parte is None:
            return {}, {}
        chars = self.characters(right, mixed)
        if chars is None and (isinstance(right, ast.Constant) or self._da_fuori(right)):
            return {}, {}
        falso: Prove = {}
        if _constant_list(right) or VIETATI.search(_dotted(right) or ""):
            falso = self._su_soggetto(s, frozenset({self.nota("siti-vietati" if s.parte or self._nome_di_sito(s) else "elenco-vietati")}))
        elif chars is not None and mixed:   # any(c in ";|&" for c in x): restano tutti gli altri
            resto = "".join(c for c in map(chr, range(32, 127)) if c not in chars)
            falso = self._su_soggetto(s, _safe_with(resto) | {self.nota("elenco-vietati")})
        return self._su_soggetto(s, ALL if chars is None else _safe_with(chars)), falso

    def _guards_uguale(self, left: ast.expr, right: ast.expr, mixed: bool) -> tuple[Prove, Prove]:
        if _is_none(right):
            return {}, {}
        cartella = left.value if isinstance(left, ast.Attribute) and left.attr == "parent" else left.args[0] if (
            isinstance(left, ast.Call) and self.resolve(left.func, {}) == "os.path.dirname" and left.args) else None
        if cartella is not None and not self._da_fuori(right):   # p.parent == BASE: dopo la cartella c'e' solo un nome
            return self.su(cartella, frozenset({"path"})), {}
        s = self.soggetto(left)
        falso: Prove = {}
        one = self.testo_di(right)
        if one is not None or _is_constant(right):
            kinds = _safe_with(one) if mixed and one is not None and len(one) == 1 else ALL
            if one is not None and (s.parte is not None or self._nome_di_sito(s)):
                falso = self._su_soggetto(s, frozenset({self.nota("siti-vietati")}))
            return self._su_soggetto(s, kinds), falso
        if s.risolto and not s.luoghi or not isinstance(right, (ast.Name, ast.Attribute, ast.Call)):
            return {}, {}
        origini = self.eval(right, self.env).labels
        if any(isinstance(o, Source) for o in origini):
            return {}, {}
        return self._su_soggetto(s, ALL if not origini else frozenset({"path", "url", "redirect"})), {}

    def _da_fuori(self, e: ast.expr) -> bool:
        """L'elenco con cui si confronta arriva da fuori (`nome in request.files`): non prova niente."""
        return isinstance(e, (ast.Name, ast.Attribute, ast.Subscript, ast.Call)) and any(
            isinstance(o, Source) and o.who == "web" for o in self.eval(e, self.env).labels)

    def _nome_di_sito(self, s: Soggetto) -> bool:
        return any(HOST.search(re.split(r"[.\[]", l)[-1].strip("']")) for l in s.luoghi)

    def _guards_contiene(self, testo: str, dentro: ast.expr) -> tuple[Prove, Prove]:
        """`".." in nome`, `"sito.it" in url`."""
        if UN_SITO.match(testo) and not testo.startswith(".."):
            return self.su(dentro, frozenset({self.nota("contiene-sito")})), {}
        if testo == "..":
            return {}, self.su(dentro, frozenset({SENZA_PUNTI, self.nota("solo-punti")}))
        if testo == "/":
            return {}, self.su(dentro, frozenset({"path"}))
        if testo in ("../", "..\\"):
            return {}, self.su(dentro, frozenset({self.nota("solo-punti")}))
        if re.search(r"[^\w\s.@\\=?#%-]|--$|__|\s\S|\w\(", testo) or (self.fissi and testo.isalpha() and len(testo) > 1):
            return {}, self.su(dentro, frozenset({self.nota("elenco-vietati")}))
        return {}, {}

    def _guards_stessa_radice(self, test: ast.Compare) -> tuple[Prove, Prove] | None:
        """`os.path.commonpath([base, p]) == base`: p sta dentro base, se prima e' stato risolto (con un ".." dentro
        il confronto passerebbe lo stesso)."""
        op, chiamata, base = test.ops[0], test.left, test.comparators[0]
        if isinstance(base, ast.Call) and not isinstance(chiamata, ast.Call):
            chiamata, base = base, chiamata
        nome = self.resolve(chiamata.func, {}) if isinstance(chiamata, ast.Call) else None
        if not (nome in ("os.path.commonpath", "os.path.commonprefix") and isinstance(op, (ast.Eq, ast.NotEq))
                and isinstance(chiamata, ast.Call) and chiamata.args and isinstance(chiamata.args[0], (ast.List, ast.Tuple))):
            return None
        altri = [x for x in chiamata.args[0].elts if ast.unparse(x) != ast.unparse(base)]
        if len(altri) != 1 or len(chiamata.args[0].elts) < 2:
            return None
        nota = self.nota("prefisso-comune") if nome.endswith("prefix") else self.nota("non-risolto", se_risolto=True)
        found = self.su(altri[0], frozenset({nota}))
        return (found, {}) if isinstance(op, ast.Eq) else ({}, found)

    # ------------------------------------------------------------- chiamate
    def _guards_call(self, test: ast.Call, mixed: bool) -> tuple[Prove, Prove]:
        func = test.func
        if isinstance(func, ast.Name):
            semplice = self._guards_builtin(test, func.id, mixed)
            if semplice is not None:
                return semplice
        funzione = self.funzione_di(test)
        if funzione is not None:
            return self._guards_funzione(test, *funzione)
        attr = func.attr if isinstance(func, ast.Attribute) else ""
        if isinstance(func, ast.Attribute):
            if attr in VALIDATORS:
                return self.su(func.value, ALL), {}
            if attr in ("fullmatch", "match", "search"):
                return self._guards_espressione(test, func)
            if attr == "is_relative_to":
                return self.su(func.value, frozenset({self.nota("non-risolto", se_risolto=True)})), {}
            if attr == "startswith" and test.args:
                return self._guards_inizio(func.value, test.args[0])
            if attr == "endswith" and test.args:
                return self._guards_fine(func.value, test.args[0]), {}
            if self.resolve(func, {}) == "os.path.isabs" and test.args:
                return {}, self.su(test.args[0], frozenset({NON_ASSOLUTO}))
            if attr == "is_absolute":
                return {}, self.su(func.value, frozenset({NON_ASSOLUTO}))
            if attr == "get" and test.args and self._elenco_fisso(func.value):   # TABELLA.get(x): c'e' solo se x e' una chiave
                return self.su(test.args[0], ALL), {}
        if VALIDATOR_NAME.search((_dotted(func) or "").split(".")[-1]) and test.args:   # is_safe_url(dest), url_has_allowed_host_and_scheme(...)
            found: Prove = {}
            for a in test.args:
                found = insieme(found, self.su(a, SITO))
            return found, {}
        return {}, {}

    def _elenco_fisso(self, e: ast.expr) -> bool:
        """Un dizionario scritto nel codice, non riempito coi dati di fuori."""
        if VIETATI.search(_dotted(e) or "") or not isinstance(e, (ast.Name, ast.Attribute)):
            return False
        return (isinstance(self.valore_di(e)[0], (ast.Dict, ast.DictComp)) or _is_constant(e)) and not self.eval(e, self.env).labels

    def _guards_builtin(self, test: ast.Call, nome: str, mixed: bool) -> tuple[Prove, Prove] | None:
        if nome in ("any", "all") and len(test.args) == 1 and isinstance(test.args[0], (ast.GeneratorExp, ast.ListComp)):
            return self._guards_ogni(test.args[0], nome == "all")
        if nome == "bool" and len(test.args) == 1:
            return self.guards(test.args[0], mixed)
        if nome == "isinstance" and len(test.args) == 2:
            tipi = test.args[1].elts if isinstance(test.args[1], ast.Tuple) else [test.args[1]]
            if all(_dotted(t) in ("int", "float", "bool") for t in tipi):
                return self.su(test.args[0], ALL), {}
            return {}, {}
        return None

    def _guards_ogni(self, comp: ast.GeneratorExp | ast.ListComp, tutti: bool) -> tuple[Prove, Prove]:
        """`all(c in AMMESSI for c in x)`, `any(p in x for p in ("..", ";"))`, `any(sito.endswith(d) for d in SITI)`."""
        g = comp.generators[0]
        if len(comp.generators) != 1 or g.ifs or not isinstance(g.target, ast.Name):
            return {}, {}
        nome, voci = g.target.id, self.testi_di(g.iter)
        # un testo solo e' una fila di caratteri, un elenco e' fatto di testi
        if voci is not None and len(voci) == 1 and self.testo_di(g.iter) is not None:
            voci = list(voci[0])
        prima, fissi = self.env, self.fissi
        casi: list[tuple[Prove, Prove]] = []
        try:
            if voci:
                for v in voci[:40]:
                    self.fissi = {**fissi, nome: v}
                    casi.append(self.guards(comp.elt, True))
            else:
                self.env = {**prima, nome: replace_cls(self.eval(g.iter, prima).iterated())}
                casi.append(self.guards(comp.elt, True))
        finally:
            self.env, self.fissi = prima, fissi
        veri, falsi = [c[0] for c in casi], [c[1] for c in casi]
        tutte: Prove = {}
        for p in (veri if tutti else falsi):   # valgono per ogni elemento
            tutte = insieme(tutte, p)
        una = una_delle(falsi if tutti else veri)
        if not voci:
            if nome in tutte:
                tutte = insieme({n: p for n, p in tutte.items() if n != nome}, self.su(g.iter, tutte[nome]))
            una.pop(nome, None)
        return (tutte, una) if tutti else (una, tutte)

    def _guards_espressione(self, test: ast.Call, func: ast.Attribute) -> tuple[Prove, Prove]:
        """re.fullmatch(modello, x), RX.match(x), re.search(modello, x)."""
        modulo = self.resolve(func.value, {}) in ("re", "regex", "re2")
        opzioni = list(test.keywords)
        if modulo:
            if len(test.args) < 2:
                return {}, {}
            modello, su = test.args[0], test.args[1]
            extra = test.args[2:]
        else:
            compilata, _ = self.valore_di(func.value)
            if not (isinstance(compilata, ast.Call) and (_dotted(compilata.func) or "").endswith("compile") and compilata.args):
                return (self.su(test.args[0], ALL) if test.args and func.attr != "search" else {}), {}
            modello, su = compilata.args[0], test.args[0] if test.args else None
            extra, opzioni = compilata.args[1:], compilata.keywords
        compilata, mod = self.valore_di(modello)
        if isinstance(compilata, ast.Call) and (_dotted(compilata.func) or "").endswith("compile") and compilata.args:
            modello, extra = compilata.args[0], compilata.args[1:]
            testo = self.testo_di(modello, mod)
        else:
            testo = self.testo_di(modello)
        if testo is None:   # un modello che non si conosce: ci si fida se copre almeno l'inizio
            return (self.su(su, ALL) if func.attr != "search" else {}), {}
        segni = " ".join(ast.unparse(x) for x in (*extra, *(k.value for k in opzioni if k.arg == "flags")))
        piu_righe = bool(re.search(r"\bM(?:ULTILINE)?\b", segni)) or bool(re.match(r"\(\?[a-z]*m", testo))
        testo = re.sub(r"^\(\?[aiLmsux]+\)", "", testo)
        copre = {"fullmatch": "tutto", "match": "inizio"}.get(func.attr, "pezzo")
        vero, falso = espressione(testo, copre, piu_righe, self.mod.path, self.riga, _safe_with)
        return self.su(su, vero), self.su(su, falso)

    # ------------------------------------------------------------- inizio e fine
    def _guards_inizio(self, chi: ast.expr, arg: ast.expr) -> tuple[Prove, Prove]:
        if isinstance(chi, ast.Call) and self.resolve(chi.func, {}) == "os.path.relpath" and self.testi_di(arg) and chi.args:
            return {}, self.su(chi.args[0], frozenset({"path"}))      # os.path.relpath(p, BASE).startswith("..")
        s = self.soggetto(chi)
        testi = self.testi_di(arg)
        if testi:
            singole = [self._inizio(t, s) for t in testi]
            vero = singole[0][0]
            for altra, _ in singole[1:]:
                vero = comuni(vero, altra)
            falso = frozenset().union(*(f for _, f in singole))
            return self._su_soggetto(s, vero), self._su_soggetto(s, falso)
        elementi = arg.elts if isinstance(arg, ast.Tuple) else [arg]
        chiuso = all(self.con_separatore(x) for x in elementi)
        parla = " ".join((*s.luoghi, *(_dotted(n) or "" for x in elementi for n in ast.walk(x) if isinstance(n, (ast.Name, ast.Attribute)))))
        if s.parte is not None or (INDIRIZZO.search(parla) and not re.search(r"(?i)path|dir|root|folder|cartella|base$", parla)):
            forte = frozenset({"url", "redirect", PROTOCOLLO})
            return self._su_soggetto(s, forte if chiuso else frozenset({PROTOCOLLO, self.nota("prefisso-sito")})), {}
        nota = self.nota("non-risolto", se_risolto=True) if chiuso else self.nota("prefisso-cartella")
        return self._su_soggetto(s, frozenset({nota, "url"})), {}

    def _inizio(self, testo: str, s: Soggetto) -> tuple[frozenset, frozenset]:
        """Cosa prova `x.startswith(testo)` quando e' vero e quando e' falso."""
        if s.parte is not None and s.parte.che in ("host", "ip"):
            return frozenset({self.nota("prefisso-sito")}), frozenset({self.nota("siti-vietati")})
        da_indirizzo = inizio(testo, self.mod.path, self.riga)
        if da_indirizzo is not None:
            return da_indirizzo, frozenset({self.nota("elenco-vietati")})
        if testo in ("/", "\\"):
            return frozenset({"redirect-da-radice", "url", self.nota("doppia-barra")}), frozenset({NON_ASSOLUTO})
        if testo == "//":
            return NIENTE, frozenset({"redirect-non-doppia"})
        if testo.startswith("/") and testo[1] not in "/\\":
            nota = self.nota("non-risolto", se_risolto=True) if testo.endswith("/") else self.nota("prefisso-cartella")
            return frozenset({"redirect", "url", nota}), NIENTE
        if testo.startswith(".."):
            return NIENTE, frozenset({self.nota("solo-punti")})
        if testo.isdigit() or testo in (".", "-", "#", "?", "@"):
            return NIENTE, NIENTE
        return frozenset({self.nota("solo-un-pezzo")}), NIENTE

    def _guards_fine(self, chi: ast.expr, arg: ast.expr) -> Prove:
        s = self.soggetto(chi)
        testi = self.testi_di(arg)
        sito = s.parte is not None and s.parte.che == "host" or self._nome_di_sito(s)
        if testi and not sito and not all(UN_SITO.match(t) and t.strip(".").count(".") for t in testi):
            if all(re.fullmatch(r"\.\w{1,12}(?:\.\w{1,8})?", t) for t in testi):
                return self._su_soggetto(s, frozenset({self.nota("estensione")}))
            return {}
        elementi = arg.elts if isinstance(arg, ast.Tuple) else [arg]
        if not testi:
            if not sito:
                return {}
            testi = [self.inizio_di(x) or "?" for x in elementi]
        if not sito and any(INDIRIZZO.search(l) for l in s.luoghi):   # url.endswith("sito.it"): la fine di un indirizzo e' il percorso
            return self._su_soggetto(s, frozenset({self.nota("contiene-sito")}))
        prove = fine(testi[0], self.mod.path, self.riga)
        for t in testi[1:]:
            prove = comuni(prove, fine(t, self.mod.path, self.riga))
        return self._su_soggetto(s, prove)

    # ------------------------------------------------------------- funzioni del progetto
    def funzione_di(self, e: ast.expr) -> tuple[Function, dict[str, ast.expr]] | None:
        """La funzione del progetto chiamata, e per ogni parametro l'espressione passata."""
        if not isinstance(e, ast.Call):
            return None
        fn = self.an.functions.get(self.resolve(e.func, self.env) or "")
        salta = bool(fn and fn.cls and not any(_dotted(d) == "staticmethod" for d in fn.node.decorator_list))
        if fn is None and isinstance(e.func, ast.Attribute) and e.func.attr in self.an.metodi:
            cls = self.eval(e.func.value, self.env).cls
            fn = self.an.method(cls, e.func.attr) if cls else None
            salta = fn is not None and not any(_dotted(d) == "staticmethod" for d in fn.node.decorator_list)
        if fn is None:
            return None
        nomi = [x.arg for x in (*fn.node.args.posonlyargs, *fn.node.args.args)][1 if salta else 0:]
        passati = {n: a for n, a in zip(nomi, e.args, strict=False) if not isinstance(a, ast.Starred)}
        passati.update({k.arg: k.value for k in e.keywords if k.arg})
        return fn, passati

    def _guards_funzione(self, test: ast.Call, fn: Function, passati: dict[str, ast.expr]) -> tuple[Prove, Prove]:
        self.reads.add(("function", fn.qual))
        vero: Prove = {}
        falso: Prove = {}
        for nome, e in passati.items():
            if fn.summary.vero and fn.summary.vero.get(nome):
                vero = insieme(vero, self.su(e, fn.summary.vero[nome]))
            if fn.summary.falso and fn.summary.falso.get(nome):
                falso = insieme(falso, self.su(e, fn.summary.falso[nome]))
        return vero, falso

    def verita(self, e: ast.expr | None, env: Env) -> None:
        """`return <test>`: cosa si sa dei parametri quando la funzione risponde di si' e quando risponde di no."""
        if self.fn is None:
            return
        costante = e.value if isinstance(e, ast.Constant) else None if e is None else ...
        if costante is ... and isinstance(e, (ast.Compare, ast.BoolOp, ast.UnaryOp, ast.Call, ast.Name, ast.Attribute, ast.NamedExpr)):
            vere, false = self.prove_di(e, env)
            si, no = self._dei_parametri(self.applica(env, vere)), self._dei_parametri(self.applica(env, false))
        else:
            si = no = self._dei_parametri(env)
        if costante is ... or costante:
            self.summary.vero = _anche(self.summary.vero, si)
        if costante is ... or not costante:
            self.summary.falso = _anche(self.summary.falso, no)
        self.summary.passa = _anche(self.summary.passa, self._dei_parametri(env))

    def _dei_parametri(self, env: Env) -> Prove:
        out: Prove = {}
        for nome in self.fn.params if self.fn else ():
            v = env.get(nome)
            prove = v.labels.get(Param(nome), (NIENTE, ()))[0] if v is not None else NIENTE
            if prove:
                out[nome] = prove
        return out

    def dopo_chiamata(self, e: ast.expr, env: Env, ignorata: bool = False) -> None:
        """`controlla(url)`: se la funzione solleva un errore quando non va bene, da qui in poi si sa qualcosa. Se
        invece risponde si' o no e nessuno guarda la risposta (`ignorata`), si mette una nota."""
        while isinstance(e, ast.Await):
            e = e.value
        if not isinstance(e, ast.Call):
            return
        prima, self.env = self.env, env
        self.riga = e.lineno
        try:
            if isinstance(e.func, ast.Attribute) and e.func.attr == "relative_to":   # solleva ValueError se p e' fuori
                self.applica_qui(env, self.su(e.func.value, frozenset({self.nota("non-risolto", se_risolto=True)})))
                return
            trovata = self.funzione_di(e)
            if trovata is None:
                return
            fn, passati = trovata
            passa, vero = fn.summary.passa or {}, fn.summary.vero or {}
            for nome, a in passati.items():
                prove = passa.get(nome, NIENTE)
                persi = (vero.get(nome, NIENTE) & ALL) - prove
                if ignorata and persi and _risponde(fn):
                    prove |= {self.nota("risposta-ignorata")}
                if prove:
                    self.applica_qui(env, self.su(a, prove))
        finally:
            self.env = prima

    # ------------------------------------------------------------- caratteri
    def characters(self, e: ast.expr, mixed: bool) -> str | None:
        """Characters accepted by `c in e`, when they are written in the code."""
        if isinstance(e, ast.Constant):
            return e.value if isinstance(e.value, str) else None
        if isinstance(e, ast.BinOp) and isinstance(e.op, (ast.Add, ast.BitOr)):
            left, right = self.characters(e.left, mixed), self.characters(e.right, mixed)
            return None if left is None or right is None else left + right
        if isinstance(e, ast.Call) and _dotted(e.func) in ("set", "frozenset") and len(e.args) == 1:
            return self.characters(e.args[0], mixed)
        if mixed and isinstance(e, (ast.Tuple, ast.List, ast.Set)):
            return _letters(e)
        return self._named_characters(e, mixed)

    def _named_characters(self, e: ast.expr, mixed: bool) -> str | None:
        """`string.ascii_letters` or a constant of the module."""
        name = _dotted(e) or ""
        head, dot, rest = name.partition(".")
        full = self.mod.imports.get(head, "") + dot + rest
        if full.startswith("string."):
            known = getattr(string, full.removeprefix("string."), None)
            return known if isinstance(known, str) else None
        valore, mod = self.valore_di(e)
        if valore is e or mod is not self.mod:
            return self.mod.texts.get(name)
        return self.characters(valore, mixed)

    # ------------------------------------------------------------- testi composti
    def componi(self, pezzi: list[str | Value]) -> Value:
        """Un testo fatto di pezzi in fila: ogni dato vale per il punto in cui finisce."""
        prima = ""
        dati: list[Value] = []
        fermo: bool | None = None   # il sito dell'indirizzo non viene da fuori
        for p in pezzi:
            if isinstance(p, str):
                prima += p
                continue
            p = p.plain()
            if fermo is None:
                fermo = _sito_fermo(prima, p)
            elif fermo == "forse":
                fermo = prima.split(" x ")[-1][:1] in tuple("/?#:") or all(CON_BARRA in c for c, _ in p.labels.values())
            dati.append(p.prove(lambda c, prima=prima: self.messo(c, prima)) if p.labels else p)
            prima += " x "
        v = join(dati)
        if fermo is True:
            v = v.cleaned({"url", "redirect", PROTOCOLLO} if re.match(r"(?i)https?:", prima) else {"url", "redirect", CON_BARRA})
        v.sql = v.sql or bool(SQL_TEXT.search(prima))
        v.html = v.html or bool(TAG.search(prima))
        return v

    def messo(self, prove: frozenset, prima: str) -> frozenset:
        """Le prove di un dato messo dopo il testo `prima`: alcune protezioni valgono solo in certi punti."""
        if SOLO_TESTO in prove and "html" in prove and "<" in prima:
            prove = self._messo_in_pagina(prove, prima)
        elif IN_JSON in prove and "html" not in prove and re.search(r"(?is)<script\b(?!.*</script)", prima):
            prove |= {self.nota("json-in-script")}
        if TRA_APICI in prove and "sql" in prove and not fra_virgolette(prima):
            prove = (prove - {"sql"}) | {self.nota("fuori-dalle-virgolette")}
        if QUOTATO in prove and "shell" in prove and fra_virgolette(prima):
            prove = (prove - {"shell"}) | {self.nota("dentro-virgolette")}
        if SENZA_PUNTI in prove and prima.rstrip().endswith(("/", "\\")):
            prove |= {"path"}
        return prove

    def _messo_in_pagina(self, prove: frozenset, prima: str) -> frozenset:
        dove, attributo, valore = contesto_html(prima)
        attributo = attributo.lower()
        if dove == "altro" and IN_JSON in prove and re.search(r"(?is)<script\b(?!.*</script)", prima):
            return prove      # JSON con < sostituito: dentro lo script e' un valore e non ne esce
        if dove == "altro":
            return (prove - {"html"}) | {self.nota("html-in-script")}
        if dove == "attributo" and attributo.startswith("on"):
            return (prove - {"html"}) | {self.nota("html-in-evento")}
        if attributo in ATTRIBUTI_INDIRIZZO and not valore.strip() and not prove & {PROTOCOLLO, CON_BARRA, "url", "redirect"}:
            return (prove - {"html"}) | {self.nota("html-in-indirizzo")}
        return prove


def replace_cls(v: Value) -> Value:
    return Value(v.labels, None, v.sql, v.items, v.keys, v.fields, v.html, v.parte)


def _anche(vecchie: Prove | None, nuove: Prove) -> Prove:
    return nuove if vecchie is None else una_delle([vecchie, nuove])


def _risponde(fn: Function) -> bool:
    """La funzione risponde con un valore (`return x in ELENCO`), non solo con un errore."""
    return any(isinstance(n, ast.Return) and n.value is not None and not _is_none(n.value) for n in ast.walk(fn.node))


def _sito_fermo(prima: str, primo: Value) -> bool | str | None:
    """L'indirizzo composto ha il sito scritto nel codice (True), oppure un sito che non viene da fuori e che finisce
    li' ("forse": lo dice il pezzo dopo), oppure no (None: si guarda ancora, False: il sito viene da fuori)."""
    if re.match(r"(?i)https?://[^/\s]+[/?#]", prima) or re.match(r"/[^/\\\s]|[?#]", prima):
        return True
    if re.fullmatch(r"(?i)(?:https?://)?", prima.strip()):
        return False if primo.labels else "forse"
    return False


def dalla_parte(che: str, prove: frozenset, file: str) -> frozenset:
    """Cosa si sa dell'indirizzo intero da un controllo su un suo pezzo."""
    deboli = frozenset(p for p in prove if isinstance(p, Debole))
    if che == "host":
        return deboli | (SITO | {"external"} if "url" in prove else NIENTE) | (prove & {PUBBLICO})
    if che == "ip":
        return deboli | (SITO | {"external"} if "url" in prove else prove & {PUBBLICO})
    if che == "schema" and "url" in prove:
        return frozenset({PROTOCOLLO})
    return deboli if che == "indirizzo" else NIENTE
