"""Le funzioni gemelle: la stessa funzione scritta due o piu' volte nel progetto.

Di ogni funzione si prende un'impronta: la sua forma con i nomi locali numerati, le docstring e i commenti tolti, i
valori fissi coperti (e messi da parte). Stessa impronta e stessi valori: sono la stessa funzione, ne basta una. Stessa
impronta e fino a 3 valori diversi: una funzione sola con quei valori come parametri.

Non basta che si somiglino: ogni nome che la funzione prende da fuori deve voler dire la stessa cosa (stesso import, o
la stessa definizione), altrimenti due corpi uguali fanno cose diverse.
"""

from __future__ import annotations

import ast
import builtins
import hashlib
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from tcv.lingua import M_, Testo
from tcv.semplificazioni.base import IDEA, RISPARMIO, Proposta

MIN_ISTRUZIONI = 5
MIN_PEZZI = 72          # pezzi dell'impronta: circa 50 token (misurato: 1,45 pezzi per token)
MAX_VALORI = 3          # valori diversi fra una copia e l'altra: oltre, i parametri sono troppi
_BUILTIN = frozenset(dir(builtins))


@dataclass
class Funzione:
    """Una funzione del progetto e la sua impronta."""

    file: str
    nome: str
    inizio: int
    fine: int
    impronta: str
    valori: list[str]                     # il testo di ogni valore fisso, nell'ordine in cui compare
    parametri: list[str]
    classe: str = ""                      # la classe che la contiene, «» se non e' un metodo
    liberi: tuple[str, ...] = ()          # i nomi presi da fuori e da dove vengono, in ordine
    linguaggio: str = "python"
    moduli: str = ""                      # JavaScript: esm, cjs (require) o script (nessuno dei due)

    @property
    def righe(self) -> int:
        return self.fine - self.inizio + 1

    @property
    def posto(self) -> tuple[str, int, int]:
        return self.file, self.inizio, self.fine


# ---------------------------------------------------------------- impronta di una funzione Python
class _Impronta:
    """Scrive la forma di una funzione: una lista di pezzi, uguale per due funzioni che fanno la stessa cosa."""

    def __init__(self, funzione: ast.FunctionDef | ast.AsyncFunctionDef):
        self.locali = _nomi_locali(funzione)
        self.numeri: dict[str, int] = {}
        self.pezzi: list[str] = []
        self.valori: list[str] = []
        self.liberi: dict[str, None] = {}
        self.nome = funzione.name
        self._funzione(funzione)

    def _nome(self, nome: str) -> str:
        if nome in self.locali:
            return f"v{self.numeri.setdefault(nome, len(self.numeri))}"
        if nome == self.nome:
            return "io"
        self.liberi[nome] = None
        return nome

    def _funzione(self, n) -> None:
        self.pezzi.append(type(n).__name__)
        for d in n.decorator_list:
            self._nodo(d)
        self._nodo(n.args)
        self._corpo(n.body)

    def _corpo(self, corpo: list[ast.stmt]) -> None:
        self.pezzi.append("{")
        for s in _senza_docstring(corpo):
            self._nodo(s)
        self.pezzi.append("}")

    def _nodo(self, n) -> None:
        if isinstance(n, ast.Name):
            self.pezzi.append(self._nome(n.id))
        elif isinstance(n, ast.arg):
            self.pezzi.append(self._nome(n.arg))
        elif isinstance(n, ast.Constant):
            self.pezzi.append(f"?{type(n.value).__name__}")
            self.valori.append(repr(n.value))
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self.pezzi.append(self._nome(n.name))
            self._funzione(n)
        elif isinstance(n, ast.AnnAssign):  # l'annotazione non cambia cio' che fa
            self.pezzi.append("Assign")
            self._nodo(n.target)
            if n.value is not None:
                self._nodo(n.value)
        elif isinstance(n, ast.AST):
            self._altro(n)

    def _altro(self, n: ast.AST) -> None:
        self.pezzi.append(type(n).__name__)
        for campo, v in ast.iter_fields(n):
            if campo in ("ctx", "type_comment", "kind", "returns", "annotation"):
                continue
            if isinstance(v, list):
                self.pezzi.append("[")
                for x in v:
                    self._nodo(x) if isinstance(x, ast.AST) else self.pezzi.append(self._parola(n, x))
                self.pezzi.append("]")
            elif isinstance(v, ast.AST):
                self._nodo(v)
            elif v is not None:
                self.pezzi.append(self._parola(n, v))

    def _parola(self, n: ast.AST, v) -> str:
        """Un nome che nell'albero e' un testo: `except E as e`, `case x`, un attributo, un parametro per nome."""
        legato = isinstance(n, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar, ast.Global, ast.Nonlocal))
        return self._nome(v) if legato and isinstance(v, str) else f".{v}"


def _senza_docstring(corpo: list[ast.stmt]) -> list[ast.stmt]:
    primo = corpo[0] if corpo else None
    doc = isinstance(primo, ast.Expr) and isinstance(primo.value, ast.Constant) and isinstance(primo.value.value, str)
    return corpo[1:] if doc else corpo


def _nomi_locali(funzione: ast.AST) -> set[str]:
    """I nomi legati dentro la funzione: parametri, assegnamenti, funzioni annidate, import, `as`."""
    out, fuori = set(), set()
    for n in ast.walk(funzione):
        if isinstance(n, ast.arg):
            out.add(n.arg)
        elif isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load):
            out.add(n.id)
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n is not funzione:
            out.add(n.name)
        elif isinstance(n, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and n.name:
            out.add(n.name)
        elif isinstance(n, (ast.Global, ast.Nonlocal)):
            fuori.update(n.names)
    return out - fuori


def _ossatura(corpo: list[ast.stmt]) -> list[str]:
    """I tipi delle istruzioni, in ordine, senza guardare le espressioni: due gemelle hanno la stessa ossatura."""
    out, pila = [], list(reversed(_senza_docstring(corpo)))
    while pila:
        n = pila.pop()
        out.append("Assign" if isinstance(n, ast.AnnAssign) else type(n).__name__)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            pila.extend(reversed(_senza_docstring(n.body)))
            continue
        for campo in ("finalbody", "orelse", "handlers", "cases", "body"):
            figli = getattr(n, campo, None)
            if isinstance(figli, list):
                pila.extend(reversed(figli))
    return out


class _Origini:
    """Che cosa vuol dire, in un modulo, ogni nome preso da fuori. Due copie si possono unire solo se per tutt'e due
    vuol dire lo stesso: lo stesso import, la stessa funzione (con dentro le stesse cose), lo stesso valore fisso. Una
    variabile del modulo che puo' cambiare (`_CACHE = {}`) e' di quel modulo e basta."""

    def __init__(self, albero: ast.Module, rel: str):
        self.rel = rel
        self.importi: dict[str, str] = {}
        self.gia: dict[str, str] = {}
        for s in ast.walk(albero):
            if isinstance(s, ast.Import):
                for a in s.names:
                    intero = a.name if a.asname else a.name.split(".")[0]
                    self.importi[a.asname or intero] = f"import {intero}"
            elif isinstance(s, ast.ImportFrom):
                self.importi.update({a.asname or a.name: f"from {self._modulo(s)} import {a.name}" for a in s.names})
        self.definiti = {nome: s for s in albero.body for nome in _definisce(s)}

    def _modulo(self, s: ast.ImportFrom) -> str:
        """Il modulo di `from x import y`; con i punti davanti, la cartella vera: `.x` in due cartelle non e' lo stesso."""
        if not s.level:
            return s.module or ""
        cartella = PurePosixPath(self.rel).parent
        su = [cartella, *cartella.parents]
        return f"{su[min(s.level - 1, len(su) - 1)].as_posix()}/{(s.module or '').replace('.', '/')}"

    def di(self, nome: str) -> str:
        if nome not in self.gia:
            self.gia[nome] = "in giro"  # una funzione che richiama se stessa passando per un'altra
            self.gia[nome] = self._cerca(nome)
        return self.gia[nome]

    def _cerca(self, nome: str) -> str:
        s = self.definiti.get(nome)
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
            i = _Impronta(s)
            return "def " + _digest([*i.pezzi, *i.valori, *(self.di(n) for n in i.liberi)])[:16]
        if isinstance(s, (ast.Assign, ast.AnnAssign)):
            v = s.value
            return f"? {self.rel} {nome}" if v is None or not _non_cambia(v, nome) else "= " + _digest([ast.dump(v)])[:16]
        if nome in self.importi:
            return self.importi[nome]
        return "" if nome in _BUILTIN else f"? {self.rel} {nome}"


def _definisce(s: ast.stmt) -> list[str]:
    """I nomi che un'istruzione del modulo definisce: una funzione, o le variabili di un assegnamento."""
    if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return [s.name]
    if not isinstance(s, (ast.Assign, ast.AnnAssign)) or s.value is None:
        return []
    return [t.id for t in (s.targets if isinstance(s, ast.Assign) else [s.target]) if isinstance(t, ast.Name)]


def _non_cambia(v: ast.expr, nome: str) -> bool:
    """Un valore fisso: testi, numeri, tuple, espressioni regolari; liste e dizionari solo se il nome e' tutto
    maiuscolo e dentro ci sono solo valori fissi."""
    parti = _parti_fisse(v, nome.isupper())
    return parti is not None and all(_non_cambia(p, nome) for p in parti)


def _parti_fisse(v: ast.expr, anche_liste: bool) -> list[ast.expr] | None:
    """Le parti che devono essere fisse perche' lo sia anche `v`; None se `v` non lo e' comunque."""
    if anche_liste and isinstance(v, (ast.List, ast.Set, ast.Dict)):
        return _elementi(v)
    if isinstance(v, ast.Call) and ast.unparse(v.func) in ("re.compile", "frozenset", "tuple"):
        return [a for a in v.args if not ast.unparse(a).startswith("re.")]
    if isinstance(v, ast.BinOp):
        return [v.left, v.right]
    if isinstance(v, (ast.Tuple, ast.UnaryOp)):
        return v.elts if isinstance(v, ast.Tuple) else [v.operand]
    return [] if isinstance(v, ast.Constant) else None


def _elementi(v: ast.List | ast.Set | ast.Dict) -> list[ast.expr] | None:
    """Gli elementi di un elenco scritto per esteso; None se e' vuoto (si riempie dopo) o se ne apre un altro."""
    if not isinstance(v, ast.Dict):
        return v.elts or None
    chiavi = [k for k in v.keys if k is not None]  # {**altro}: non si sa che cosa c'e' dentro
    return [*chiavi, *v.values] or None if len(chiavi) == len(v.keys) else None


@dataclass
class _Bozza:
    """Una funzione abbastanza lunga da contare, prima di prenderne l'impronta."""

    rel: str
    nodo: ast.FunctionDef | ast.AsyncFunctionDef
    classe: str
    contenitori: list[ast.AST]      # le funzioni che la contengono
    ossatura: tuple[str, ...]


def _bozze(rel: str, albero: ast.Module) -> list[_Bozza]:
    out: list[_Bozza] = []
    pila: list[tuple[ast.AST, str, list[ast.AST]]] = [(albero, "", [])]
    while pila:
        nodo, classe, sopra = pila.pop()
        for campo in ("body", "orelse", "finalbody", "handlers", "cases"):
            for f in getattr(nodo, campo, None) or []:
                if isinstance(f, ast.ClassDef):
                    pila.append((f, f.name, sopra))
                elif isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    pila.append((f, "", [*sopra, f]))
                    ossa = tuple(_ossatura(f.body))
                    if len(ossa) >= MIN_ISTRUZIONI:
                        out.append(_Bozza(rel, f, classe, sopra, ossa))
                elif isinstance(f, (ast.stmt, ast.ExceptHandler, ast.match_case)):
                    pila.append((f, classe, sopra))
    return out


def funzioni_python(alberi: dict[str, ast.Module]) -> list[Funzione]:
    """Le funzioni dei file che possono avere una gemella (stessa ossatura di un'altra), con la loro impronta. Quelle
    che leggono variabili della funzione che le contiene non ci sono: fuori di li' non funzionerebbero."""
    per_ossatura: dict[tuple[str, ...], list[_Bozza]] = defaultdict(list)
    for rel, albero in alberi.items():
        for b in _bozze(rel, albero):
            per_ossatura[b.ossatura].append(b)
    origini: dict[str, _Origini] = {}
    out = []
    for insieme in per_ossatura.values():
        if len(insieme) < 2:
            continue
        for b in insieme:
            if b.rel not in origini:
                origini[b.rel] = _Origini(alberi[b.rel], b.rel)
            sopra = {n for f in b.contenitori for n in _nomi_locali(f)}
            letta = _funzione_python(b.rel, b.nodo, b.classe, sopra, origini[b.rel])
            if letta:
                out.append(letta)
    return out


def _funzione_python(rel: str, f, classe: str, sopra: set[str], origini: _Origini) -> Funzione | None:
    i = _Impronta(f)
    if len(i.pezzi) < MIN_PEZZI or any(n in sopra for n in i.liberi):
        return None
    liberi = tuple(origini.di(n) for n in i.liberi)
    a = f.args
    parametri = [p.arg for p in [*a.posonlyargs, *a.args, *a.kwonlyargs]]
    inizio = min([f.lineno, *(d.lineno for d in f.decorator_list)])
    return Funzione(rel, f.name, inizio, f.end_lineno, _digest(i.pezzi), i.valori, parametri, classe, liberi)


def _digest(pezzi: list[str]) -> str:
    return hashlib.sha256("\0".join(pezzi).encode("utf-8", "replace")).hexdigest()


# ---------------------------------------------------------------- mettere insieme le copie
@dataclass
class Gruppo:
    """Le copie di una funzione; `colonne`: per ogni parametro da aggiungere, il valore che ha in ogni copia."""

    copie: list[Funzione]
    colonne: list[list[str]] = field(default_factory=list)


def _colonne(copie: list[Funzione]) -> list[list[str]]:
    """I valori che cambiano fra le copie; due posizioni che cambiano sempre insieme sono un parametro solo."""
    out: dict[tuple[str, ...], None] = {}
    for riga in zip(*(f.valori for f in copie), strict=True):
        if len(set(riga)) > 1:
            out[riga] = None
    return [list(c) for c in out]


def raggruppa(funzioni: list[Funzione], programma=lambda rel: "") -> list[Gruppo]:
    """I gruppi di gemelle, dentro lo stesso programma: due programmi separati non possono importare la stessa."""
    per_forma: dict[tuple, list[Funzione]] = defaultdict(list)
    for f in funzioni:
        per_forma[(f.linguaggio, programma(f.file), f.impronta, f.liberi)].append(f)
    out = []
    for insieme in per_forma.values():
        resto = sorted(insieme, key=lambda f: f.posto)
        while len(resto) > 1:
            gruppo = [resto[0]]
            altre: list[Funzione] = []
            for f in resto[1:]:
                (gruppo if len(_colonne([*gruppo, f])) <= MAX_VALORI else altre).append(f)
            if len(gruppo) > 1:
                g = _senza_metodi_paralleli(Gruppo(gruppo, _colonne(gruppo)))
                if g:
                    out.append(g)
            resto = altre
    return _senza_annidati(out)


def _senza_metodi_paralleli(g: Gruppo) -> Gruppo | None:
    """Lo stesso metodo in classi diverse e' la stessa interfaccia: cambia di poco apposta, non e' una copia."""
    if g.colonne:
        visti: set[tuple[str, str]] = set()
        tenute = []
        for f in g.copie:
            parallelo = f.classe and any(n == f.nome and c != f.classe for n, c in visti)
            if not parallelo:
                tenute.append(f)
            visti.add((f.nome, f.classe))
        if len(tenute) < 2:
            return None
        return Gruppo(tenute, _colonne(tenute))
    return g


def _senza_annidati(gruppi: list[Gruppo]) -> list[Gruppo]:
    """Una funzione dentro una copia e' copiata con lei: si dice una volta sola, per quella di fuori."""
    grandi = sorted(gruppi, key=lambda g: -sum(f.righe for f in g.copie))
    out: list[Gruppo] = []
    for g in grandi:
        if not any(all(any(_dentro(f, h) for h in altro.copie) for f in g.copie) for altro in out):
            out.append(g)
    return out


def _dentro(f: Funzione, g: Funzione) -> bool:
    return f.file == g.file and g.inizio <= f.inizio and f.fine <= g.fine


# ---------------------------------------------------------------- che cosa dire
@dataclass
class Progetto:
    """Cio' che serve per scegliere quale copia tenere: chi importa chi, le righe dei file, i moduli."""

    importa: dict[str, set[str]]        # file -> file del progetto che importa
    righe: Callable[[str], list[str]]   # le righe di un file, lette solo se servono
    file: set[str]
    nomi: dict[str, str] = field(default_factory=dict)  # file -> nome con cui gli altri lo importano gia'

    def raggiunge(self, da: str, a: str) -> bool:
        """`da` importa `a`, anche passando per altri file."""
        visti, pila = {da}, [da]
        while pila:
            for f in self.importa.get(pila.pop(), ()):
                if f == a:
                    return True
                if f not in visti:
                    visti.add(f)
                    pila.append(f)
        return False


def da_tenere(g: Gruppo, p: Progetto) -> Funzione | None:
    """La copia da tenere: quella che gli altri file possono importare senza girare in tondo; None se non c'e'."""
    def adatta(f: Funzione) -> bool:
        return not any(h.file != f.file and p.raggiunge(f.file, h.file) for h in g.copie)

    buone = [f for f in g.copie if not f.classe and adatta(f)] or [f for f in g.copie if adatta(f)]
    if not buone:
        return None
    gia = {f.file: sum(f.file in p.importa.get(h.file, ()) for h in g.copie) for f in buone}
    return min(buone, key=lambda f: (-gia[f.file], f.nome.startswith("_"), len(f.file), f.posto))


def modulo_python(rel: str, file: set[str]) -> str:
    """Il nome con cui si importa un file: `src/tcv/tools/x.py` -> tcv.tools.x."""
    p = PurePosixPath(rel)
    parti = [] if p.stem == "__init__" else [p.stem]
    cartella = p.parent
    while cartella.name and (cartella / "__init__.py").as_posix() in file:
        parti.insert(0, cartella.name)
        cartella = cartella.parent
    return ".".join(parti)


def _import(tieni: Funzione, copia: Funzione, p: Progetto) -> str:
    """La riga che mette al posto della copia quella da tenere."""
    if tieni.linguaggio == "python":
        if tieni.file == copia.file:
            return f"{copia.nome} = {tieni.nome}" if copia.nome != tieni.nome else ""
        come = f" as {copia.nome}" if copia.nome != tieni.nome else ""
        modulo = p.nomi.get(tieni.file) or modulo_python(tieni.file, p.file)
        return f"from {modulo} import {tieni.nome}{come}"
    if tieni.file == copia.file:
        return f"const {copia.nome} = {tieni.nome};" if copia.nome != tieni.nome else ""
    if copia.moduli == "script":
        return ""
    percorso = _relativo(copia.file, tieni.file)
    if copia.moduli == "cjs":
        come = f": {copia.nome}" if copia.nome != tieni.nome else ""
        return f"const {{ {tieni.nome}{come} }} = require(\"{percorso}\");"
    come = f" as {copia.nome}" if copia.nome != tieni.nome else ""
    return f"import {{ {tieni.nome}{come} }} from \"{percorso}\";"


def _relativo(da: str, a: str) -> str:
    qui, la = PurePosixPath(da).parent.parts, PurePosixPath(a)
    comuni = 0
    for x, y in zip(qui, la.parent.parts, strict=False):
        if x != y:
            break
        comuni += 1
    su = "../" * (len(qui) - comuni) or "./"
    nome = la.name if la.suffix in (".mjs", ".cjs") else la.stem
    return su + "/".join([*la.parts[comuni:-1], nome])


def _schema(g: Gruppo, tieni: Funzione) -> str:
    """Lo schema della funzione unica: la firma con i parametri nuovi e come diventa ogni copia."""
    nuovi = ["value"] if len(g.colonne) == 1 else [f"value{i}" for i in range(1, len(g.colonne) + 1)]
    firma = ", ".join([*tieni.parametri, *nuovi])
    python = tieni.linguaggio == "python"
    segno = "#" if python else "//"
    righe = [f"def {tieni.nome}({firma}): ..." if python else f"function {tieni.nome}({firma}) {{ ... }}"]
    for i, f in enumerate(g.copie[:8]):
        valori = ", ".join([*f.parametri, *(_corto(c[i]) for c in g.colonne)])
        righe.append(f"{segno} {f.nome}({', '.join(f.parametri)})  ->  {tieni.nome}({valori})")
    return "\n".join(righe)


def _corto(valore: str) -> str:
    return valore if len(valore) <= 40 else valore[:37] + "..."


def proposta_gemelle(g: Gruppo, p: Progetto, minimo: int = RISPARMIO) -> Proposta | None:
    """Il gruppo come proposta: sta sulla prima copia da togliere e dice quale tenere."""
    tieni = da_tenere(g, p)
    resta = tieni or min(g.copie, key=lambda f: f.posto)
    altre = [f for f in g.copie if f is not resta]
    risparmio = sum(f.righe for f in altre) - len(altre)
    if risparmio < minimo:
        return None
    qui = altre[0]
    prima = "\n".join(p.righe(qui.file)[qui.inizio - 1:qui.fine])
    ordinate = [qui, *(f for f in g.copie if f is not qui)]
    messaggio = _messaggio_quasi(g, resta) if g.colonne else _messaggio_uguali(g, resta, tieni)
    dopo = _schema(g, resta) if g.colonne else _import(resta, qui, p) or None
    return Proposta("twin-functions", qui.inizio, qui.fine, prima, dopo, risparmio, messaggio, IDEA,
                    _rischio(g, tieni), posti=[f.posto for f in ordinate])


def _messaggio_uguali(g: Gruppo, resta: Funzione, tieni: Funzione | None) -> Testo:
    dove = f"{resta.file}:{resta.inizio}"
    if g.copie[0].classe and len({(f.nome, f.classe) for f in g.copie}) > 1:
        return M_("`{nome}` e' scritta uguale in {n} posti: metterla una volta sola, nella classe da cui le altre "
                  "ereditano o in una funzione comune", nome=resta.nome, n=len(g.copie))
    if tieni is None:
        return M_("`{nome}` e' scritta uguale in {n} posti: metterla in un modulo che gli altri possono importare e "
                  "togliere le copie", nome=resta.nome, n=len(g.copie))
    if resta.moduli == "script" and any(f.file != resta.file for f in g.copie):
        return M_("`{nome}` e' scritta uguale in {n} posti: tenere quella in {dove} e caricare quel file anche dove "
                  "stanno le altre", nome=resta.nome, n=len(g.copie), dove=dove)
    if all(f.file == resta.file for f in g.copie):
        return M_("`{nome}` e' scritta uguale in {n} posti dello stesso file: tenere quella alla riga {riga}",
                  nome=resta.nome, n=len(g.copie), riga=resta.inizio)
    return M_("`{nome}` e' scritta uguale in {n} posti: tenere quella in {dove} e importarla negli altri",
              nome=resta.nome, n=len(g.copie), dove=dove)


def _messaggio_quasi(g: Gruppo, resta: Funzione) -> Testo:
    nomi = ", ".join(dict.fromkeys(f.nome for f in g.copie))
    if len(g.colonne) == 1:
        return M_("{n} funzioni uguali tranne un valore ({nomi}): ne basta una con quel valore come parametro",
                  n=len(g.copie), nomi=nomi if len(nomi) <= 120 else nomi[:117] + "...")
    return M_("{n} funzioni uguali tranne {k} valori ({nomi}): ne basta una con quei valori come parametri",
              n=len(g.copie), k=len(g.colonne), nomi=nomi if len(nomi) <= 120 else nomi[:117] + "...")


def _rischio(g: Gruppo, tieni: Funzione | None) -> Testo:
    if g.colonne:
        return M_("prima di unirle chiedersi se devono restare uguali: se una puo' cambiare senza l'altra, due funzioni "
                  "separate sono giuste")
    if tieni is None:
        return M_("i file che le contengono si importano fra loro: tenerne una in uno di questi farebbe un giro di "
                  "import, serve un modulo a parte")
    return M_("controllare che chi usa le copie possa importare quel file, e che non siano separate apposta (due "
              "programmi che non devono dipendere uno dall'altro)")
