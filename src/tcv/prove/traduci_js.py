"""Un file JavaScript o TypeScript (l'albero di @babel/parser) scritto con i nodi di `ast`, per percorrerlo come Python.

Il cammino delle prove (cammino.py) conosce assegnamenti, rami, cicli, chiamate: qui ogni costrutto di JavaScript
diventa quello di Python che fa la stessa cosa. Cio' che Python non ha diventa la chiamata di una funzione con la
chiocciola davanti (@regex, @tipo, @html...), che libreria_js conosce.

- Le funzioni scritte dentro un'espressione escono fuori, subito prima dell'istruzione, con un nome loro (λ1, λ2).
- `let` e `const` valgono nel loro blocco: una variabile di blocco prende un nome suo (`x·3`), cosi' due variabili con
  lo stesso nome non si confondono mai.
- Se un file usa qualcosa che non si sa tradurre (etichette, `with`, namespace) si alza NonTradotto: di quel file non
  si prova niente."""

from __future__ import annotations

import ast
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

SEGNO = "·"      # x·3: la terza variabile di blocco; davanti c'e' il nome scritto nel file
ANONIMA = "λ"    # λ3: una funzione scritta dentro un'espressione
Nodo = list      # [tipo, riga, colonna, riga finale, colonna finale, {campi}]
Importato = tuple[str, "str | None"]   # (modulo come e' scritto, nome importato; None: il modulo intero)


class NonTradotto(Exception):
    """Un costrutto che qui non si sa scrivere con i nodi di Python."""


@dataclass
class Tradotto:
    albero: ast.Module
    importa: dict[str, Importato] = field(default_factory=dict)
    esporta: dict[str, str] = field(default_factory=dict)           # nome offerto fuori -> nome nel file
    riesporta: dict[str, Importato] = field(default_factory=dict)   # export { a } from "./x"
    tutto_da: list[str] = field(default_factory=list)               # export * from "./x"
    intero: str | None = None                                       # module.exports = nome


@dataclass
class _Funzione:
    del_modulo: bool = False
    fuori: set[str] = field(default_factory=set)     # variabili di una funzione piu' esterna, assegnate qui
    globali: set[str] = field(default_factory=set)   # variabili del modulo, assegnate qui
    propria: bool = True                             # ha un `this` suo che si conosce (metodo)


@dataclass
class _Ambito:
    funzione: _Funzione
    nomi: dict[str, str] = field(default_factory=dict)


def scritto_come(nome: str) -> str:
    """Il nome come sta nel file."""
    return nome.split(SEGNO)[0]


def _c(n: Nodo) -> dict:
    return n[5]


_TRASPARENTI = {"TSAsExpression", "TSNonNullExpression", "TSTypeAssertion", "TSSatisfiesExpression", "TypeCastExpression",
                "ParenthesizedExpression", "TSInstantiationExpression"}
_SOLO_TIPI = {"TSInterfaceDeclaration", "TSTypeAliasDeclaration", "TSDeclareFunction", "TSDeclareMethod", "EmptyStatement",
              "DebuggerStatement", "InterfaceDeclaration", "TypeAlias", "OpaqueType", "DeclareFunction", "DeclareVariable",
              "DeclareClass", "DeclareModule", "DeclareExportDeclaration", "TSNamespaceExportDeclaration", "TSIndexSignature",
              "Directive"}
_FUNZIONI = {"FunctionExpression", "ArrowFunctionExpression"}
_CONFRONTI = {"==": ast.Eq, "===": ast.Eq, "!=": ast.NotEq, "!==": ast.NotEq, "<": ast.Lt, "<=": ast.LtE, ">": ast.Gt,
              ">=": ast.GtE, "in": ast.In}
_LOGICI = {"&&": ast.And, "||": ast.Or}
_PAGINA = {"innerHTML", "outerHTML", "srcdoc"}
_CARICA = ast.Load()


class Traduttore:
    def __init__(self) -> None:
        self.file = Tradotto(ast.Module(body=[], type_ignores=[]))
        self.ambiti: list[_Ambito] = []
        self.prima: list[ast.stmt] = []   # funzioni da definire prima dell'istruzione in corso
        self.giri: list[Callable[[], list[ast.stmt]]] = []   # cosa fa `continue` prima di ricominciare il giro
        self.numero = 0

    # -------------------------------------------------------------- pezzi comuni
    def _qui(self, x: Any, n: Nodo) -> Any:
        x.lineno, x.col_offset, x.end_lineno, x.end_col_offset = n[1], n[2], n[3], n[4]
        return x

    def _nome(self, nome: str, n: Nodo, contesto: ast.expr_context = _CARICA) -> ast.Name:
        return self._qui(ast.Name(nome, contesto), n)

    def _speciale(self, nome: str, n: Nodo, *args: ast.expr) -> ast.Call:
        return self._qui(ast.Call(self._nome(f"@{nome}", n), list(args), []), n)

    def _costante(self, valore: object, n: Nodo) -> ast.Constant:
        return self._qui(ast.Constant(valore), n)

    def _nuovo(self, prefisso: str) -> str:
        self.numero += 1
        return f"{prefisso}{self.numero}"

    # -------------------------------------------------------------- nomi e ambiti
    def _dichiara(self, nome: str, di_blocco: bool) -> None:
        ambito = self.ambiti[-1]
        ambito.nomi.setdefault(nome, self._nuovo(nome + SEGNO) if di_blocco else nome)

    def _trova(self, nome: str) -> tuple[str, _Funzione | None]:
        return next(((a.nomi[nome], a.funzione) for a in reversed(self.ambiti) if nome in a.nomi), (nome, None))

    def _bersaglio(self, nome: str, n: Nodo) -> ast.Name:
        """Il nome da assegnare; se e' di una funzione piu' esterna lo si segna."""
        vero, di = self._trova(nome)
        qui = self.ambiti[-1].funzione
        if di is not qui and not qui.del_modulo:
            (qui.globali if di is None or di.del_modulo else qui.fuori).add(vero)
        return self._nome(vero, n, ast.Store())

    def _predichiara(self, corpo: Iterable[Nodo], di_blocco: bool) -> None:
        """let, const, class e function del blocco: valgono in tutto il blocco, anche prima della riga dove stanno."""
        for s in corpo:
            if s[0] in ("ExportNamedDeclaration", "ExportDefaultDeclaration") and _c(s).get("declaration"):
                s = _c(s)["declaration"]
            if s[0] == "VariableDeclaration" and _c(s)["kind"] != "var":
                for d in _c(s)["declarations"]:
                    for nome in _nomi_legati(_c(d)["id"]):
                        self._dichiara(nome, di_blocco)
            elif s[0] in ("FunctionDeclaration", "ClassDeclaration", "TSEnumDeclaration") and _c(s).get("id"):
                self._dichiara(_c(_c(s)["id"])["name"], di_blocco)

    # -------------------------------------------------------------- il file
    def modulo(self, corpo: list[Nodo]) -> Tradotto:
        self.ambiti.append(_Ambito(_Funzione(del_modulo=True)))
        for s in corpo:
            if s[0] == "ImportDeclaration" and _c(s).get("importKind") != "type":
                self._importa(s)
        self._predichiara(corpo, di_blocco=False)
        for nome in _var_di(corpo):
            self._dichiara(nome, di_blocco=False)
        self.file.albero.body = self._istruzioni(corpo)
        ast.fix_missing_locations(self.file.albero)
        return self.file

    def _importa(self, s: Nodo) -> None:
        da = _c(_c(s)["source"])["value"]
        for x in _c(s).get("specifiers", []):
            if _c(x).get("importKind") == "type":
                continue
            locale = _c(_c(x)["local"])["name"]
            self._dichiara(locale, di_blocco=False)
            self.file.importa[locale] = (da, {"ImportDefaultSpecifier": "default", "ImportNamespaceSpecifier": None}.get(
                x[0], _nome_di(_c(x).get("imported"))))

    # -------------------------------------------------------------- istruzioni
    def _istruzioni(self, corpo: Iterable[Nodo]) -> list[ast.stmt]:
        out: list[ast.stmt] = []
        for s in corpo:
            fuori, self.prima = self.prima, []
            fatte = self._istruzione(s)
            out += [*self.prima, *fatte]
            self.prima = fuori
        return out

    def _istruzione(self, s: Nodo) -> list[ast.stmt]:
        if s[0] in _SOLO_TIPI or _c(s).get("declare") or s[0] == "ImportDeclaration":
            return []
        fa = getattr(self, f"_s_{s[0]}", None)
        if fa is None:
            raise NonTradotto(s[0])
        return [self._qui(x, s) if not hasattr(x, "lineno") else x for x in fa(s)]

    def _blocco(self, s: Nodo | None) -> list[ast.stmt]:
        """Il corpo di un if, di un ciclo, di un try: con le sue variabili."""
        if s is None:
            return []
        corpo = _c(s)["body"] if s[0] == "BlockStatement" else [s]
        self.ambiti.append(_Ambito(self.ambiti[-1].funzione))
        self._predichiara(corpo, di_blocco=True)
        fatte = self._istruzioni(corpo)
        self.ambiti.pop()
        return fatte or [ast.Pass()]

    def _s_BlockStatement(self, s: Nodo) -> list[ast.stmt]:
        return self._blocco(s)

    def _s_ExpressionStatement(self, s: Nodo) -> list[ast.stmt]:
        e = _sotto(_c(s)["expression"])
        if e[0] == "AssignmentExpression":
            return self._assegna(e)
        if e[0] == "SequenceExpression":
            return [x for y in _c(e)["expressions"] for x in self._s_ExpressionStatement(["", *y[1:5], {"expression": y}])]
        return [ast.Expr(self.e(e))]

    def _s_VariableDeclaration(self, s: Nodo) -> list[ast.stmt]:
        return [x for d in _c(s)["declarations"] for x in self._dichiarata(d, _c(s)["kind"])]

    def _dichiarata(self, d: Nodo, tipo: str) -> list[ast.stmt]:
        dove, valore = _c(d)["id"], _c(d).get("init")
        if valore is None:
            return [] if tipo == "var" else [self._qui(ast.Assign([self._lega(dove)], self._costante(None, d)), d)]
        valore = _sotto(valore)
        if dove[0] == "Identifier" and tipo != "var":
            if valore[0] in _FUNZIONI:
                return [self._funzione(valore, self._trova(_c(dove)["name"])[0])]
            if modulo := self._da_modulo(valore):
                self._importato(_c(dove)["name"], modulo)
                return []
        if dove[0] == "ObjectPattern" and tipo != "var" and _solo_nomi(dove) and (modulo := self._da_modulo(valore)):
            for p in _c(dove).get("properties", []):
                self._importato(_c(_c(p)["value"])["name"], _dentro(modulo, _nome_di(_c(p)["key"])))
            return []
        return self._smonta(dove, self.e(valore), d)

    def _importato(self, nome: str, modulo: Importato) -> None:
        """`const cp = require("child_process")`: come un import, anche dentro una funzione (con un nome suo)."""
        if len(self.ambiti) > 1:
            self.ambiti[-1].nomi[nome] = self._nuovo(nome + SEGNO)
        self.file.importa[self.ambiti[-1].nomi[nome]] = modulo

    def _da_modulo(self, valore: Nodo) -> Importato | None:
        """`require("fs").promises`, `cp.exec` con cp importato, `promisify(cp.exec)`: sempre la stessa funzione di
        libreria, con un altro nome."""
        valore = _sotto(valore)
        if m := _richiesto(valore):
            return m
        if valore[0] == "Identifier":
            nome, di = self._trova(_c(valore)["name"])
            m = self.file.importa.get(nome) if di is not None else None
            return m if m and not m[0].startswith((".", "/", "@/", "~")) else None
        if valore[0] == "MemberExpression" and not _c(valore).get("computed"):
            base = self._da_modulo(_c(valore)["object"])
            return _dentro(base, _nome_di(_c(valore)["property"])) if base else None
        if valore[0] == "CallExpression" and (_puntato(_c(valore)["callee"]) or "").split(".")[-1] == "promisify" \
                and len(_c(valore).get("arguments", [])) == 1:
            m = self._da_modulo(_c(valore)["arguments"][0])
            return m if m and m[1] else None
        return None

    def _lega(self, dove: Nodo) -> ast.Name:
        return self._nome(self._trova(_c(dove)["name"])[0], dove, ast.Store())

    def _smonta(self, dove: Nodo, valore: ast.expr, n: Nodo) -> list[ast.stmt]:
        """`const { a, b: { c } = {}, ...resto } = valore`, `[x, y] = valore`: un assegnamento per nome."""
        if dove[0] == "Identifier":
            return [self._qui(ast.Assign([self._bersaglio(_c(dove)["name"], dove)], valore), n)]
        if dove[0] == "AssignmentPattern":
            return self._smonta(_c(dove)["left"], self._speciale("se-nullo", dove, valore, self.e(_c(dove)["right"])), n)
        if dove[0] in ("MemberExpression", "OptionalMemberExpression"):
            return [self._qui(ast.Assign([self._membro(dove, ast.Store())], valore), n)]
        if dove[0] in _TRASPARENTI:
            return self._smonta(_c(dove)["expression"], valore, n)
        if dove[0] not in ("ObjectPattern", "ArrayPattern"):
            raise NonTradotto(dove[0])
        out: list[ast.stmt] = []
        if not isinstance(valore, ast.Name):
            nome = self._nuovo("@t")
            out.append(self._qui(ast.Assign([self._nome(nome, dove, ast.Store())], valore), n))
        else:
            nome = valore.id
        for parte, sotto in self._parti(dove, nome):
            out += self._smonta(parte, sotto, n)
        return out

    def _parti(self, dove: Nodo, nome: str) -> list[tuple[Nodo, ast.expr]]:
        out: list[tuple[Nodo, ast.expr]] = []
        if dove[0] == "ArrayPattern":
            for i, x in enumerate(_c(dove).get("elements", [])):
                if x is not None:
                    out.append((_c(x)["argument"], self._speciale("resto", x)) if x[0] == "RestElement" else
                               (x, self._qui(ast.Subscript(self._nome(nome, x), self._costante(i, x), _CARICA), x)))
            return out
        for p in _c(dove).get("properties", []):
            if p[0] == "RestElement":
                out.append((_c(p)["argument"], self._speciale("resto", p)))
            else:
                chiave = _c(p)["key"]
                base = self._nome(nome, p)
                preso = self._qui(ast.Subscript(base, self.e(chiave), _CARICA), p) if _c(p).get("computed") else \
                    self._qui(ast.Attribute(base, _nome_di(chiave), _CARICA), p)
                out.append((_c(p)["value"], preso))
        return out

    def _assegna(self, e: Nodo) -> list[ast.stmt]:
        """Un assegnamento fatto per conto suo."""
        op, dove, valore = _c(e)["operator"], _sotto(_c(e)["left"]), _sotto(_c(e)["right"])
        if op == "=":
            if (offerto := self._offerto(dove)) is not None:
                return self._esporta_cjs(offerto, valore, e)
            if dove[0] == "Identifier" and valore[0] in _FUNZIONI:
                nome = self._sollevata(valore)
                return [self._qui(ast.Assign([self._bersaglio(_c(dove)["name"], dove)], nome), e)]
            nuovo = self.e(valore)
        else:
            nuovo = self._composto(op, self.e(dove), self.e(valore), e)
        extra: list[ast.stmt] = []
        if dove[0] in ("MemberExpression", "OptionalMemberExpression") and not _c(dove).get("computed"):
            ultimo = _nome_di(_c(dove)["property"])
            if ultimo in _PAGINA:
                return [self._qui(ast.Expr(self._speciale("html", e, nuovo)), e)]
            if ultimo in ("location", "href") and _e_location(dove):
                return [self._qui(ast.Expr(self._speciale("vai", e, nuovo)), e)]
        elif dove[0] == "Identifier" and _c(dove)["name"] == "location" and self._trova("location")[1] is None:
            return [self._qui(ast.Expr(self._speciale("vai", e, nuovo)), e)]
        return [*extra, *self._smonta(dove, nuovo, e)]

    def _composto(self, op: str, a: ast.expr, b: ast.expr, n: Nodo) -> ast.expr:
        """Il valore di `a += b`, `a ||= b`, `a ??= b`."""
        if op == "+=":
            return self._qui(ast.BinOp(a, ast.Add(), b), n)
        if op in ("||=", "&&="):
            return self._qui(ast.BoolOp(_LOGICI[op[:2]](), [a, b]), n)
        return self._speciale("se-nullo" if op == "??=" else "conto", n, a, b)

    # --- quello che il file offre agli altri
    def _offerto(self, dove: Nodo) -> str | None:
        """`module.exports` -> "", `exports.x` e `module.exports.x` -> "x"; None: un altro assegnamento."""
        if len(self.ambiti) != 1:
            return None
        nome = _puntato(dove)
        if nome == "module.exports" or nome == "exports":
            return ""
        for inizio in ("module.exports.", "exports."):
            if nome and nome.startswith(inizio) and "." not in nome[len(inizio):]:
                return nome[len(inizio):]
        return None

    def _esporta_cjs(self, offerto: str, valore: Nodo, n: Nodo) -> list[ast.stmt]:
        if offerto:
            return self._offri(offerto, valore, n)
        if valore[0] == "AssignmentExpression" and _c(valore)["operator"] == "=":   # module.exports = exports = x
            return self._esporta_cjs("", _sotto(_c(valore)["right"]), n)
        if valore[0] == "ObjectExpression":
            out: list[ast.stmt] = []
            for p in _c(valore).get("properties", []):
                if p[0] == "ObjectProperty" and not _c(p).get("computed"):
                    out += self._offri(_nome_di(_c(p)["key"]), _sotto(_c(p)["value"]), p)
                elif p[0] == "ObjectMethod" and not _c(p).get("computed"):
                    out += self._offri(_nome_di(_c(p)["key"]), p, p)
                elif p[0] == "SpreadElement" and (m := _richiesto(_sotto(_c(p)["argument"]))) and m[1] is None:
                    self.file.tutto_da.append(m[0])
            return out
        if m := _richiesto(valore):
            if m[1] is None:
                self.file.tutto_da.append(m[0])
            return []
        out = self._offri("default", valore, n)
        self.file.intero = self.file.esporta.get("default")
        return out

    def _offri(self, nome: str, valore: Nodo, n: Nodo) -> list[ast.stmt]:
        """Il nome con cui il file offre quel valore, e l'istruzione che lo prepara se non ha gia' un nome."""
        if valore[0] == "Identifier":
            self.file.esporta[nome] = self._trova(_c(valore)["name"])[0]
            return []
        if m := _richiesto(valore):
            self.file.riesporta[nome] = m
            return []
        locale = self._nuovo(nome + SEGNO)
        self.file.esporta[nome] = locale
        if valore[0] in _FUNZIONI or valore[0] in ("ObjectMethod", "FunctionDeclaration"):
            return [self._funzione(valore, locale)]
        if valore[0] in ("ClassExpression", "ClassDeclaration"):
            return [self._classe(valore, locale)]
        return [self._qui(ast.Assign([self._nome(locale, n, ast.Store())], self.e(valore)), n)]

    def _s_ExportNamedDeclaration(self, s: Nodo) -> list[ast.stmt]:
        c = _c(s)
        if c.get("exportKind") == "type":
            return []
        if c.get("source"):
            da = _c(c["source"])["value"]
            for x in c.get("specifiers", []):
                if x[0] == "ExportNamespaceSpecifier":
                    self.file.riesporta[_nome_di(_c(x)["exported"])] = (da, None)
                elif x[0] == "ExportSpecifier":
                    self.file.riesporta[_nome_di(_c(x)["exported"])] = (da, _nome_di(_c(x)["local"]))
            return []
        for x in c.get("specifiers", []):
            self.file.esporta[_nome_di(_c(x)["exported"])] = _nome_di(_c(x)["local"])
        if not c.get("declaration"):
            return []
        d = c["declaration"]
        if d[0] == "VariableDeclaration":
            nomi = [x for v in _c(d)["declarations"] for x in _nomi_legati(_c(v)["id"])]
        else:
            nomi = [_c(_c(d)["id"])["name"]] if _c(d).get("id") and _c(d)["id"][0] == "Identifier" else []
        self.file.esporta.update({x: x for x in nomi})
        return self._istruzione(d)

    def _s_ExportDefaultDeclaration(self, s: Nodo) -> list[ast.stmt]:
        d = _sotto(_c(s)["declaration"])
        if d[0] in _SOLO_TIPI:
            return []
        if d[0] in ("FunctionDeclaration", "ClassDeclaration") and _c(d).get("id"):
            self.file.esporta["default"] = _c(_c(d)["id"])["name"]
            return self._istruzione(d)
        return self._offri("default", d, s)

    def _s_ExportAllDeclaration(self, s: Nodo) -> list[ast.stmt]:
        self.file.tutto_da.append(_c(_c(s)["source"])["value"])
        return []

    def _s_TSExportAssignment(self, s: Nodo) -> list[ast.stmt]:
        return self._esporta_cjs("", _sotto(_c(s)["expression"]), s)

    def _s_TSImportEqualsDeclaration(self, s: Nodo) -> list[ast.stmt]:
        rif = _c(s)["moduleReference"]
        if rif[0] != "TSExternalModuleReference":
            raise NonTradotto(rif[0])
        self._dichiara(_c(_c(s)["id"])["name"], di_blocco=False)
        self.file.importa[_c(_c(s)["id"])["name"]] = (_c(_c(rif)["expression"])["value"], None)
        return []

    # --- funzioni e classi
    def _s_FunctionDeclaration(self, s: Nodo) -> list[ast.stmt]:
        if not _c(s).get("body"):
            return []
        return [self._funzione(s, self._trova(_c(_c(s)["id"])["name"])[0] if _c(s).get("id") else "default")]

    def _s_ClassDeclaration(self, s: Nodo) -> list[ast.stmt]:
        return [self._classe(s, self._trova(_c(_c(s)["id"])["name"])[0])]

    def _sollevata(self, n: Nodo) -> ast.Name:
        """Una funzione dentro un'espressione: la definizione va prima dell'istruzione, qui resta il nome."""
        nome = self._nuovo(ANONIMA)
        self.prima.append(self._funzione(n, nome))
        return self._nome(nome, n)

    def _funzione(self, n: Nodo, nome: str, *, metodo: bool = False) -> ast.FunctionDef | ast.AsyncFunctionDef:
        c = _c(n)
        fuori, self.prima = self.prima, []
        giri, self.giri = self.giri, []
        freccia = n[0] == "ArrowFunctionExpression"
        f = _Funzione(propria=metodo or (freccia and self.ambiti[-1].funzione.propria))
        self.ambiti.append(_Ambito(f))
        argomenti = ast.arguments(posonlyargs=[], args=[], vararg=None, kwonlyargs=[], kw_defaults=[], kwarg=None, defaults=[])
        inizio: list[ast.stmt] = []
        if metodo:
            argomenti.args.append(self._qui(ast.arg("this"), n))
        for i, p in enumerate(c.get("params", [])):
            inizio += self._parametro(p, i, argomenti)
        corpo = c["body"]
        if corpo[0] == "BlockStatement":
            self._predichiara(_c(corpo)["body"], di_blocco=False)
            for x in _var_di(_c(corpo)["body"]):
                self._dichiara(x, di_blocco=False)
            dentro = [*self.prima, *inizio, *self._istruzioni(_c(corpo)["body"])]
        else:
            valore = self.e(corpo)
            dentro = [*self.prima, *inizio, self._qui(ast.Return(valore), corpo)]
        if c.get("generator"):   # `function*`: chiamarla non esegue ancora niente
            dentro.append(self._qui(ast.Expr(self._qui(ast.Yield(None), n)), n))
        for tipo, nomi in ((ast.Nonlocal, f.fuori), (ast.Global, f.globali)):
            if nomi:
                dentro.insert(0, self._qui(tipo(sorted(nomi)), n))
        self.ambiti.pop()
        self.prima, self.giri = fuori, giri
        genere = ast.AsyncFunctionDef if c.get("async") else ast.FunctionDef
        return self._qui(genere(nome, argomenti, dentro or [ast.Pass()], []), n)

    def _parametro(self, p: Nodo, i: int, argomenti: ast.arguments) -> list[ast.stmt]:
        """Il parametro, e le istruzioni che lo smontano o gli danno il valore predefinito."""
        if p[0] == "TSParameterProperty":   # constructor(private radice: string)
            vero = _c(p)["parameter"]
            nome = _c(_c(vero)["left"] if vero[0] == "AssignmentPattern" else vero)["name"]
            fatte = self._parametro(vero, i, argomenti)
            campo = self._qui(ast.Attribute(self._nome("this", p), nome, ast.Store()), p)
            return [*fatte, self._qui(ast.Assign([campo], self._nome(nome, p)), p)]
        if p[0] == "RestElement":
            if _c(p)["argument"][0] != "Identifier":
                raise NonTradotto("RestElement")
            self._dichiara(_c(_c(p)["argument"])["name"], di_blocco=False)
            argomenti.vararg = self._qui(ast.arg(_c(_c(p)["argument"])["name"]), p)
            return []
        for nome in _nomi_legati(p):
            self._dichiara(nome, di_blocco=False)
        if p[0] == "Identifier":
            if _c(p)["name"] != "this":   # `this: Tipo` di TypeScript
                argomenti.args.append(self._qui(ast.arg(_c(p)["name"]), p))
            return []
        smontato = _c(p)["left"] if p[0] == "AssignmentPattern" else p
        chiavi = {_nome_di(_c(x)["key"]) for x in _c(smontato).get("properties", []) if x[0] == "ObjectProperty"} \
            if smontato[0] == "ObjectPattern" else set()
        if smontato[0] == "Identifier":
            interno = _c(smontato)["name"] + SEGNO
        else:
            interno = "@richiesta" if i == 0 and chiavi & {"query", "params", "body", "headers", "cookies"} else f"@p{i}"
        argomenti.args.append(self._qui(ast.arg(interno), p))
        return self._smonta(p, self._nome(interno, p), p)

    def _classe(self, n: Nodo, nome: str) -> ast.ClassDef:
        c = _c(n)
        basi = [self.e(c["superClass"])] if c.get("superClass") else []
        fuori, self.prima = self.prima, []
        corpo: list[ast.stmt] = []
        for m in _c(c["body"])["body"]:
            if m[0] in ("ClassMethod", "ClassPrivateMethod") and _c(m).get("body"):
                chiave = "__init__" if _c(m).get("kind") == "constructor" else self._chiave(m)
                if _c(m).get("kind") in ("get", "set"):
                    chiave = f"{chiave}{SEGNO}{_c(m)['kind']}"
                corpo.append(self._funzione(m, chiave, metodo=True))
            elif m[0] in ("ClassProperty", "ClassPrivateProperty", "ClassAccessorProperty"):
                corpo += self._campo_di_classe(m)
            elif m[0] == "StaticBlock":
                raise NonTradotto(m[0])
        self.prima = fuori
        return self._qui(ast.ClassDef(nome, basi, [], corpo or [ast.Pass()], []), n)

    def _campo_di_classe(self, m: Nodo) -> list[ast.stmt]:
        valore = _c(m).get("value")
        if valore is None:
            return []
        chiave = self._chiave(m)
        valore = _sotto(valore)
        if valore[0] in _FUNZIONI:
            return [self._funzione(valore, chiave, metodo=True)]
        dentro, self.prima = self.prima, []
        fatta = self._qui(ast.Assign([self._nome(chiave, m, ast.Store())], self.e(valore)), m)
        fatte = [*self.prima, fatta]
        self.prima = dentro
        return fatte

    def _chiave(self, m: Nodo) -> str:
        return self._nuovo("@campo") if _c(m).get("computed") else _nome_di(_c(m)["key"])

    # --- rami e cicli
    def _s_ReturnStatement(self, s: Nodo) -> list[ast.stmt]:
        valore = _c(s).get("argument")
        return [ast.Return(self.e(valore) if valore else None)]

    def _s_ThrowStatement(self, s: Nodo) -> list[ast.stmt]:
        return [ast.Raise(self.e(_c(s)["argument"]), None)]

    def _s_IfStatement(self, s: Nodo) -> list[ast.stmt]:
        test = self.e(_c(s)["test"])
        return [ast.If(test, self._blocco(_c(s)["consequent"]), self._blocco(_c(s).get("alternate")))]

    def _ciclo(self, s: Nodo, prima_del_giro: Callable[[], list[ast.stmt]]) -> list[ast.stmt]:
        self.giri.append(prima_del_giro)
        corpo = self._blocco(_c(s)["body"])
        self.giri.pop()
        return corpo

    def _s_WhileStatement(self, s: Nodo) -> list[ast.stmt]:
        return [ast.While(self.e(_c(s)["test"]), self._ciclo(s, list), [])]

    def _s_DoWhileStatement(self, s: Nodo) -> list[ast.stmt]:
        def esci() -> list[ast.stmt]:
            test = self.e(_c(s)["test"])
            return [self._qui(ast.If(self._qui(ast.UnaryOp(ast.Not(), test), s), [self._qui(ast.Break(), s)], []), s)]
        corpo = self._ciclo(s, esci)
        return [ast.While(self._costante(True, s), [*corpo, *esci()], [])]

    def _s_ForStatement(self, s: Nodo) -> list[ast.stmt]:
        c = _c(s)
        self.ambiti.append(_Ambito(self.ambiti[-1].funzione))
        inizio: list[ast.stmt] = []
        if c.get("init"):
            if c["init"][0] == "VariableDeclaration":
                self._predichiara([c["init"]], di_blocco=True)
                inizio = self._istruzioni([c["init"]])
            else:
                inizio = self._istruzioni([["ExpressionStatement", *c["init"][1:5], {"expression": c["init"]}]])

        def avanza() -> list[ast.stmt]:
            return self._istruzioni([["ExpressionStatement", *c["update"][1:5], {"expression": c["update"]}]]) if c.get("update") else []
        test = self.e(c["test"]) if c.get("test") else self._costante(True, s)
        corpo = self._ciclo(s, avanza)
        fatte = [*inizio, self._qui(ast.While(test, [*corpo, *avanza()], []), s)]
        self.ambiti.pop()
        return fatte

    def _giro_su(self, s: Nodo, lista: ast.expr) -> list[ast.stmt]:
        """for (const x of lista), for (const k in oggetto)."""
        self.ambiti.append(_Ambito(self.ambiti[-1].funzione))
        dove = _c(s)["left"]
        if dove[0] == "VariableDeclaration":
            self._predichiara([dove], di_blocco=True)
            dove = _c(_c(dove)["declarations"][0])["id"]
        if dove[0] == "Identifier":
            bersaglio, smonta = self._bersaglio(_c(dove)["name"], dove), []
        elif dove[0] == "ArrayPattern" and all(x and x[0] == "Identifier" for x in _c(dove)["elements"]):
            bersaglio = self._qui(ast.Tuple([self._bersaglio(_c(x)["name"], x) for x in _c(dove)["elements"]], ast.Store()), dove)
            smonta = []
        else:
            nome = self._nuovo("@t")
            bersaglio = self._nome(nome, dove, ast.Store())
            smonta = self._smonta(dove, self._nome(nome, dove), dove)
        corpo = self._ciclo(s, list)
        self.ambiti.pop()
        return [ast.For(bersaglio, lista, [*smonta, *corpo], [])]

    def _s_ForOfStatement(self, s: Nodo) -> list[ast.stmt]:
        return self._giro_su(s, self.e(_c(s)["right"]))

    def _s_ForInStatement(self, s: Nodo) -> list[ast.stmt]:
        return self._giro_su(s, self._speciale("chiavi", _c(s)["right"], self.e(_c(s)["right"])))

    def _s_BreakStatement(self, s: Nodo) -> list[ast.stmt]:
        if _c(s).get("label"):
            raise NonTradotto("break con etichetta")
        return [ast.Break()]

    def _s_ContinueStatement(self, s: Nodo) -> list[ast.stmt]:
        if _c(s).get("label") or not self.giri or self.giri[-1] is _DENTRO_SWITCH:
            raise NonTradotto("continue")
        return [*self.giri[-1](), ast.Continue()]

    def _s_SwitchStatement(self, s: Nodo) -> list[ast.stmt]:
        """switch(x): una fila di if. Se un `break` sta in mezzo a un caso, la fila sta dentro un ciclo di un giro solo."""
        c = _c(s)
        soggetto = self.e(c["discriminant"])
        out: list[ast.stmt] = []
        if not isinstance(soggetto, (ast.Name, ast.Attribute)):
            nome = self._nuovo("@t")
            out.append(self._qui(ast.Assign([self._nome(nome, s, ast.Store())], soggetto), s))
            soggetto = self._nome(nome, s)
        casi = c.get("cases", [])
        self.ambiti.append(_Ambito(self.ambiti[-1].funzione))
        self._predichiara([x for k in casi for x in _c(k)["consequent"]], di_blocco=True)
        in_mezzo = any(_esce(x) for k in casi for x in _senza_break(_c(k)["consequent"])[0])
        if in_mezzo:
            self.giri.append(_DENTRO_SWITCH)
        gruppi = self._gruppi(casi, soggetto)
        if in_mezzo:
            self.giri.pop()
        self.ambiti.pop()
        fila: list[ast.stmt] = []
        for test, corpo in reversed(gruppi):
            fila = corpo if test is None else [self._qui(ast.If(test, corpo, fila), s)]
        if in_mezzo:
            return [*out, self._qui(ast.While(self._costante(True, s), [*fila, self._qui(ast.Break(), s)], []), s)]
        return [*out, *fila]

    def _gruppi(self, casi: list[Nodo], soggetto: ast.expr) -> list[tuple[ast.expr | None, list[ast.stmt]]]:
        """(prova, corpo) dei casi, col predefinito in fondo; un caso senza `break` continua con quelli dopo."""
        corpi = [self._istruzioni(_senza_break(_c(k)["consequent"])[0]) for k in casi]
        finiti = [_senza_break(_c(k)["consequent"])[1] for k in casi]
        gruppi: list[tuple[ast.expr | None, list[ast.stmt]]] = []
        prove: list[ast.expr] = []
        predefinito: list[ast.stmt] | None = None
        fra_i_prossimi = False
        for i, k in enumerate(casi):
            if _c(k).get("test"):
                valore = _c(k)["test"]
                prove.append(self._qui(ast.Compare(soggetto, [ast.Eq()], [self.e(valore)]), valore))
            else:
                fra_i_prossimi = True
            if not _c(k)["consequent"] and i + 1 < len(casi):
                continue
            corpo: list[ast.stmt] = []
            for j in range(i, len(casi)):
                corpo += corpi[j]
                if finiti[j]:
                    break
            corpo = corpo or [ast.Pass()]
            if fra_i_prossimi:   # `case "a": default: ...`: il predefinito vale anche per quei casi
                predefinito = corpo
            elif prove:
                gruppi.append((prove[0] if len(prove) == 1 else self._qui(ast.BoolOp(ast.Or(), prove), k), corpo))
            prove, fra_i_prossimi = [], False
        gruppi.append((None, predefinito or []))
        return gruppi

    def _s_TryStatement(self, s: Nodo) -> list[ast.stmt]:
        c = _c(s)
        corpo = self._blocco(c["block"])
        gestori: list[ast.ExceptHandler] = []
        if c.get("handler"):
            h = c["handler"]
            self.ambiti.append(_Ambito(self.ambiti[-1].funzione))
            nome = None
            if _c(h).get("param"):
                for x in _nomi_legati(_c(h)["param"]):
                    self._dichiara(x, di_blocco=True)
                nome = self._trova(_c(_c(h)["param"])["name"])[0] if _c(h)["param"][0] == "Identifier" else None
            gestori = [self._qui(ast.ExceptHandler(None, nome, self._blocco(_c(h)["body"])), h)]
            self.ambiti.pop()
        fine = self._blocco(c["finalizer"]) if c.get("finalizer") else []
        return [ast.Try(corpo, gestori, [], fine)]

    def _s_TSEnumDeclaration(self, s: Nodo) -> list[ast.stmt]:
        """enum Colore { Rosso = "r" }: un oggetto che non cambia."""
        chiavi, valori = [], []
        membri = _c(s).get("members") or _c(_c(s).get("body") or ["", 0, 0, 0, 0, {}]).get("members") or []
        for i, m in enumerate(membri):
            chiavi.append(self._costante(_nome_di(_c(m)["id"]), m))
            valori.append(self.e(_c(m)["initializer"]) if _c(m).get("initializer") else self._costante(i, m))
        nome = self._bersaglio(_c(_c(s)["id"])["name"], s)
        return [ast.Assign([nome], self._qui(ast.Dict(chiavi, valori), s))]

    # -------------------------------------------------------------- espressioni
    def e(self, n: Nodo) -> ast.expr:
        n = _sotto(n)
        if n[0] in _FUNZIONI:
            return self._sollevata(n)
        fa = getattr(self, f"_x_{n[0]}", None)
        if fa is None:
            raise NonTradotto(n[0])
        fatta = fa(n)
        return fatta if hasattr(fatta, "lineno") else self._qui(fatta, n)

    def _x_Identifier(self, n: Nodo) -> ast.expr:
        nome = _c(n)["name"]
        vero, di = self._trova(nome)
        if di is None and nome in ("undefined", "NaN", "Infinity"):
            return ast.Constant(None if nome == "undefined" else 0)
        return ast.Name(vero, _CARICA)

    def _x_ThisExpression(self, n: Nodo) -> ast.expr:
        return ast.Name("this" if self.ambiti[-1].funzione.propria and not self.ambiti[-1].funzione.del_modulo else "@this", _CARICA)

    def _x_Super(self, n: Nodo) -> ast.expr:
        return ast.Name("@super", _CARICA)

    def _x_Import(self, n: Nodo) -> ast.expr:
        return ast.Name("@importa", _CARICA)

    def _x_ImportExpression(self, n: Nodo) -> ast.expr:
        return self._speciale("importa", n, self.e(_c(n)["source"]))

    def _x_MetaProperty(self, n: Nodo) -> ast.expr:
        return ast.Name("@meta", _CARICA)

    def _x_StringLiteral(self, n: Nodo) -> ast.expr:
        return ast.Constant(_c(n).get("value", ""))

    def _x_NumericLiteral(self, n: Nodo) -> ast.expr:
        return ast.Constant(_c(n).get("value", 0))

    def _x_BigIntLiteral(self, n: Nodo) -> ast.expr:
        return ast.Constant(int(str(_c(n).get("value", 0)), 0))

    def _x_BooleanLiteral(self, n: Nodo) -> ast.expr:
        return ast.Constant(bool(_c(n).get("value", False)))

    def _x_NullLiteral(self, n: Nodo) -> ast.expr:
        return ast.Constant(None)

    def _x_RegExpLiteral(self, n: Nodo) -> ast.expr:
        return self._speciale("regex", n, self._costante(_c(n).get("pattern", ""), n), self._costante(_c(n).get("flags", ""), n))

    def _x_TemplateLiteral(self, n: Nodo) -> ast.expr:
        pezzi: list[ast.expr] = []
        valori = _c(n).get("expressions", [])
        for i, q in enumerate(_c(n)["quasis"]):
            testo = _c(q).get("value")
            if testo:
                pezzi.append(self._costante(testo, q))
            if i < len(valori):
                pezzi.append(self._qui(ast.FormattedValue(self.e(valori[i]), -1, None), valori[i]))
        return ast.JoinedStr(pezzi)

    def _x_TaggedTemplateExpression(self, n: Nodo) -> ast.expr:
        return self._speciale("etichetta", n, self.e(_c(n)["tag"]), *(self.e(x) for x in _c(_c(n)["quasi"]).get("expressions", [])))

    def _membro(self, n: Nodo, contesto: ast.expr_context = _CARICA) -> ast.expr:
        c = _c(n)
        proprieta = _sotto(c["property"])
        if not c.get("computed"):
            return self._qui(ast.Attribute(self.e(c["object"]), _nome_di(proprieta), contesto), n)
        if proprieta[0] == "StringLiteral":
            return self._qui(ast.Attribute(self.e(c["object"]), _c(proprieta).get("value", ""), contesto), n)
        return self._qui(ast.Subscript(self.e(c["object"]), self.e(proprieta), contesto), n)

    def _x_MemberExpression(self, n: Nodo) -> ast.expr:
        if _puntato(n) == "module.exports" and self.file.intero:
            return ast.Name(self.file.intero, _CARICA)
        return self._membro(n)

    _x_OptionalMemberExpression = _membro

    def _argomenti(self, args: list[Nodo]) -> list[ast.expr]:
        return [self._qui(ast.Starred(self.e(_c(a)["argument"]), _CARICA), a) if a[0] == "SpreadElement" else self.e(a) for a in args]

    def _x_CallExpression(self, n: Nodo) -> ast.expr:
        if m := _richiesto(n):
            return self._modulo_richiesto(m, n)
        return ast.Call(self.e(_c(n)["callee"]), self._argomenti(_c(n).get("arguments", [])), [])

    _x_OptionalCallExpression = _x_CallExpression
    _x_NewExpression = _x_CallExpression

    def _modulo_richiesto(self, m: Importato, n: Nodo) -> ast.expr:
        """require("fs") dentro un'espressione: come se fosse importato con un nome suo."""
        nome = self._nuovo("@modulo")
        self.file.importa[nome] = (m[0], None)
        base = self._nome(nome, n)
        return base if m[1] is None else ast.Attribute(base, m[1], _CARICA)

    def _x_AwaitExpression(self, n: Nodo) -> ast.expr:
        return ast.Await(self.e(_c(n)["argument"]))

    def _x_YieldExpression(self, n: Nodo) -> ast.expr:
        return ast.Yield(self.e(_c(n)["argument"]) if _c(n).get("argument") else None)

    def _x_AssignmentExpression(self, n: Nodo) -> ast.expr:
        """Un assegnamento dentro un'espressione: `if ((m = re.exec(x)))`."""
        op, dove = _c(n)["operator"], _sotto(_c(n)["left"])
        valore = self.e(_c(n)["right"])
        if op != "=":
            valore = self._composto(op, self.e(dove), valore, n)
        if dove[0] == "Identifier":
            return ast.NamedExpr(self._bersaglio(_c(dove)["name"], dove), valore)
        if dove[0] in ("MemberExpression", "OptionalMemberExpression"):
            return self._speciale("scrivi", n, self.e(_c(dove)["object"]), valore)
        raise NonTradotto("assegnamento dentro un'espressione")

    def _x_UpdateExpression(self, n: Nodo) -> ast.expr:
        dove = _sotto(_c(n)["argument"])
        conto = self._speciale("conto", n, self.e(dove))
        if dove[0] == "Identifier":
            return ast.NamedExpr(self._bersaglio(_c(dove)["name"], dove), conto)
        return self._speciale("scrivi", n, self.e(_c(dove)["object"]), conto)

    def _x_UnaryExpression(self, n: Nodo) -> ast.expr:
        op, x = _c(n)["operator"], _c(n)["argument"]
        if op == "void":
            return self._speciale("sequenza", n, self.e(x), self._costante(None, n))
        if op == "delete":
            dentro = _sotto(x)
            base = self.e(_c(dentro)["object"]) if dentro[0] in ("MemberExpression", "OptionalMemberExpression") else self.e(x)
            return self._speciale("scrivi", n, base, self._costante(None, n))
        if op == "!":
            return ast.UnaryOp(ast.Not(), self.e(x))
        if op == "-" and _sotto(x)[0] == "NumericLiteral":
            return ast.Constant(-_c(_sotto(x)).get("value", 0))
        return self._speciale("tipo" if op == "typeof" else "numero" if op == "+" else "conto", n, self.e(x))

    def _x_BinaryExpression(self, n: Nodo) -> ast.expr:
        op, a, b = _c(n)["operator"], self.e(_c(n)["left"]), self.e(_c(n)["right"])
        if op == "+":
            return ast.BinOp(a, ast.Add(), b)
        if op in _CONFRONTI:
            return ast.Compare(a, [_CONFRONTI[op]()], [b])
        return self._speciale("istanza" if op == "instanceof" else "conto", n, a, b)

    def _x_PrivateName(self, n: Nodo) -> ast.expr:   # `#campo in oggetto`
        return ast.Constant(_nome_di(n))

    def _x_LogicalExpression(self, n: Nodo) -> ast.expr:
        a, b = self.e(_c(n)["left"]), self.e(_c(n)["right"])
        op = _c(n)["operator"]
        return self._speciale("se-nullo", n, a, b) if op == "??" else ast.BoolOp(_LOGICI[op](), [a, b])

    def _x_ConditionalExpression(self, n: Nodo) -> ast.expr:
        return ast.IfExp(self.e(_c(n)["test"]), self.e(_c(n)["consequent"]), self.e(_c(n)["alternate"]))

    def _x_SequenceExpression(self, n: Nodo) -> ast.expr:
        return self._speciale("sequenza", n, *(self.e(x) for x in _c(n)["expressions"]))

    def _x_ArrayExpression(self, n: Nodo) -> ast.expr:
        vuoto = ["NullLiteral", *n[1:5], {}]
        return ast.List(self._argomenti([x or vuoto for x in _c(n).get("elements", [])]), _CARICA)

    def _x_ObjectExpression(self, n: Nodo) -> ast.expr:
        chiavi: list[ast.expr | None] = []
        valori: list[ast.expr] = []
        for p in _c(n).get("properties", []):
            if p[0] == "SpreadElement":
                chiavi.append(None)
                valori.append(self.e(_c(p)["argument"]))
                continue
            chiave = _c(p)["key"]
            chiavi.append(self.e(chiave) if _c(p).get("computed") else self._costante(_nome_di(chiave), chiave))
            valori.append(self._sollevata(p) if p[0] == "ObjectMethod" else self.e(_c(p)["value"]))
        return ast.Dict(chiavi, valori)

    def _x_ClassExpression(self, n: Nodo) -> ast.expr:
        nome = self._nuovo("Classe" + SEGNO)
        self.prima.append(self._classe(n, nome))
        return ast.Name(nome, _CARICA)

    # --- JSX
    def _x_JSXElement(self, n: Nodo) -> ast.expr:
        c = _c(n)
        dentro = [x for a in _c(c.get("openingElement") or ["", 0, 0, 0, 0, {}]).get("attributes", []) for x in self._attributo_jsx(a)]
        for f in c.get("children", []):
            if f[0] in ("JSXElement", "JSXFragment"):
                dentro.append(self.e(f))
            elif f[0] in ("JSXExpressionContainer", "JSXSpreadChild") and _c(f)["expression"][0] != "JSXEmptyExpression":
                dentro.append(self.e(_c(f)["expression"]))
        return self._speciale("jsx", n, *dentro)

    _x_JSXFragment = _x_JSXElement

    def _attributo_jsx(self, a: Nodo) -> list[ast.expr]:
        if a[0] == "JSXSpreadAttribute":
            return [self.e(_c(a)["argument"])]
        valore = _c(a).get("value")
        if valore is None or valore[0] != "JSXExpressionContainer" or _c(valore)["expression"][0] == "JSXEmptyExpression":
            return []
        dentro = _sotto(_c(valore)["expression"])
        if _c(_c(a)["name"]).get("name") == "dangerouslySetInnerHTML":
            if dentro[0] == "ObjectExpression":
                for p in _c(dentro).get("properties", []):
                    if p[0] == "ObjectProperty" and _nome_di(_c(p)["key"]) == "__html":
                        return [self._speciale("html", a, self.e(_c(p)["value"]))]
            return [self._speciale("html", a, self._speciale("resto", a), self.e(dentro))]
        return [self.e(dentro)]


def _DENTRO_SWITCH() -> list[ast.stmt]:
    """`continue` dentro uno switch che e' diventato un ciclo: ricomincerebbe il ciclo sbagliato."""
    raise NonTradotto("continue dentro uno switch")


# ------------------------------------------------------------------ guardare l'albero di Babel
def _sotto(n: Nodo) -> Nodo:
    """L'espressione senza parentesi e senza tipi: `(x as string)!` -> x."""
    while n[0] in _TRASPARENTI:
        n = _c(n)["expression"]
    return n


def _nome_di(n: Nodo | None) -> str:
    """Il nome di una proprieta', di un campo privato, di un nome importato."""
    if n is None:
        return ""
    c = _c(n)
    if n[0] == "PrivateName":
        return "#" + _nome_di(c["id"])
    return str(c.get("name", c.get("value", "")))


def _nomi_legati(p: Nodo) -> list[str]:
    """I nomi che nascono da una dichiarazione, anche smontando oggetti e liste."""
    if p[0] == "Identifier":
        return [_c(p)["name"]]
    if p[0] == "AssignmentPattern":
        return _nomi_legati(_c(p)["left"])
    if p[0] == "RestElement":
        return _nomi_legati(_c(p)["argument"])
    if p[0] == "ObjectPattern":
        return [x for q in _c(p).get("properties", []) for x in _nomi_legati(_c(q)["value"] if q[0] == "ObjectProperty" else q)]
    if p[0] == "ArrayPattern":
        return [x for q in _c(p).get("elements", []) if q for x in _nomi_legati(q)]
    return []


def _var_di(corpo: Iterable[Nodo]) -> list[str]:
    """Le variabili `var` della funzione, in qualunque blocco stiano."""
    out: list[str] = []
    da_fare: list = list(corpo)
    while da_fare:
        n = da_fare.pop()
        if not isinstance(n, list) or not n:
            continue
        if not isinstance(n[0], str):
            da_fare += n
            continue
        if n[0] in _FUNZIONI or n[0] in ("FunctionDeclaration", "ClassDeclaration", "ClassExpression", "ObjectMethod"):
            continue
        if n[0] == "VariableDeclaration" and _c(n)["kind"] == "var":
            out += [x for d in _c(n)["declarations"] for x in _nomi_legati(_c(d)["id"])]
        da_fare += [v for v in _c(n).values() if isinstance(v, list)]
    return sorted(set(out))


def _puntato(n: Nodo) -> str | None:
    """`module.exports.x`."""
    n = _sotto(n)
    if n[0] == "Identifier":
        return _c(n)["name"]
    if n[0] == "MemberExpression" and not _c(n).get("computed"):
        base = _puntato(_c(n)["object"])
        return f"{base}.{_nome_di(_c(n)['property'])}" if base else None
    return None


def _e_location(dove: Nodo) -> bool:
    nome = _puntato(dove) or ""
    return nome in ("window.location", "document.location", "location.href", "window.location.href", "document.location.href",
                    "top.location", "parent.location", "self.location")


def _richiesto(n: Nodo) -> Importato | None:
    """require("x") -> ("x", None); require("x").y -> ("x", "y")."""
    n = _sotto(n)
    if n[0] == "CallExpression":
        chi, args = _c(n)["callee"], _c(n).get("arguments", [])
        if chi[0] == "Identifier" and _c(chi)["name"] == "require" and len(args) == 1 and args[0][0] == "StringLiteral":
            return _c(args[0]).get("value", ""), None
    if n[0] == "MemberExpression" and not _c(n).get("computed"):
        base = _richiesto(_c(n)["object"])
        if base and base[1] is None and _c(n)["object"][0] == "CallExpression":
            return base[0], _nome_di(_c(n)["property"])
    return None


def _dentro(modulo: Importato, nome: str) -> Importato:
    return modulo[0], f"{modulo[1]}.{nome}" if modulo[1] else nome


def _solo_nomi(dove: Nodo) -> bool:
    return all(p[0] == "ObjectProperty" and not _c(p).get("computed") and _c(p)["value"][0] == "Identifier" for p in _c(dove).get("properties", []))


def _senza_break(corpo: list[Nodo]) -> tuple[list[Nodo], bool]:
    """Il corpo di un `case` senza il break finale, e se il caso finisce li'."""
    if len(corpo) == 1 and corpo[0][0] == "BlockStatement":
        dentro, finito = _senza_break(_c(corpo[0])["body"])
        return [["BlockStatement", *corpo[0][1:5], {"body": dentro}]], finito
    if corpo and corpo[-1][0] == "BreakStatement" and not _c(corpo[-1]).get("label"):
        return corpo[:-1], True
    return corpo, bool(corpo) and corpo[-1][0] in ("ReturnStatement", "ThrowStatement", "ContinueStatement")


def _esce(n: Any) -> bool:
    """C'e' un `break` che esce dallo switch (non da un ciclo o da uno switch piu' interno)."""
    if not isinstance(n, list) or not n:
        return False
    if not isinstance(n[0], str):
        return any(_esce(x) for x in n)
    if n[0] == "BreakStatement":
        return True
    if n[0] in _FUNZIONI or n[0].endswith(("WhileStatement", "SwitchStatement")) or n[0].startswith("For") or n[0] in (
            "FunctionDeclaration", "ClassDeclaration", "ObjectMethod"):
        return False
    return any(_esce(v) for v in _c(n).values() if isinstance(v, list))


def traduci(corpo: list[Nodo]) -> Tradotto:
    return Traduttore().modulo(corpo)
