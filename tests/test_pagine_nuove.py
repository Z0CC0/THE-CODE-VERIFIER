"""Le pagine delle regole per gli strumenti arrivati dopo la prima stesura, e il controllo che ogni regola che TCV
puo' produrre ne abbia una.

Gli id che uno strumento puo' produrre si ricavano dal suo sorgente (vedi `_ids_del_modulo`):
- Finding(rule_id="...") con un testo fisso;
- le funzioni che costruiscono un Finding con l'id preso da un parametro, anche dentro un f-string con un
  prefisso (f"tauri-{regola}"), seguite fino ai testi che ricevono, anche passando per altre funzioni;
- gli id presi da una variabile di un ciclo for su una tabella di tuple del modulo, su un elenco scritto li', o
  sui valori che una funzione del modulo aggiunge a una lista.
Gli id costruiti in altro modo (da un elenco di un altro modulo, dai marcatori dei commenti) si danno a mano in
MANUALI. Una regola nuova senza pagina fa fallire il collaudo, e anche uno strumento interno nuovo di cui il
collaudo non sa ricavare gli id: in quel caso va aggiunto a MANUALI.
"""

from __future__ import annotations

import ast
import inspect
from functools import cache
from pathlib import Path

import pytest

import tcv.dinamica
from tcv import deps, pagine
from tcv.semplificazioni import REGOLE
from tcv.tools import (
    builtin_tools,
    clippy,
    flow,
    flow_js,
    kubelinter,
    logic,
    lychee,
    pytypes,
    ruff,
    secrets,
    squawk,
    todo,
)

_FUNZIONI = (ast.FunctionDef, ast.AsyncFunctionDef)
_COMPRENSIONI = (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)


# ------------------------------------------------------------------ ricavare gli id dal sorgente
class _Modulo:
    def __init__(self, testo: str):
        self.albero = ast.parse(testo)
        self.padri = {id(f): p for p in ast.walk(self.albero) for f in ast.iter_child_nodes(p)}
        self.globali: dict[str, ast.expr] = {}
        self.funzioni: dict[str, ast.AST] = {}
        for n in self.albero.body:
            if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                self.globali[n.targets[0].id] = n.value
            elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and n.value is not None:
                self.globali[n.target.id] = n.value
            elif isinstance(n, _FUNZIONI):
                self.funzioni[n.name] = n

    def sopra(self, nodo, tipi):
        n = self.padri.get(id(nodo))
        while n is not None and not isinstance(n, tipi):
            n = self.padri.get(id(n))
        return n


def _parametri(fn) -> tuple[list[str], list[str], bool]:
    pos = [a.arg for a in fn.args.posonlyargs + fn.args.args]
    metodo = bool(pos) and pos[0] in ("self", "cls")
    return (pos[1:] if metodo else pos), [a.arg for a in fn.args.kwonlyargs], metodo


def _nome_chiamato(c: ast.Call) -> str | None:
    return c.func.id if isinstance(c.func, ast.Name) else c.func.attr if isinstance(c.func, ast.Attribute) else None


def _testi_tabella(m: _Modulo, it: ast.expr, indice: int | None, passi: int = 3) -> set[str] | None:
    """I testi in posizione `indice` (o i testi stessi) delle voci di cio' che un for scorre."""
    if passi < 0:
        return None
    if isinstance(it, ast.Name) and it.id in m.globali:
        return _testi_tabella(m, m.globali[it.id], indice, passi - 1)
    voci: list[ast.expr] | None = None
    if isinstance(it, (ast.List, ast.Tuple, ast.Set)):
        voci = list(it.elts)
    elif isinstance(it, ast.Call) and isinstance(it.func, ast.Name) and it.func.id in m.funzioni:
        fn = m.funzioni[it.func.id]
        voci = [c.args[0] for c in ast.walk(fn) if isinstance(c, ast.Call) and _nome_chiamato(c) == "append"
                and isinstance(c.func, ast.Attribute) and len(c.args) == 1]
        voci += [y.value for y in ast.walk(fn) if isinstance(y, ast.Yield) and y.value is not None]
    if not voci:
        return None
    out = set()
    for v in voci:
        if indice is not None:
            if not isinstance(v, (ast.Tuple, ast.List)) or len(v.elts) <= indice:
                return None
            v = v.elts[indice]
        if not (isinstance(v, ast.Constant) and isinstance(v.value, str)):
            return None
        out.add(v.value)
    return out


def _da_ciclo(m: _Modulo, nome: str, sede) -> set[str] | None:
    """Se `nome` e' la variabile di un ciclo che contiene `sede`, i testi che puo' prendere."""
    n = sede
    while (n := m.padri.get(id(n))) is not None:
        cicli = [(n.target, n.iter)] if isinstance(n, (ast.For, ast.AsyncFor)) else \
            [(g.target, g.iter) for g in n.generators] if isinstance(n, _COMPRENSIONI) else []
        for bersaglio, it in cicli:
            if isinstance(bersaglio, ast.Name) and bersaglio.id == nome:
                return _testi_tabella(m, it, None)
            if isinstance(bersaglio, ast.Tuple):
                nomi = [e.id if isinstance(e, ast.Name) else None for e in bersaglio.elts]
                if nome in nomi:
                    return _testi_tabella(m, it, nomi.index(nome))
        if isinstance(n, _FUNZIONI):
            return None
    return None


def _risolvi(m: _Modulo, espr, sede):
    """("ids", testi) | ("param", funzione, posizione, parola chiave, prefisso, suffisso) | ("ignoto", testo)."""
    pre = suf = ""
    if isinstance(espr, ast.Constant) and isinstance(espr.value, str):
        return "ids", {espr.value}
    if isinstance(espr, ast.JoinedStr):
        valori = [p for p in espr.values if isinstance(p, ast.FormattedValue)]
        if len(valori) == 1 and isinstance(valori[0].value, ast.Name) and valori[0].conversion == -1 \
                and valori[0].format_spec is None:
            i = espr.values.index(valori[0])
            pre = "".join(str(p.value) for p in espr.values[:i] if isinstance(p, ast.Constant))
            suf = "".join(str(p.value) for p in espr.values[i + 1:] if isinstance(p, ast.Constant))
            espr = valori[0].value
    if isinstance(espr, ast.Name):
        fn = m.sopra(sede, _FUNZIONI)
        if fn is not None:
            pos, kw, _ = _parametri(fn)
            if espr.id in pos or espr.id in kw:
                return "param", fn, (pos.index(espr.id) if espr.id in pos else None), espr.id, pre, suf
        testi = _da_ciclo(m, espr.id, sede)
        if testi is not None:
            return "ids", {pre + t + suf for t in testi}
    return "ignoto", ast.unparse(espr)


def _strumento(m: _Modulo, chiamata: ast.Call) -> str | None:
    tool = next((k.value for k in chiamata.keywords if k.arg == "tool"), None)
    if isinstance(tool, ast.Constant) and isinstance(tool.value, str):
        return tool.value
    if isinstance(tool, ast.Attribute) and tool.attr == "name" and isinstance(tool.value, ast.Name) \
            and tool.value.id == "self":
        classe = m.sopra(chiamata, ast.ClassDef)
        for n in classe.body if classe else []:
            if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "name" for t in n.targets) \
                    and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str):
                return n.value.value
    return None


def _ids_del_modulo(testo: str) -> tuple[dict[str, set[str]], dict[str, list[str]]]:
    """(strumento -> id ricavati, strumento -> espressioni degli id che non si sanno ricavare)."""
    m = _Modulo(testo)
    ids: dict[str, set[str]] = {}
    ignoti: dict[str, list[str]] = {}
    helper: dict[str, tuple] = {}  # nome della funzione -> (posizione, parola chiave, prefisso, suffisso, strumento)

    def registra(esito, strumento, pre="", suf=""):
        if esito[0] == "ids":
            ids.setdefault(strumento, set()).update(pre + t + suf for t in esito[1])
        elif esito[0] == "param":
            _, fn, pos, kw, p2, s2 = esito
            if fn.name not in helper:
                helper[fn.name] = (pos, kw, pre + p2, s2 + suf, strumento)
                return True
        else:
            ignoti.setdefault(strumento, []).append(esito[1])
        return False

    for c in ast.walk(m.albero):
        if isinstance(c, ast.Call) and _nome_chiamato(c) == "Finding":
            strumento = _strumento(m, c)
            rid = next((k.value for k in c.keywords if k.arg == "rule_id"), None)
            if strumento and rid is not None:
                registra(_risolvi(m, rid, c), strumento)
    fatti: set[int] = set()
    nuovi = True
    while nuovi:
        nuovi = False
        for c in ast.walk(m.albero):
            chiamata = _nome_chiamato(c) if isinstance(c, ast.Call) else None
            if not isinstance(c, ast.Call) or id(c) in fatti or chiamata is None or chiamata not in helper:
                continue
            fatti.add(id(c))
            pos, kw, pre, suf, strumento = helper[chiamata]
            arg = c.args[pos] if pos is not None and pos < len(c.args) else \
                next((k.value for k in c.keywords if k.arg == kw), None)
            if arg is not None and not isinstance(arg, ast.Starred):
                nuovi |= registra(_risolvi(m, arg, c), strumento, pre, suf)
    return ids, ignoti


@cache
def _dal_sorgente() -> tuple[dict[str, set[str]], dict[str, list[str]]]:
    cartella = Path(inspect.getfile(builtin_tools)).parent
    ids: dict[str, set[str]] = {}
    ignoti: dict[str, list[str]] = {}
    for f in [*sorted(cartella.glob("*.py")), Path(inspect.getfile(tcv.dinamica))]:
        trovati, non_ricavati = _ids_del_modulo(f.read_text(encoding="utf-8"))
        for k, v in trovati.items():
            ids.setdefault(k, set()).update(v)
        for k, espressioni in non_ricavati.items():
            ignoti.setdefault(k, []).extend(espressioni)
    return ids, ignoti


# Gli id che il sorgente non dice da solo: costruiti da elenchi di altri moduli o da valori scelti a run time.
MANUALI = {
    "secrets": lambda: {r for r, *_ in secrets.KNOWN} | {"generic-secret"},
    "api": lambda: set(tcv.dinamica.REGOLE_API),  # le famiglie dei controlli di Schemathesis
    "dependencies": lambda: {f"license-{f.lower().replace(' ', '-')}" for _, f, _ in deps._COPYLEFT},
    "flow": lambda: {f"external-to-{k}" for k in flow.SEVERITY},
    "flow-js": lambda: {f"external-to-{k}" for k in flow_js.SEVERITY},
    "semplifica": lambda: set(REGOLE),
    "todo": lambda: {f"{m.lower()}-vecchio" for m in todo.MARCATORI},
    # dopo il riordino del punto 99 ogni controllo restituisce la sua tupla (id, riga, messaggio, gravita')
    "logic": lambda: set(__import__("re").findall(r'return \("([a-z-]+)"', inspect.getsource(logic))),
}
# Strumenti esterni: gli id li sceglie lo strumento, ma TCV ne tiene solo un elenco preciso (o li classifica lui).
_YTT = ("YTT101", "YTT102", "YTT103", "YTT201", "YTT202", "YTT203", "YTT204", "YTT301", "YTT302", "YTT303")
SCELTI_DA_TCV = {
    "ruff": lambda: {c for k in ruff.DIFETTI for c in (_YTT if k == "YTT" else (k,))},
    "clippy": lambda: set(clippy.CRASH_LINTS),
    "squawk": lambda: set(squawk.REGOLE),
    "pyright": lambda: set(pytypes.PYRIGHT_RUNTIME),
    "kube-linter": lambda: kubelinter._ALTI | kubelinter._MEDI,
    "lychee": lambda: {lychee._classifica(u, s, "")[0] for u, s in (
        ("https://esempio.it", "404"), ("file:///a.md", "fragment not found"), ("file:///a.md", "file not found"),
        ("file:///a", "altro"))},
}
INTERNI = {t.name for t in builtin_tools() if t.builtin} | {"flow-js", "fuzz", "api"}


def _senza_pagina(strumento: str, ids: set[str]) -> list[str]:
    out = []
    for rid in sorted(ids):
        p = pagine.trova(strumento, rid)
        if p is None or p["nome"] == "*":
            out.append(f"{strumento}/{rid}")
    return out


# ------------------------------------------------------------------ collaudi
def test_pagine_senza_errori():
    assert pagine.problemi() == []


def test_il_sorgente_si_legge_davvero():
    """Il modo di ricavare gli id funziona: prefissi degli f-string, funzioni che passano l'id ad altre, tabelle."""
    ids, _ = _dal_sorgente()
    assert {"tauri-csp", "tauri-shell", "tauri-devtools"} <= ids["tauri"]
    assert {"cripto-ecb", "cripto-chiave-fissa"} <= ids["crittografia"]          # helper che chiamano _f
    assert {"SB-KEY-001", "SB-KEY-005"} <= ids["supabase"]                       # _key_finding -> _finding
    assert {"electron-sandbox", "electron-webview"} <= ids["electron"]           # tabella _IMPOSTAZIONI
    assert {"test-failure", "test-error"} <= ids["tests"]                        # for su una tupla scritta li'
    assert {"fuzz-eccezione", "fuzz-tempo", "fuzz-memoria"} <= ids["fuzz"]


def test_ogni_regola_interna_ha_la_sua_pagina():
    ids, ignoti = _dal_sorgente()
    mancano, sconosciuti = [], []
    for nome in sorted(INTERNI):
        tutti: set[str] = set(ids.get(nome, set())) | (MANUALI[nome]() if nome in MANUALI else set())
        if not tutti:
            sconosciuti.append(f"{nome}: nessun id ricavato dal sorgente")
        if ignoti.get(nome) and nome not in MANUALI:
            sconosciuti.append(f"{nome}: id costruiti con {sorted(set(ignoti[nome]))}")
        mancano += _senza_pagina(nome, tutti)
    assert not sconosciuti, "aggiungere a MANUALI di questo collaudo: " + "; ".join(sconosciuti)
    assert not mancano, "regole senza pagina (scriverla in src/tcv/regole/<strumento>.pagine.toml): " + ", ".join(mancano)


def test_ogni_id_fisso_degli_strumenti_esterni_ha_la_sua_pagina():
    """Gli adattatori degli strumenti esterni che scrivono id propri (jscpd, codice-duplicato)."""
    ids, _ = _dal_sorgente()
    mancano = [x for nome, v in ids.items() if nome not in INTERNI for x in _senza_pagina(nome, v)]
    assert not mancano, ", ".join(mancano)


@pytest.mark.parametrize("strumento", sorted(SCELTI_DA_TCV))
def test_regole_scelte_da_tcv_negli_strumenti_esterni(strumento):
    ids = SCELTI_DA_TCV[strumento]()
    assert ids
    assert _senza_pagina(strumento, ids) == []


@pytest.mark.parametrize("strumento, regola", [
    ("trufflehog", "segreto-attivo-un-servizio-qualunque"), ("trivy-immagini", "CVE-2024-3094"),
    ("kube-linter", "un-controllo-nuovo"), ("pyright", "reportUnaRegolaNuova"), ("ruff", "B999"),
    ("zap", "zap-10038"),
])
def test_pagina_generica_degli_strumenti_con_tante_regole(strumento, regola):
    p = pagine.trova(strumento, regola)
    assert p is not None and p["id"] == f"{strumento}/*"


def test_sinonimi_delle_pagine_nuove():
    for strumento, regola, attesa in (("todo", "fixme-vecchio", "todo/todo-vecchio"),
                                      ("todo", "hack-vecchio", "todo/todo-vecchio"),
                                      ("ruff", "YTT201", "ruff/YTT103")):
        p = pagine.trova(strumento, regola)
        assert p is not None and p["id"] == attesa


def test_il_collaudo_si_accorge_di_una_regola_nuova():
    """Un id da una funzione con prefisso, da una tabella e uno che non si sa ricavare (va in MANUALI)."""
    codice = (
        "_TABELLA = [('a', 1), ('b', 2)]\n"
        "def _f(rel, regola, msg):\n"
        "    return Finding(tool='finto', rule_id=f'finto-{regola}', message=msg)\n"
        "def analizza(rel, dati):\n"
        "    out = [_f(rel, 'uno', '')]\n"
        "    for regola, _n in _TABELLA:\n"
        "        out.append(_f(rel, regola, ''))\n"
        "    out.append(Finding(tool='finto', rule_id=dati['id'], message=''))\n"
        "    return out\n")
    ids, ignoti = _ids_del_modulo(codice)
    assert ids == {"finto": {"finto-uno", "finto-a", "finto-b"}}
    assert ignoti == {"finto": ["dati['id']"]}
    assert _senza_pagina("tauri", {"tauri-csp", "tauri-regola-nuova"}) == ["tauri/tauri-regola-nuova"]


def test_plugin_hanno_la_pagina_generica(monkeypatch):
    from tcv import pagine, plugin
    voce = plugin.Dichiarazione(nome="mio-linter", comando=["mio-linter"])
    monkeypatch.setattr(plugin, "dalla_cartella", lambda: [voce])
    assert pagine.trova("mio-linter", "R1")["id"] == "plugin/*"
    assert pagine.trova("strumento-ignoto", "R1") is None
