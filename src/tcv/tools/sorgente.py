"""Aiuti comuni per gli strumenti interni che leggono il codice senza eseguirlo.

JavaScript/TypeScript: i commenti tolti lasciando righe e colonne al loro posto (i testi tra
virgolette restano: servono indirizzi, nomi di algoritmi, chiavi), gli argomenti di una chiamata
con le parentesi bilanciate. Python: il nome completo di una chiamata con gli alias degli import,
il valore scritto nel codice dietro un nome.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable
from pathlib import Path

from tcv.letture import albero_python, leggi_testo
from tcv.letture import righe as righe_di

JS_EXT = (".js", ".cjs", ".mjs", ".ts", ".cts", ".mts", ".jsx", ".tsx")
PY_EXT = (".py", ".pyw")
MAX_BYTES = 2_000_000
# Dopo questi caratteri (o parole) una `/` apre un'espressione regolare, non una divisione.
_PRIMA_DI_REGEX = set("(,=:[!&|?{};+-*%<>~^")
_PAROLE_PRIMA_DI_REGEX = ("return", "typeof", "case", "do", "else", "in", "of", "void", "yield", "await")
_INTERESSANTE = re.compile(r"['\"`/]")
# Il resto di una stringa fino alle virgolette che la chiudono (o all'a capo, tranne che per `...`).
_FINE_STRINGA = {q: re.compile(rf"(?:\\.|[^\\{q}{nl}])*(?:{q}|\n|$)", re.S)
                 for q, nl in (("'", "\\n"), ('"', "\\n"), ("`", ""))}


def leggi(path: Path) -> str:
    """Il testo del file (nella codifica del BOM, se c'e': UTF-16 di PowerShell 5.1 compreso), oppure "" se e'
    troppo grande, binario o illeggibile."""
    return leggi_testo(path, MAX_BYTES) or ""


def riga(testo: str, pos: int) -> int:
    return testo.count("\n", 0, pos) + 1


# Un comando che scarica un testo da internet e lo esegue subito: `curl ... | sh`, `irm ... | iex`, `bash <(curl ...)`,
# `iex (iwr ...)`, `sh -c "$(curl ...)"`. `curl ... | python -m json.tool` o `| node -e` leggono il testo come dati.
_SCARICA = r"(?:\bcurl\b|\bwget\b|Invoke-WebRequest|\biwr\b|Invoke-RestMethod|\birm\b|DownloadString)"
_INTERPRETE = (r"(?:sudo\s+(?:-\S+\s+)*)?(?:\b(?:ba|z|da|k)?sh\b(?!\s+-c\b)|\bpython[0-9.]*(?:\.exe)?\b(?!\s+-[cm]\b)"
               r"|\bnode(?:\.exe)?\b(?!\s+-[ep]\b)|\bperl\b(?!\s+-[en]\b)|\bruby\b(?!\s+-e\b)|\bpwsh\b|\bpowershell\b"
               r"|\biex\b|Invoke-Expression)")
SCARICA_ESEGUE = re.compile(
    rf"{_SCARICA}[^\n|;&]*\|\s*{_INTERPRETE}"
    rf"|(?:\b(?:ba|z)?sh|\bsource)\s+<\(\s*{_SCARICA}"
    rf"|(?:\biex\b|Invoke-Expression)\s*[(\s]\s*\(?\s*(?:\(\s*New-Object\s+(?:System\.)?Net\.WebClient\s*\)|{_SCARICA})"
    rf"|\b(?:ba|z)?sh\s+-c\s+[\"']?\$\(\s*{_SCARICA}",
    re.IGNORECASE)


def _fine_stringa(testo: str, i: int) -> int:
    """`testo[i]` apre una stringa (' " `): la posizione dopo quella che la chiude."""
    q, n = testo[i], len(testo)
    m = _FINE_STRINGA[q].match(testo, i + 1)
    return min(m.end() if m else n, n)


def _apre_regex(testo: str, i: int) -> bool:
    k = i - 1
    while k >= 0 and testo[k] in " \t\r\n":
        k -= 1
    if k < 0 or testo[k] in _PRIMA_DI_REGEX:
        return True
    m = re.search(r"([A-Za-z_$]\w*)$", testo[max(0, k - 12):k + 1])
    return bool(m and m.group(1) in _PAROLE_PRIMA_DI_REGEX)


def _fine_regex(testo: str, i: int) -> int:
    j, n, classe = i + 1, len(testo), False
    while j < n and testo[j] != "\n":
        c = testo[j]
        if c == "\\":
            j += 2
            continue
        if c == "[":
            classe = True
        elif c == "]":
            classe = False
        elif c == "/" and not classe:
            return j + 1
        j += 1
    return i + 1  # non era un'espressione regolare: si va avanti di un carattere


def js_senza_commenti(testo: str) -> str:
    """Stessa lunghezza di `testo`, con i commenti // e /* */ sostituiti da spazi (gli a capo restano)."""
    out = list(testo)
    i, n = 0, len(testo)
    while i < n:
        m = _INTERESSANTE.search(testo, i)
        if not m:
            break
        i = m.start()
        c = testo[i]
        if c in "'\"`":
            i = _fine_stringa(testo, i)
        elif testo.startswith("//", i):
            j = testo.find("\n", i)
            j = n if j < 0 else j
            out[i:j] = " " * (j - i)
            i = j
        elif testo.startswith("/*", i):
            j = testo.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out[i:j] = ["\n" if ch == "\n" else " " for ch in testo[i:j]]
            i = j
        elif c == "/" and _apre_regex(testo, i):
            i = _fine_regex(testo, i)
        else:
            i += 1
    return "".join(out)


def argomenti(codice: str, aperta: int) -> tuple[list[str], int]:
    """Gli argomenti di una chiamata JavaScript (in `aperta` c'e' la parentesi) e la posizione dopo la chiusa.

    Le virgole e le parentesi dentro i testi tra virgolette non contano.
    """
    livello, inizio, j, n = 0, aperta + 1, aperta, len(codice)
    args: list[str] = []
    while j < n:
        ch = codice[j]
        if ch in "'\"`":
            j = _fine_stringa(codice, j)
            continue
        if ch in "([{":
            livello += 1
        elif ch in ")]}":
            livello -= 1
            if livello == 0:
                ultimo = codice[inizio:j].strip()
                if ultimo or args:
                    args.append(ultimo)
                return args, j + 1
        elif ch == "," and livello == 1:
            args.append(codice[inizio:j].strip())
            inizio = j + 1
        j += 1
    return args, n


def stringa_js(espr: str) -> str | None:
    """Il valore di un testo JavaScript scritto per intero ('...', "...", `...` senza ${}), altrimenti None."""
    e = espr.strip()
    if len(e) >= 2 and e[0] == e[-1] and e[0] in "'\"`" and (e[0] != "`" or "${" not in e):
        return e[1:-1]
    return None


def costanti_js(codice: str) -> dict[str, str]:
    """Le costanti con un valore scritto nel codice: `const NOME = '...'` (o `Buffer.from('...')`)."""
    out: dict[str, str] = {}
    for m in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*[\w.<>\[\]| ]+)?=\s*", codice):
        resto = codice[m.end():m.end() + 300]
        v = re.match(r"(?:Buffer\.from\(\s*|new TextEncoder\(\)\.encode\(\s*)?(['\"`])((?:\\.|(?!\1)[^\\])*)\1", resto)
        if v and "${" not in v.group(2):
            out[m.group(1)] = v.group(2)
    return out


# --------------------------------------------------------------------------- Python
def file_codice(ctx) -> list[str]:
    """I file Python e JavaScript/TypeScript del progetto."""
    return [f for f in ctx.files if f.lower().endswith(PY_EXT + JS_EXT)]


def testo_che_interessa(root: Path, rel: str, interessa_py: re.Pattern, interessa_js: re.Pattern) -> str | None:
    """Il testo di un file Python o JavaScript/TypeScript che contiene una delle parole cercate, altrimenti None."""
    low = rel.lower()
    if not low.endswith(PY_EXT + JS_EXT) or low.endswith((".min.js", ".d.ts")):
        return None
    testo = leggi(root / rel)
    if not testo or not (interessa_py if low.endswith(PY_EXT) else interessa_js).search(testo):
        return None
    return testo


def sorgenti(root: Path, files, interessa_py: re.Pattern, interessa_js: re.Pattern,
             non_letto: Callable[[str, int | None], None] | None = None):
    """I file Python e JavaScript/TypeScript che contengono una delle parole cercate, come (rel, testo, albero):
    l'albero e' None per JavaScript. I file Python che non si leggono come Python si saltano e si passano a
    `non_letto(rel, riga dell'errore)` (di solito ctx.segna_sintassi, perche' il report lo dica)."""
    for rel in files:
        testo = testo_che_interessa(root, rel, interessa_py, interessa_js)
        if testo is None:
            continue
        if not rel.lower().endswith(PY_EXT):
            yield rel, testo, None
            continue
        albero, riga_errore = albero_python(testo)
        if albero is None:
            if non_letto:
                non_letto(rel, riga_errore)
            continue
        yield rel, testo, albero


def tutti_i_nodi(albero: ast.AST) -> list[ast.AST]:
    """ast.walk(albero) fatto una volta sola e tenuto sull'albero stesso: le analisi di un file (web, crittografia)
    lo scorrono una decina di volte, e ast.walk era meta' del loro tempo. Stesso ordine di ast.walk; vale finche'
    nessuno cambia l'albero (qui nessuno lo fa)."""
    nodi = getattr(albero, "_tcv_nodi", None)
    if nodi is None:
        nodi = list(ast.walk(albero))
        albero._tcv_nodi = nodi
    return nodi


def py_alias(albero: ast.Module) -> dict[str, str]:
    """Nome locale -> nome completo, dagli import del modulo (`from jose import jwt` -> jwt: jose.jwt)."""
    out: dict[str, str] = {}
    for nodo in tutti_i_nodi(albero):
        if isinstance(nodo, ast.Import):
            for a in nodo.names:
                out[(a.asname or a.name).split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(nodo, ast.ImportFrom) and (nodo.module or nodo.level):
            base = "." * nodo.level + (f"{nodo.module}." if nodo.module else "")  # relativi: ".routes.users"
            for a in nodo.names:
                out[a.asname or a.name] = f"{base}{a.name}"
    return out


def py_nome(nodo: ast.AST | None) -> str | None:
    """`a.b.c` di un nome o di un attributo, altrimenti None."""
    parti = []
    while isinstance(nodo, ast.Attribute):
        parti.append(nodo.attr)
        nodo = nodo.value
    if isinstance(nodo, ast.Name):
        parti.append(nodo.id)
        return ".".join(reversed(parti))
    return None


def py_completo(nodo: ast.AST | None, alias: dict[str, str]) -> str | None:
    """Il nome completo di cio' che si chiama, con gli alias degli import risolti."""
    nome = py_nome(nodo)
    if not nome:
        return None
    testa, _, resto = nome.partition(".")
    base = alias.get(testa, testa)
    return f"{base}.{resto}" if resto else base


def py_kw(chiamata: ast.Call, nome: str) -> ast.expr | None:
    return next((k.value for k in chiamata.keywords if k.arg == nome), None)


def py_assegnazioni(albero: ast.Module) -> dict[str, list[ast.expr]]:
    """Nome -> valori assegnati in tutto il modulo (per capire se dietro un nome c'e' un testo fisso)."""
    out: dict[str, list[ast.expr]] = {}
    for nodo in tutti_i_nodi(albero):
        if isinstance(nodo, ast.Assign):
            for t in nodo.targets:
                if isinstance(t, ast.Name):
                    out.setdefault(t.id, []).append(nodo.value)
        elif isinstance(nodo, ast.AnnAssign) and isinstance(nodo.target, ast.Name) and nodo.value is not None:
            out.setdefault(nodo.target.id, []).append(nodo.value)
    return out


def py_fisso(nodo: ast.expr | None, assegnati: dict[str, list[ast.expr]], passi: int = 3) -> bytes | str | None:
    """Il testo scritto nel codice dietro un'espressione: costante, `"..".encode()`, `b"\\0" * 16`,
    `bytes(16)`, o un nome assegnato una sola volta a una di queste. None se viene da altrove."""
    if nodo is None or passi < 0:
        return None
    if isinstance(nodo, ast.Constant) and isinstance(nodo.value, (str, bytes)):
        return nodo.value
    if isinstance(nodo, ast.Call):
        f = py_nome(nodo.func) or ""
        if f.endswith(".encode") and isinstance(nodo.func, ast.Attribute):
            v = py_fisso(nodo.func.value, assegnati, passi - 1)
            return v.encode() if isinstance(v, str) else None
        if f in ("bytes", "bytearray") and len(nodo.args) == 1 and isinstance(nodo.args[0], ast.Constant) \
                and isinstance(nodo.args[0].value, int):
            return bytes(min(nodo.args[0].value, 64))
        if f in ("bytes.fromhex", "binascii.unhexlify", "base64.b64decode") and nodo.args:
            v = py_fisso(nodo.args[0], assegnati, passi - 1)
            return v if isinstance(v, (str, bytes)) else None
        return None
    if isinstance(nodo, ast.BinOp) and isinstance(nodo.op, ast.Mult):
        v = py_fisso(nodo.left, assegnati, passi - 1)
        if v is not None and isinstance(nodo.right, ast.Constant) and isinstance(nodo.right.value, int):
            return v * min(nodo.right.value, 64)
        return None
    if isinstance(nodo, ast.Name):
        valori = assegnati.get(nodo.id) or []
        if len(valori) == 1:
            return py_fisso(valori[0], assegnati, passi - 1)
    return None


# ------------------------------------------------------------------ YAML letto riga per riga
# Per compose e i workflow di GitHub basta sapere, per ogni riga, sotto quali chiavi sta: niente libreria YAML.
# Si seguono il rientro, gli elementi di lista (anche allo stesso rientro della chiave che li contiene) e i testi
# su piu' righe (| e >); ancore, alias e oggetti scritti tra graffe restano testo.
_RIGA_YAML = re.compile(r"^(?P<rientro>[ ]*)(?P<trattino>-[ ]+)?(?:(?P<chiave>[\w.\-/\"'$]+|\"[^\"]*\"|'[^']*')[ ]*:"
                        r"(?:[ ]+|$))?(?P<valore>.*?)$")
_BLOCCO_YAML = re.compile(r"^[|>][+-]?\d*$")


def pulito_yaml(v: str) -> str:
    """Il valore senza commento finale e senza le virgolette intorno."""
    v = v.strip()
    if v[:1] in ("'", '"'):
        fine = v.find(v[0], 1)
        return v[1:fine] if fine > 0 else v[1:]
    return re.sub(r"\s+#.*$", "", v).strip()


def righe_yaml(testo: str):
    """(riga, percorso delle chiavi sopra, chiave, valore, e' un elemento di lista) per ogni riga utile. Un testo su
    piu' righe (chiave: |) arriva come un solo valore con le righe unite da \\n, alla riga della chiave."""
    pila: list[tuple[int, str]] = []
    righe = righe_di(testo)
    i = 0
    while i < len(righe):
        n, riga = i + 1, righe[i].replace("\t", "  ")
        i += 1
        m = None if _riga_vuota_yaml(riga) else _RIGA_YAML.match(riga)
        if not m:
            continue
        rientro = len(m.group("rientro"))
        trattino = bool(m.group("trattino"))
        chiave = pulito_yaml(m.group("chiave")) if m.group("chiave") else None
        livello = rientro + (len(m.group("trattino")) if trattino else 0)
        while pila and (pila[-1][0] > rientro if trattino else pila[-1][0] >= livello):
            pila.pop()
        grezzo = m.group("valore").strip()
        if _BLOCCO_YAML.match(re.sub(r"\s+#.*$", "", grezzo)):
            valore, i = _blocco_yaml(righe, i, livello)
        else:
            valore = pulito_yaml(grezzo)
        yield n, tuple(k for _, k in pila), chiave, valore, trattino
        if chiave is not None:
            pila.append((livello, chiave))


def _riga_vuota_yaml(riga: str) -> bool:
    """Riga vuota, commento o separatore di documenti (--- e ...)."""
    return not riga.strip() or riga.lstrip().startswith("#") or riga.strip() in ("---", "...")


def _blocco_yaml(righe: list[str], i: int, livello: int) -> tuple[str, int]:
    """Il testo su piu' righe (chiave: |) che comincia alla riga `i`, senza il rientro comune, e la riga dopo."""
    contenuto = []
    while i < len(righe) and (not righe[i].strip() or len(righe[i]) - len(righe[i].lstrip(" ")) > livello):
        contenuto.append(righe[i])
        i += 1
    minimo = min((len(r) - len(r.lstrip(" ")) for r in contenuto if r.strip()), default=0)
    return "\n".join(r[minimo:] for r in contenuto).rstrip("\n"), i
