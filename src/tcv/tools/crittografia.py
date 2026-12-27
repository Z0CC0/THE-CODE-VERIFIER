"""Strumento interno `crittografia`: la cifratura usata male, in Python e JavaScript/TypeScript.

- chiavi e vettori di inizializzazione (IV, nonce) scritti nel codice: chi legge il codice (o il
  programma distribuito) decifra tutto, e un IV sempre uguale fa riconoscere i messaggi uguali;
- modalita' ECB (blocchi uguali danno cifrati uguali: si vede la forma dei dati) e `createCipher`
  di Node (chiave derivata con MD5, senza IV);
- password trasformate con un hash veloce (md5, sha1, sha256...) e magari senza sale: con una
  scheda video si provano miliardi di password al secondo; servono bcrypt, argon2, scrypt o
  PBKDF2;
- `random` di Python e `Math.random()` per token, password, codici e segreti: sono prevedibili,
  servono `secrets` e `crypto.randomUUID`/`crypto.getRandomValues`;
- in JavaScript: cifrari superati (DES, 3DES, RC4, RC2, Blowfish), chiavi RSA o DSA sotto i 2048
  bit, decifratura GCM che accetta tag corti, controllo dei certificati spento e protocolli TLS
  vecchi;
- firme, token e segreti confrontati con == invece che in tempo costante;
- segreti con un valore di riserva scritto nel codice, e codici di recupero, invito o accesso fatti con
  l'orario o con un contatore: sono in `indovinabili.py`.

MD5 e SHA1 in generale li segnala gia' bandit; qui si guarda come sono usati.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.tools import indovinabili
from tcv.tools.base import Tool
from tcv.tools.sorgente import (argomenti, file_codice, costanti_js, js_senza_commenti, py_alias,
                                py_assegnazioni, py_completo, py_fisso, py_kw, py_nome, riga, sorgenti, stringa_js)
from tcv.lingua import M_, N_, tr

_SEGRETO = re.compile(r"(?i)(?<![a-z])(?:token(?!iz|s?_?(?:count|len|limit|num|ids?)\b)|secret|passw|pwd|passphrase|otp|"
                      r"nonce|salt|api_?key|csrf|xsrf|session_?(?:id|key|token|secret)|sessid|reset_?(?:code|token|key)|"
                      r"verif\w*?_?code|auth_?code|one_?time|pin_?code|invite_?code|magic_?link|access_?key)")
_PASSWORD = re.compile(r"(?i)pass(?:word|wd|phrase)|(?:^|_)pwd(?:$|_)|^pass$")


def _segreto(nome: str) -> bool:
    """Il nome parla di un segreto, anche in camelCase (generateApiKey, resetToken)."""
    return bool(_SEGRETO.search(re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", nome)))
_HASH_VELOCI = {"md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_224", "sha3_256", "sha3_384", "sha3_512",
                "blake2b", "blake2s"}
_CIFRARI = re.compile(r"^(?:Crypto|Cryptodome)\.Cipher\.(?:AES|DES3?|Blowfish|ARC2|ARC4|CAST|ChaCha20(?:_Poly1305)?"
                      r"|Salsa20)\.new$")
_ALGORITMI_CRY = re.compile(r"^cryptography\.hazmat\.primitives\.ciphers\.(?:algorithms\.\w+|aead\.\w+)$")
_MODI_CRY = re.compile(r"^cryptography\.hazmat\.primitives\.ciphers\.modes\.(CBC|CTR|GCM|CFB8?|OFB|XTS|ECB)$")
_RANDOM = {"random", "randint", "randrange", "choice", "choices", "sample", "getrandbits", "shuffle", "uniform",
           "randbytes"}


def _f(rel, regola, msg, sev, riga_, cwe) -> Finding:
    return Finding(tool="crittografia", rule_id=f"cripto-{regola}", message=msg, severity=sev,
                   category=Category.SECURITY, path=rel, line=riga_, cwe=cwe)


_CHIAVE = M_("chiave")


def _chiave_fissa(rel, riga_, cosa=_CHIAVE) -> Finding:
    return _f(rel, "chiave-fissa", M_("{cosa} di cifratura scritta nel codice: chi ha il codice o il programma "
                                      "distribuito decifra tutti i dati. Leggerla da una variabile d'ambiente o da "
                                      "un archivio di chiavi, e cambiarla", cosa=cosa), Severity.HIGH, riga_,
              ["CWE-321"])


def _iv_fisso(rel, riga_) -> Finding:
    return _f(rel, "iv-fisso", M_("vettore di inizializzazione (IV/nonce) sempre uguale: messaggi uguali danno "
                                  "cifrati uguali e con CTR/GCM si recupera il testo; generarne uno nuovo a caso per "
                                  "ogni cifratura (os.urandom, crypto.randomBytes) e salvarlo accanto al cifrato"),
              Severity.MEDIUM, riga_, ["CWE-329"])


def _ecb(rel, riga_) -> Finding:
    return _f(rel, "ecb", M_("modalita' ECB: blocchi uguali danno cifrati uguali, quindi si vede la forma dei dati "
                             "e si possono spostare pezzi; usare GCM (o CBC con un IV casuale e un controllo di "
                             "integrita')"), Severity.MEDIUM, riga_, ["CWE-327"])


def _password_veloce(rel, riga_, algoritmo, sale: bool) -> Finding:
    cwe = ["CWE-916"] + (["CWE-759"] if not sale else []) + (["CWE-327"] if algoritmo in ("md5", "sha1") else [])
    if sale:
        msg = M_("password trasformata con {algoritmo}: e' un hash veloce, con una scheda video si provano miliardi "
                 "di password al secondo. Usare bcrypt, argon2, scrypt o hashlib.pbkdf2_hmac con un sale casuale",
                 algoritmo=algoritmo)
    else:
        msg = M_("password trasformata con {algoritmo} senza sale: e' un hash veloce, con una scheda video si "
                 "provano miliardi di password al secondo e le password uguali danno lo stesso risultato. Usare "
                 "bcrypt, argon2, scrypt o hashlib.pbkdf2_hmac con un sale casuale", algoritmo=algoritmo)
    return _f(rel, "password-hash", msg, Severity.MEDIUM, riga_, cwe)


def _casuale(rel, riga_, nome, js) -> Finding:
    if js:
        msg = M_("Math.random() usato per {nome}: i numeri si possono prevedere da quelli gia' visti, quindi il "
                 "valore si indovina. Usare crypto.randomUUID() o crypto.getRandomValues()", nome=nome)
    else:
        msg = M_("random usato per {nome}: i numeri si possono prevedere da quelli gia' visti, quindi il valore si "
                 "indovina. Usare il modulo secrets (secrets.token_urlsafe)", nome=nome)
    return _f(rel, "random-segreto", msg, Severity.MEDIUM, riga_, ["CWE-330", "CWE-338"])


# ------------------------------------------------------------------- Python
def _ha_password(nodo: ast.AST) -> bool:
    for n in ast.walk(nodo):
        nome = n.id if isinstance(n, ast.Name) else n.attr if isinstance(n, ast.Attribute) else \
            n.arg if isinstance(n, ast.keyword) and n.arg else None
        if nome and _PASSWORD.search(nome):
            return True
    return False


def _ha_sale(nodo: ast.AST) -> bool:
    return any((isinstance(n, ast.Name) and "salt" in n.id.lower()) or
               (isinstance(n, ast.Attribute) and "salt" in n.attr.lower()) for n in ast.walk(nodo))


def analizza_py(rel: str, testo: str, albero: ast.Module | None = None) -> list[Finding]:
    albero = albero or (ast.parse(testo) if testo else None)
    if albero is None:
        return []
    alias, assegnati = py_alias(albero), py_assegnazioni(albero)
    out: list[Finding] = []
    hash_obj = _oggetti_hash(albero, alias)
    for nodo in ast.walk(albero):
        if not isinstance(nodo, ast.Call):
            continue
        nome = py_completo(nodo.func, alias) or ""
        corto = nome.split(".")[-1]
        _py_cifratura(rel, nodo, nome, corto, assegnati, out)
        hash_e_dati = _hash_e_dati(nodo, nome, corto, hash_obj)
        if hash_e_dati and _ha_password(hash_e_dati[1]):
            out.append(_password_veloce(rel, nodo.lineno, hash_e_dati[0], _ha_sale(hash_e_dati[1])))
    out += _random_py(rel, albero, alias)
    out += _confronti_py(rel, albero)
    return out + indovinabili.analizza_py(rel, testo, albero, alias, _righe_casuali(out))


def _righe_casuali(out: list[Finding]) -> set[int]:
    """Le righe dove si e' gia' detto che un segreto viene da random: non serve dirlo due volte."""
    return {f.line for f in out if f.rule_id == "cripto-random-segreto" and f.line is not None}


# --------------------------------------------------- confronto non costante
# un valore segreto confrontato con == / !=: il confronto si ferma al primo carattere diverso, e dal tempo della
# risposta si indovina il valore giusto un carattere alla volta. Conta davvero per firme HMAC e token d'accesso
# confrontati con quello che manda chi chiama; per non scattare a vuoto (token di un parser, firma di una funzione,
# impronta di un file) serve anche che la funzione parli di richieste, intestazioni, HMAC o segreti.
_NOME_CONFRONTO = re.compile(r"(?i)(?<![a-z])(?:signature|sig|firma|hmac|mac|digest|token(?!iz)|secret|segreto|"
                             r"api_?key|apikey|"
                             r"auth_?key|access_?key|csrf|xsrf|otp|password_?hash|hashed_?password|pw_?hash)(?![a-z])")
_NOME_NO = re.compile(r"(?i)(?:^|_)(?:ids?|idx|index|indices|type|types|kind|count|len|length|num|name|names|start|end|"
                      r"pos|position|limit|max|min|size|list|set|map|cls|class|class_|text|str|char|format|algo|"
                      r"algorithm|method|version|header_name|field|key_name|url|path|file|dir|var|env|env_var|label|"
                      r"prefix|suffix)$|^(?:n|num|max|min)_"
                      r"|tokens$|_tokens_")
_FIRMA = re.compile(r"(?i)(?<![a-z])(?:signature|sig|firma|hmac|mac)(?![a-z])")
# da dove viene almeno uno dei due valori confrontati: dati di chi chiama, un HMAC, un segreto della configurazione.
# Senza, "firma" e "signature" sono quasi sempre impronte per accorgersi di un cambiamento (cartella, file, cache).
_FONTE = re.compile(r"(?i)\brequest\b|\breq\b|headers?\b|getheader|cookies?\b|\bquery\b|\bbody\b|\bparams\b|"
                    r"\bargs\b|\bform\b|get_json|\bhmac\b|createHmac|getenv|environ|process\.env|settings\b|"
                    r"\bconfig\b|webhook|secret|segreto|authoriz|bearer")
_CONTESTO = re.compile(r"(?i)hmac|hashlib|headers?\b|request|authoriz|bearer|webhook|environ|getenv|settings|jwt|"
                       r"secrets\.|verify|verific|auth|x-hub|x-signature|stripe|svix|req\.|createHmac|timingSafeEqual|"
                       r"process\.env|cookie|session")


def _snake(nome: str) -> str:
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", nome).lower()


def _nome_segreto(nome: str | None) -> bool:
    """L'ultimo pezzo del nome parla di una firma o di un segreto (non di un id, un conteggio, un tipo...)."""
    pezzi = [p for p in re.split(r"[.\[\]'\"\s]+", nome or "") if p]
    if not pezzi:
        return False
    ultimo = _snake(pezzi[-1])
    return bool(_NOME_CONFRONTO.search(ultimo)) and not _NOME_NO.search(ultimo)


def _confronto_finding(rel: str, riga_: int, nome: str, js: bool, firma: bool) -> Finding:
    if js:
        msg = M_("{nome} confrontato con ===: il confronto si ferma al primo carattere diverso, e dal tempo della "
                 "risposta si puo' indovinare il valore giusto un pezzo alla volta. Usare crypto.timingSafeEqual (su "
                 "due Buffer della stessa lunghezza)", nome=nome)
    else:
        msg = M_("{nome} confrontato con ==: il confronto si ferma al primo carattere diverso, e dal tempo della "
                 "risposta si puo' indovinare il valore giusto un pezzo alla volta. Usare hmac.compare_digest",
                 nome=nome)
    return Finding(tool="crittografia", rule_id="confronto-non-costante", severity=Severity.MEDIUM if firma else
                   Severity.LOW, category=Category.SECURITY, path=rel, line=riga_, cwe=["CWE-208"], message=msg)


def _py_valore_semplice(n: ast.AST) -> bool:
    """Una costante, None, una chiamata a len/type/bool o un confronto di tipo: il confronto non riguarda il segreto."""
    if isinstance(n, ast.Constant) or (isinstance(n, ast.UnaryOp) and isinstance(n.operand, ast.Constant)):
        return True
    if isinstance(n, (ast.List, ast.Tuple, ast.Set, ast.Dict, ast.JoinedStr)):
        return True
    return isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("len", "type", "bool", "int",
                                                                                      "id", "hash", "str")


def _py_nome_lato(n: ast.AST) -> str | None:
    if isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Constant) and isinstance(n.slice.value, str):
        return n.slice.value
    if isinstance(n, ast.Call):
        # headers.get("X-Signature"), os.getenv("API_TOKEN"): conta la chiave letta
        if isinstance(n.func, (ast.Attribute, ast.Name)) and py_nome(n.func) and \
                py_nome(n.func).split(".")[-1] in ("get", "pop", "getenv", "getheader", "get_header"):  # type: ignore[union-attr]
            return str(n.args[0].value) if n.args and isinstance(n.args[0], ast.Constant) else None
        # get_token(): conta il nome della funzione, ma solo senza argomenti (inspect.signature(f) non e' un segreto)
        return py_nome(n.func) if not n.args and not n.keywords else None
    return py_nome(n)


def _confronti_py(rel: str, albero: ast.Module) -> list[Finding]:
    out: list[Finding] = []
    contesto_modulo = _contesto_py(albero)

    valori_modulo = _valori_py(albero)

    def fonte(lato: ast.AST, valori: dict[str, list[ast.AST]]) -> bool:
        """Il lato, o cio' che e' stato assegnato ai nomi che usa (fino a due passi), viene da una richiesta, da
        un HMAC o dalla configurazione."""
        visti: set[str] = set()
        da_guardare: list[ast.AST] = [lato]
        for _ in range(3):
            prossimi: list[ast.AST] = []
            for n in da_guardare:
                if _FONTE.search(ast.unparse(n)):
                    return True
                for nome in (x.id for x in ast.walk(n) if isinstance(x, ast.Name)):
                    if nome not in visti:
                        visti.add(nome)
                        prossimi += valori.get(nome, []) or valori_modulo.get(nome, [])
            da_guardare = prossimi
        return False

    valori_correnti: list[dict[str, list[ast.AST]]] = [valori_modulo]

    def confronto(figlio: ast.Compare, contesto: bool) -> None:
        """a == b o a != b fra un valore segreto e uno che arriva da fuori (o da un HMAC, o dalla configurazione)."""
        a, b = figlio.left, figlio.comparators[0]
        if _py_valore_semplice(a) or _py_valore_semplice(b):
            return
        nome = next((x for x in (_py_nome_lato(a), _py_nome_lato(b)) if _nome_segreto(x)), None)
        corto = nome.split(".")[-1] if nome else ""
        firma = bool(_FIRMA.search(_snake(corto)))
        # una firma basta che il file parli di HMAC o richieste; un token serve che lo faccia la funzione
        if nome and (contesto or (firma and contesto_modulo)) and \
                (fonte(a, valori_correnti[-1]) or fonte(b, valori_correnti[-1])):
            out.append(_confronto_finding(rel, figlio.lineno, corto, False, firma))

    def visita(nodo: ast.AST, contesto: bool) -> None:
        for figlio in ast.iter_child_nodes(nodo):
            if isinstance(figlio, (ast.FunctionDef, ast.AsyncFunctionDef)):
                valori_correnti.append(_valori_py(figlio))
                visita(figlio, _contesto_py(figlio))
                valori_correnti.pop()
                continue
            if isinstance(figlio, ast.Assert):
                continue
            if _uguale_o_diverso(figlio):
                confronto(figlio, contesto)
            visita(figlio, contesto)

    visita(albero, contesto_modulo)
    return out


def _uguale_o_diverso(nodo: ast.AST) -> bool:
    """Un confronto semplice a == b o a != b (non a == b == c, non <)."""
    return isinstance(nodo, ast.Compare) and len(nodo.ops) == 1 and isinstance(nodo.ops[0], (ast.Eq, ast.NotEq))


def _valori_py(nodo: ast.AST) -> dict[str, list[ast.AST]]:
    """I valori assegnati a ogni nome nella funzione (o nel modulo), senza entrare nelle funzioni dentro."""
    valori: dict[str, list[ast.AST]] = {}
    da_fare = list(ast.iter_child_nodes(nodo))
    while da_fare:
        n = da_fare.pop()
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
            for t in n.targets if isinstance(n, ast.Assign) else [n.target]:
                for x in ast.walk(t):
                    if isinstance(x, ast.Name):
                        valori.setdefault(x.id, []).append(n.value)
        da_fare += ast.iter_child_nodes(n)
    return valori


def _contesto_py(nodo: ast.AST) -> bool:
    """La funzione (o il modulo) parla di richieste, intestazioni, HMAC o segreti."""
    for n in ast.walk(nodo):
        testo = n.id if isinstance(n, ast.Name) else n.attr if isinstance(n, ast.Attribute) else \
            n.value if isinstance(n, ast.Constant) and isinstance(n.value, str) and len(n.value) < 60 else \
            n.name if isinstance(n, ast.alias) else None
        if testo and _CONTESTO.search(testo):
            return True
    return False


def _oggetti_hash(albero: ast.Module, alias: dict[str, str]) -> dict[str, str]:
    """Le variabili che tengono un hash veloce: h = hashlib.sha256() -> h: sha256."""
    hash_obj: dict[str, str] = {}
    for nodo in ast.walk(albero):
        if isinstance(nodo, ast.Assign) and isinstance(nodo.value, ast.Call) and len(nodo.targets) == 1 \
                and isinstance(nodo.targets[0], ast.Name):
            nome = py_completo(nodo.value.func, alias) or ""
            if nome.startswith("hashlib.") and nome.split(".")[-1] in _HASH_VELOCI:
                hash_obj[nodo.targets[0].id] = nome.split(".")[-1]
    return hash_obj


def _py_cifratura(rel: str, nodo: ast.Call, nome: str, corto: str, assegnati, out: list[Finding]) -> None:
    """Modalita' ECB, chiavi e IV fissi nelle chiamate di PyCryptodome e di cryptography."""
    if _usa_ecb(nodo, nome, corto):
        out.append(_ecb(rel, nodo.lineno))
    if _CIFRARI.match(nome):
        _py_cifrario(rel, nodo, assegnati, out)
    elif _ALGORITMI_CRY.match(nome) or nome in ("cryptography.fernet.Fernet",):
        if nodo.args and py_fisso(nodo.args[0], assegnati) is not None:
            out.append(_chiave_fissa(rel, nodo.lineno))
    elif _MODI_CRY.match(nome) and corto != "ECB":
        if nodo.args and py_fisso(nodo.args[0], assegnati) is not None:
            out.append(_iv_fisso(rel, nodo.lineno))


def _usa_ecb(nodo: ast.Call, nome: str, corto: str) -> bool:
    """AES.MODE_ECB tra gli argomenti, o modes.ECB() di cryptography."""
    tutti = [*nodo.args, *(k.value for k in nodo.keywords)]
    return bool(any(isinstance(a, ast.Attribute) and a.attr == "MODE_ECB" for a in tutti)
                or (_MODI_CRY.match(nome) and corto == "ECB"))


def _py_cifrario(rel: str, nodo: ast.Call, assegnati, out: list[Finding]) -> None:
    """AES.new(chiave, modo, iv) e simili di PyCryptodome."""
    chiave = nodo.args[0] if nodo.args else py_kw(nodo, "key")
    if py_fisso(chiave, assegnati) is not None:
        out.append(_chiave_fissa(rel, nodo.lineno))
    iv = nodo.args[2] if len(nodo.args) > 2 else (py_kw(nodo, "iv") or py_kw(nodo, "IV") or py_kw(nodo, "nonce"))
    if py_fisso(iv, assegnati) is not None:
        out.append(_iv_fisso(rel, nodo.lineno))


def _hash_e_dati(nodo: ast.Call, nome: str, corto: str, hash_obj: dict[str, str]) -> tuple[str, ast.AST] | None:
    """(algoritmo, dati) se la chiamata passa dati a un hash veloce: hashlib.sha256(dati), hashlib.new("md5",
    dati), h.update(dati) con h preso da _oggetti_hash."""
    if nome.startswith("hashlib.") and corto in _HASH_VELOCI and nodo.args:
        return corto, nodo.args[0]
    if nome == "hashlib.new" and len(nodo.args) > 1 and isinstance(nodo.args[0], ast.Constant) \
            and str(nodo.args[0].value).lower().replace("-", "") in _HASH_VELOCI:
        return str(nodo.args[0].value).lower(), nodo.args[1]
    if isinstance(nodo.func, ast.Attribute) and nodo.func.attr == "update" and nodo.args \
            and isinstance(nodo.func.value, ast.Name) and nodo.func.value.id in hash_obj:
        return hash_obj[nodo.func.value.id], nodo.args[0]
    return None


def _random_py(rel: str, albero: ast.Module, alias: dict[str, str]) -> list[Finding]:
    out: list[Finding] = []

    def visita(corpo: list[ast.stmt], funzione: str | None) -> None:
        for st in corpo:
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                visita(st.body, st.name)
                continue
            if isinstance(st, ast.ClassDef):
                visita(st.body, funzione)
                continue
            nomi, valore = _nomi_e_valore(st, funzione)
            if valore is not None:
                c = _chiama_random(valore, alias)
                nome = next((n for n in [*nomi, funzione or ""] if n and _segreto(n)), None)
                if c is not None and nome:
                    out.append(_casuale(rel, c.lineno, nome.split(".")[-1], False))
            for figli in _blocchi_figli(st):
                visita(figli, funzione)

    visita(albero.body, None)
    return out


def _chiama_random(n: ast.AST, alias: dict[str, str]) -> ast.Call | None:
    for c in ast.walk(n):
        if isinstance(c, ast.Call):
            nome = py_completo(c.func, alias) or ""
            if nome.startswith("random.") and nome.split(".")[-1] in _RANDOM:
                return c
    return None


def _nomi_e_valore(st: ast.stmt, funzione: str | None) -> tuple[list[str], ast.AST | None]:
    """Chi riceve un valore e quale: le variabili, le proprieta' e le chiavi assegnate; per un return o una
    chiamata da sola, la funzione in cui stanno."""
    if isinstance(st, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and st.value is not None:
        bersagli = st.targets if isinstance(st, ast.Assign) else [st.target]
        return [x for b in bersagli for x in (py_nome(b), getattr(b, "attr", None), _chiave_sub(b)) if x], st.value
    if isinstance(st, ast.Return) and st.value is not None and funzione:
        return [funzione], st.value
    if isinstance(st, ast.Expr) and isinstance(st.value, ast.Call) and funzione:
        return [funzione], st.value
    return [], None


def _blocchi_figli(st: ast.stmt):
    """I blocchi di istruzioni dentro un'istruzione (if, for, while, with, try e i suoi except)."""
    for campo in ("body", "orelse", "finalbody", "handlers"):
        figli = getattr(st, campo, None)
        if isinstance(figli, list) and figli and isinstance(figli[0], (ast.stmt, ast.excepthandler)):
            yield [x for f in figli for x in ([f] if isinstance(f, ast.stmt) else f.body)]


def _chiave_sub(b: ast.AST) -> str | None:
    """d["token"] = ... -> token"""
    if isinstance(b, ast.Subscript) and isinstance(b.slice, ast.Constant) and isinstance(b.slice.value, str):
        return b.slice.value
    return None


# --------------------------------------------------------------- JavaScript
_CIPHERIV = re.compile(r"\b(?:createCipheriv|createDecipheriv)\s*\(")
_CREATE_CIPHER = re.compile(r"\bcrypto\s*\.\s*create(?:De)?[Cc]ipher\s*\(|(?<![\w$.])create(?:De)?[Cc]ipher\s*\((?=[^)]*,)")
_ECB_JS = re.compile(r"mode\s*:\s*CryptoJS\s*\.\s*mode\s*\.\s*ECB\b|createCipher\(\s*['\"]\w+-ECB['\"]", re.I)
_CRYPTOJS_CHIAVE = re.compile(r"\bCryptoJS\s*\.\s*(?:AES|DES|TripleDES|Rabbit|RC4)\s*\.\s*(?:en|de)crypt\s*\(")
_HASH_JS = re.compile(r"\bcreateHash\(\s*['\"`](md5|sha1|sha224|sha256|sha384|sha512)['\"`]\s*\)\s*\.\s*update\s*\(")
_HASH_JS2 = re.compile(r"\bCryptoJS\s*\.\s*(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3)\s*\(|(?<![\w$.])(md5|sha1|sha256)\s*\(")
_PASSWORD_JS = re.compile(r"(?i)(?<![a-z])(?:pass(?:word|wd|phrase)?|pwd)(?![a-z])|[a-z](?:Password|Passwd|Pwd)\b")
_FISSO_JS = re.compile(r"^(?:Buffer\.(?:from|alloc)\(|new\s+Uint8Array\(\s*\d+\s*\)|CryptoJS\.enc\.\w+\.parse\(\s*['\"`])")


def _js_fisso(espr: str, costanti: dict[str, str]) -> bool:
    e = espr.strip()
    if stringa_js(e) is not None:
        return True
    if re.match(r"Buffer\.alloc\(\s*\d+\s*(?:,\s*\d+\s*)?\)$", e) or re.match(r"new\s+Uint8Array\(\s*\d+\s*\)$", e):
        return True
    m = re.match(r"(?:Buffer\.from|CryptoJS\.enc\.\w+\.parse|new TextEncoder\(\)\.encode)\(\s*(.+?)\s*(?:,\s*['\"]\w+['\"])?\)$",
                 e, re.S)
    if m:
        return _js_fisso(m.group(1), costanti)
    return bool(re.fullmatch(r"[A-Za-z_$][\w$]*", e)) and e in costanti


def _costanti(codice: str) -> dict[str, str]:
    out = costanti_js(codice)
    for m in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(Buffer\.alloc\(\s*\d+\s*(?:,\s*\d+\s*)?\)"
                         r"|new\s+Uint8Array\(\s*\d+\s*\)|CryptoJS\.enc\.\w+\.parse\(\s*(['\"`])[^'\"`$]*\3\s*\))", codice):
        out[m.group(1)] = m.group(2)
    return out


def _nome_di(codice: str, pos: int) -> str | None:
    """Cosa riceve il valore nella posizione: la variabile o la proprieta' assegnata, altrimenti la funzione."""
    inizio = max(codice.rfind(";", 0, pos), codice.rfind("{", 0, pos), codice.rfind("}", 0, pos),
                 codice.rfind("\n", 0, max(codice.rfind("\n", 0, pos), 0)))
    pezzo = codice[inizio + 1:pos]
    dichiarato = re.match(r"\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)", pezzo)
    if dichiarato:
        return dichiarato.group(1)
    trovati = re.findall(r"([A-Za-z_$][\w$]*)\s*(?:\]\s*)?(?::|=(?![=>]))", pezzo)
    if trovati:
        return trovati[-1]
    prima = codice[max(0, pos - 1500):pos]
    fun = None
    for m in re.finditer(r"function\s*\*?\s*([A-Za-z_$][\w$]*)|([A-Za-z_$][\w$]*)\s*[:=]\s*(?:async\s*)?"
                         r"(?:function\b|\([^()]*\)\s*(?::[^=]+)?=>|[A-Za-z_$][\w$]*\s*=>)"
                         r"|^\s*(?:async\s+)?([A-Za-z_$][\w$]*)\s*\([^()]*\)\s*(?::[^{]+)?\{", prima, re.M):
        fun = m.group(1) or m.group(2) or m.group(3)
    return fun


_TLS_JS = (
    (re.compile(r"\brejectUnauthorized['\"]?\s*:\s*(?:false|0|!1)\b"), "rejectUnauthorized: false"),
    (re.compile(r"\bNODE_TLS_REJECT_UNAUTHORIZED['\"]?\]?\s*=(?!=)\s*['\"`]?0['\"`]?"), "NODE_TLS_REJECT_UNAUTHORIZED = 0"),
    (re.compile(r"\bstrictSSL['\"]?\s*:\s*false\b"), "strictSSL: false"),
    (re.compile(r"\bcheckServerIdentity['\"]?\s*:\s*(?:\([^()]*\)|\w+)\s*=>\s*(?:undefined|null|\{\s*\})"),
     M_("checkServerIdentity che non controlla nulla")),
)
_TLS_VECCHIO_JS = re.compile(r"\b(?:secureProtocol['\"]?\s*:\s*['\"`](?:SSLv[23]|TLSv1(?:_1)?)_(?:client_|server_)?method"
                             r"|minVersion['\"]?\s*:\s*['\"`]TLSv1(?:\.1)?['\"`])")


def _js_tls(rel: str, codice: str, out: list[Finding]) -> None:
    """Controllo dei certificati spento (rejectUnauthorized, NODE_TLS_REJECT_UNAUTHORIZED, strictSSL,
    checkServerIdentity vuoto) e protocolli vecchi (SSLv3, TLS 1.0 e 1.1)."""
    for schema, cosa in _TLS_JS:
        for m in schema.finditer(codice):
            globale = cosa.startswith("NODE_TLS")
            if globale:
                msg = M_("{cosa}: il certificato del server non viene controllato in nessuna connessione del "
                         "programma, quindi chi sta in mezzo alla rete si finge il server e legge o cambia i dati "
                         "(password, token). Per un server con un certificato fatto in casa passare quel certificato "
                         "con l'opzione ca", cosa=cosa)
            else:
                msg = M_("{cosa}: il certificato del server non viene controllato, quindi chi sta in mezzo alla rete "
                         "si finge il server e legge o cambia i dati (password, token). Per un server con un "
                         "certificato fatto in casa passare quel certificato con l'opzione ca", cosa=cosa)
            out.append(_f(rel, "tls-spento", msg, Severity.HIGH if globale else Severity.MEDIUM,
                          riga(codice, m.start()), ["CWE-295"]))
    for m in _TLS_VECCHIO_JS.finditer(codice):
        out.append(_f(rel, "tls-vecchio", M_("connessione con un protocollo vecchio (SSLv3, TLS 1.0 o 1.1): ha "
                                             "difetti noti che permettono di decifrare il traffico; usare almeno TLS "
                                             "1.2 (il valore di Node se non si imposta nulla)"),
                      Severity.MEDIUM, riga(codice, m.start()), ["CWE-326"]))


def analizza_js(rel: str, testo: str) -> list[Finding]:
    codice = js_senza_commenti(testo)
    costanti = _costanti(codice)
    out: list[Finding] = []
    _js_tls(rel, codice, out)
    _js_cipheriv(rel, codice, costanti, out)
    for m in _CREATE_CIPHER.finditer(codice):
        out.append(_f(rel, "create-cipher", M_("crypto.createCipher deriva la chiave dalla password con un solo MD5 "
                                               "e non usa un IV: e' stato tolto da Node per questo. Usare "
                                               "createCipheriv con una chiave da scrypt e un IV casuale"),
                      Severity.MEDIUM, riga(codice, m.start()), ["CWE-327", "CWE-916"]))
    for m in _ECB_JS.finditer(codice):
        out.append(_ecb(rel, riga(codice, m.start())))
    _js_cryptojs(rel, codice, costanti, out)
    _js_deboli(rel, codice, out)
    _js_password(rel, codice, out)
    _js_confronti(rel, codice, out)
    for m in re.finditer(r"\bMath\s*\.\s*random\s*\(\s*\)", codice):
        nome = _nome_di(codice, m.start())
        if nome and _segreto(nome):
            out.append(_casuale(rel, riga(codice, m.start()), nome, True))
    return _uno_per_riga(out) + indovinabili.analizza_js(rel, codice, _righe_casuali(out))


def _js_cipheriv(rel: str, codice: str, costanti: dict[str, str], out: list[Finding]) -> None:
    """createCipheriv/createDecipheriv: algoritmo ECB, chiave e IV scritti nel codice."""
    for m in _CIPHERIV.finditer(codice):
        args, _ = argomenti(codice, m.end() - 1)
        r = riga(codice, m.start())
        algoritmo = _algoritmo_js(args, costanti)
        if _algoritmo_ecb(args, costanti):
            out.append(_ecb(rel, r))
        elif _DEBOLE_JS.match(algoritmo):
            out.append(_debole(rel, r, algoritmo))
        # con un quarto argomento (le opzioni) non si sa se c'e' authTagLength: si lascia stare
        if "Decipheriv" in m.group(0) and algoritmo.endswith("-gcm") and len(args) <= 3 and \
                "setAuthTag" in codice and not _TAG_CONTROLLATO.search(codice):
            out.append(_f(rel, "tag-corto", M_("decifratura GCM senza authTagLength e senza un controllo della "
                                               "lunghezza del tag: le versioni di Node precedenti alla fine di DEP0182 "
                                               "accettano anche un tag di 4 byte, e chi manda i dati puo' farne "
                                               "passare di falsi dopo pochi miliardi di tentativi. Passare { "
                                               "authTagLength: 16 } a createDecipheriv"), Severity.LOW, r,
                          ["CWE-354"]))
        if len(args) > 1 and _js_fisso(args[1], costanti):
            out.append(_chiave_fissa(rel, r))
        if len(args) > 2 and args[2].strip() not in ("null", "undefined", "''", '""') and _js_fisso(args[2], costanti):
            out.append(_iv_fisso(rel, r))


_DEBOLE_JS = re.compile(r"^(?:des(?:-ede3?)?(?:-[a-z0-9]+)?|des3(?:-wrap)?|rc4(?:-[a-z0-9]+)?|rc2(?:-[a-z0-9]+)?|"
                        r"bf(?:-[a-z0-9]+)?|blowfish|cast5?(?:-[a-z0-9]+)?|idea(?:-[a-z0-9]+)?)$", re.IGNORECASE)
_CRYPTOJS_DEBOLE = re.compile(r"\bCryptoJS\s*\.\s*(DES|TripleDES|RC4|RC4Drop)\s*\.\s*(?:en|de)crypt\s*\(")
_TAG_CONTROLLATO = re.compile(r"\.(?:byte)?length\s*[!=<>]==?\s*16\b|\b16\s*[!=<>]==?\s*[\w$.]+\.(?:byte)?length")
_RSA_JS = re.compile(r"\bmodulusLength['\"]?\s*:\s*(\d+)|\brsa\s*\.\s*generateKeyPair\s*\(\s*(?:\{\s*bits\s*:\s*)?(\d+)"
                     r"|\bnew\s+NodeRSA\s*\(\s*\{\s*b\s*:\s*(\d+)")


def _algoritmo_js(args: list[str], costanti: dict[str, str]) -> str:
    """Il nome dell'algoritmo, scritto li' o in una costante del file ('' se non si sa)."""
    if not args:
        return ""
    testo = stringa_js(args[0])
    return (testo if testo is not None else costanti.get(args[0].strip(), "")).strip().lower()


def _debole(rel: str, r: int, algoritmo: str) -> Finding:
    return _f(rel, "cifrario-debole", M_("cifrario {algoritmo} superato: chiave corta o blocchi da 64 bit (DES, "
                                         "3DES, Blowfish, RC2) o flusso con difetti noti (RC4); chi ha abbastanza "
                                         "testo cifrato ricava i dati. Usare AES-256-GCM o ChaCha20-Poly1305",
                                         algoritmo=algoritmo.upper()), Severity.MEDIUM, r, ["CWE-327"])


def _js_deboli(rel: str, codice: str, out: list[Finding]) -> None:
    """Cifrari superati con CryptoJS e chiavi RSA o DSA troppo corte (Node, WebCrypto, node-forge, node-rsa)."""
    for m in _CRYPTOJS_DEBOLE.finditer(codice):
        out.append(_debole(rel, riga(codice, m.start()), m.group(1)))
    for m in _RSA_JS.finditer(codice):
        bit = int(next(g for g in m.groups() if g))
        if bit < 2048:
            out.append(_f(rel, "chiave-corta", M_("chiave RSA o DSA da {bit} bit: sotto i 2048 si puo' fattorizzare "
                                                  "(512 e 768 gia' fatto, 1024 alla portata di chi ha i mezzi). Usare "
                                                  "almeno 2048 bit, meglio 3072, o una curva ellittica (ed25519, "
                                                  "P-256)", bit=bit), Severity.MEDIUM, riga(codice, m.start()),
                          ["CWE-326"]))


def _algoritmo_ecb(args: list[str], costanti: dict[str, str]) -> bool:
    """Il primo argomento e' un algoritmo in modalita' ECB, scritto li' o in una costante."""
    return bool(args and re.search(r"-ecb['\"`]", args[0], re.I) or (
        args and stringa_js(args[0]) is None and costanti.get(args[0].strip(), "").lower().endswith("-ecb")))


def _js_cryptojs(rel: str, codice: str, costanti: dict[str, str], out: list[Finding]) -> None:
    """CryptoJS.AES.encrypt(testo, chiave, {iv}): chiave e IV scritti nel codice."""
    for m in _CRYPTOJS_CHIAVE.finditer(codice):
        args, _ = argomenti(codice, m.end() - 1)
        if len(args) > 1 and _js_fisso(args[1], costanti):
            out.append(_chiave_fissa(rel, riga(codice, m.start())))
        if len(args) > 2 and re.search(r"\biv\s*:\s*(['\"`]|CryptoJS\.enc\.\w+\.parse\(\s*['\"`])", args[2]):
            out.append(_iv_fisso(rel, riga(codice, m.start())))


def _js_password(rel: str, codice: str, out: list[Finding]) -> None:
    """Una password passata a un hash veloce (createHash(...).update, CryptoJS.SHA256, md5...)."""
    for m in list(_HASH_JS.finditer(codice)) + list(_HASH_JS2.finditer(codice)):
        args, _ = argomenti(codice, m.end() - 1)
        dati = " ".join(args[:1])
        if dati and _PASSWORD_JS.search(dati) and not re.search(r"hash(?:ed)?Password|passwordHash", dati):
            algoritmo = next(g for g in m.groups() if g).lower()
            out.append(_password_veloce(rel, riga(codice, m.start()), algoritmo, "salt" in dati.lower()))


_LATO_JS = r"(?:[A-Za-z_$][\w$]*(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*|\[\s*['\"`][\w-]+['\"`]\s*\])*(?:\(\s*\))?)"
_CONFRONTO_JS = re.compile(rf"(?<![\w$.'\"`])({_LATO_JS})\s*(===?|!==?)\s*({_LATO_JS})(?![\w$(.\[])")
_SEMPLICE_JS = re.compile(r"^(?:null|undefined|true|false|NaN|this|typeof)$|\.length$|^\d")


def _js_confronti(rel: str, codice: str, out: list[Finding]) -> None:
    """Firme e token confrontati con === / ==, in un file che parla di richieste, HMAC o segreti."""
    if not _CONTESTO.search(codice):
        return
    for m in _CONFRONTO_JS.finditer(codice):
        a, b = m.group(1), m.group(3)
        if _SEMPLICE_JS.search(a) or _SEMPLICE_JS.search(b) or codice[max(0, m.start() - 7):m.start()].rstrip() \
                .endswith("typeof"):
            continue
        nome = next((x for x in (a, b) if _nome_segreto(re.sub(r"\(\s*\)$|\?", "", x))), None)
        if not nome:
            continue
        # la funzione intorno (le righe prima) deve parlare di richieste, HMAC o segreti, e almeno uno dei due valori
        # deve venire da li': scritto nel confronto o nell'assegnazione della variabile
        intorno = codice[max(0, codice.rfind("\n", 0, max(0, m.start() - 2500))):m.end()]
        if not _CONTESTO.search(intorno):
            continue
        origini = [a, b]
        for lato in (a, b):
            radice = re.fullmatch(r"[A-Za-z_$][\w$]*", lato)  # solo un nome da solo: di obj.prop non conta obj
            if radice:
                origini += [x.group(1) for x in re.finditer(
                    rf"\b(?:const|let|var)\s+(?:\{{[^}}]*\b{re.escape(radice.group())}\b[^}}]*\}}|"
                    rf"{re.escape(radice.group())})\s*=\s*([^;\n]+)", intorno)]
        if not any(_FONTE.search(x) for x in origini):
            continue
        corto = re.split(r"[.\[\]'\"`?]+", re.sub(r"\(\s*\)$", "", nome).strip(".[]'\"`"))[-1]
        out.append(_confronto_finding(rel, riga(codice, m.start()), corto, True, bool(_FIRMA.search(_snake(corto)))))


def _uno_per_riga(out: list[Finding]) -> list[Finding]:
    """Un risultato per regola e riga: la stessa chiamata puo' essere trovata da due espressioni."""
    visti: set[tuple] = set()
    unici = []
    for f in out:
        if (f.rule_id, f.line) not in visti:
            visti.add((f.rule_id, f.line))
            unici.append(f)
    return unici


class Crittografia(Tool):
    name = "crittografia"
    description = (N_("Interno: chiavi e IV scritti nel codice, modalita' ECB, password con hash veloci o senza sale, "
                   "random e Math.random per token e segreti, firme e token confrontati con == (Python, "
                   "JavaScript, TypeScript), controllo dei certificati spento in Node, segreti con un valore di riserva "
                   "nel codice, codici di recupero e d'invito che si indovinano"))
    builtin = True
    cacheable = True

    def applicable(self, ctx: ProjectContext):
        return bool(file_codice(ctx)), tr("niente codice Python o JavaScript")

    def relevant(self, ctx: ProjectContext) -> bool:
        return ctx.touches(file_codice(ctx))

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        out: list[Finding] = []
        n = 0
        for rel, testo, albero in sorgenti(ctx.root, ctx.scan_files, _INTERESSA, _INTERESSA,
                                           lambda rel, riga: ctx.segna_sintassi(self.name, rel, riga)):
            n += 1
            out += analizza_py(rel, testo, albero) if albero is not None else analizza_js(rel, testo)
        return out, tr("{n} file con cifratura, hash o numeri casuali", n=n)


_INTERESSA = re.compile(r"Cipher|cipher|hashlib|createHash|CryptoJS|MODE_ECB|Fernet|AESGCM|random|md5|sha1|sha256"
                        r"|rejectUnauthorized|NODE_TLS_REJECT|strictSSL|checkServerIdentity|secureProtocol|minVersion"
                        r"|signature|hmac|token|secret|api_?key|digest|modulusLength|generateKeyPair|NodeRSA|"
                        + indovinabili.INTERESSA.pattern.removeprefix("(?i)"), re.IGNORECASE)
