"""Strumento interno `crittografia`: la cifratura usata male, in Python e JavaScript/TypeScript.

- chiavi e vettori di inizializzazione (IV, nonce) scritti nel codice: chi legge il codice (o il
  programma distribuito) decifra tutto, e un IV sempre uguale fa riconoscere i messaggi uguali;
- modalita' ECB (blocchi uguali danno cifrati uguali: si vede la forma dei dati) e `createCipher`
  di Node (chiave derivata con MD5, senza IV);
- password trasformate con un hash veloce (md5, sha1, sha256...) e magari senza sale: con una
  scheda video si provano miliardi di password al secondo; servono bcrypt, argon2, scrypt o
  PBKDF2;
- `random` di Python e `Math.random()` per token, password, codici e segreti: sono prevedibili,
  servono `secrets` e `crypto.randomUUID`/`crypto.getRandomValues`.

MD5 e SHA1 in generale li segnala gia' bandit; qui si guarda come sono usati.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.tools.base import Tool
from tcv.tools.sorgente import (argomenti, file_codice, costanti_js, js_senza_commenti, py_alias,
                                py_assegnazioni, py_completo, py_fisso, py_kw, py_nome, riga, sorgenti, stringa_js)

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


def _chiave_fissa(rel, riga_, cosa="chiave") -> Finding:
    return _f(rel, "chiave-fissa", f"{cosa} di cifratura scritta nel codice: chi ha il codice o il programma "
              "distribuito decifra tutti i dati. Leggerla da una variabile d'ambiente o da un archivio di chiavi, "
              "e cambiarla", Severity.HIGH, riga_, ["CWE-321"])


def _iv_fisso(rel, riga_) -> Finding:
    return _f(rel, "iv-fisso", "vettore di inizializzazione (IV/nonce) sempre uguale: messaggi uguali danno cifrati "
              "uguali e con CTR/GCM si recupera il testo; generarne uno nuovo a caso per ogni cifratura (os.urandom, "
              "crypto.randomBytes) e salvarlo accanto al cifrato", Severity.MEDIUM, riga_, ["CWE-329"])


def _ecb(rel, riga_) -> Finding:
    return _f(rel, "ecb", "modalita' ECB: blocchi uguali danno cifrati uguali, quindi si vede la forma dei dati e si "
              "possono spostare pezzi; usare GCM (o CBC con un IV casuale e un controllo di integrita')", Severity.MEDIUM,
              riga_, ["CWE-327"])


def _password_veloce(rel, riga_, algoritmo, sale: bool) -> Finding:
    cwe = ["CWE-916"] + (["CWE-759"] if not sale else []) + (["CWE-327"] if algoritmo in ("md5", "sha1") else [])
    return _f(rel, "password-hash", f"password trasformata con {algoritmo}{'' if sale else ' senza sale'}: e' un hash "
              "veloce, con una scheda video si provano miliardi di password al secondo"
              + ("" if sale else " e le password uguali danno lo stesso risultato")
              + ". Usare bcrypt, argon2, scrypt o hashlib.pbkdf2_hmac con un sale casuale", Severity.MEDIUM, riga_, cwe)


def _casuale(rel, riga_, nome, js) -> Finding:
    meglio = "crypto.randomUUID() o crypto.getRandomValues()" if js else "il modulo secrets (secrets.token_urlsafe)"
    return _f(rel, "random-segreto", f"{'Math.random()' if js else 'random'} usato per {nome}: i numeri si possono "
              f"prevedere da quelli gia' visti, quindi il valore si indovina. Usare {meglio}", Severity.MEDIUM, riga_,
              ["CWE-330", "CWE-338"])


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
    return out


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
     "checkServerIdentity che non controlla nulla"),
)
_TLS_VECCHIO_JS = re.compile(r"\b(?:secureProtocol['\"]?\s*:\s*['\"`](?:SSLv[23]|TLSv1(?:_1)?)_(?:client_|server_)?method"
                             r"|minVersion['\"]?\s*:\s*['\"`]TLSv1(?:\.1)?['\"`])")


def _js_tls(rel: str, codice: str, out: list[Finding]) -> None:
    """Controllo dei certificati spento (rejectUnauthorized, NODE_TLS_REJECT_UNAUTHORIZED, strictSSL,
    checkServerIdentity vuoto) e protocolli vecchi (SSLv3, TLS 1.0 e 1.1)."""
    for schema, cosa in _TLS_JS:
        for m in schema.finditer(codice):
            globale = cosa.startswith("NODE_TLS")
            out.append(_f(rel, "tls-spento", f"{cosa}: il certificato del server non viene controllato"
                          + (" in nessuna connessione del programma" if globale else "")
                          + ", quindi chi sta in mezzo alla rete si finge il server e legge o cambia i dati (password, "
                          "token). Per un server con un certificato fatto in casa passare quel certificato con "
                          "l'opzione ca", Severity.HIGH if globale else Severity.MEDIUM, riga(codice, m.start()),
                          ["CWE-295"]))
    for m in _TLS_VECCHIO_JS.finditer(codice):
        out.append(_f(rel, "tls-vecchio", "connessione con un protocollo vecchio (SSLv3, TLS 1.0 o 1.1): ha difetti noti "
                      "che permettono di decifrare il traffico; usare almeno TLS 1.2 (il valore di Node se non si "
                      "imposta nulla)", Severity.MEDIUM, riga(codice, m.start()), ["CWE-326"]))


def analizza_js(rel: str, testo: str) -> list[Finding]:
    codice = js_senza_commenti(testo)
    costanti = _costanti(codice)
    out: list[Finding] = []
    _js_tls(rel, codice, out)
    _js_cipheriv(rel, codice, costanti, out)
    for m in _CREATE_CIPHER.finditer(codice):
        out.append(_f(rel, "create-cipher", "crypto.createCipher deriva la chiave dalla password con un solo MD5 e non "
                      "usa un IV: e' stato tolto da Node per questo. Usare createCipheriv con una chiave da scrypt e un IV "
                      "casuale", Severity.MEDIUM, riga(codice, m.start()), ["CWE-327", "CWE-916"]))
    for m in _ECB_JS.finditer(codice):
        out.append(_ecb(rel, riga(codice, m.start())))
    _js_cryptojs(rel, codice, costanti, out)
    _js_password(rel, codice, out)
    for m in re.finditer(r"\bMath\s*\.\s*random\s*\(\s*\)", codice):
        nome = _nome_di(codice, m.start())
        if nome and _segreto(nome):
            out.append(_casuale(rel, riga(codice, m.start()), nome, True))
    return _uno_per_riga(out)


def _js_cipheriv(rel: str, codice: str, costanti: dict[str, str], out: list[Finding]) -> None:
    """createCipheriv/createDecipheriv: algoritmo ECB, chiave e IV scritti nel codice."""
    for m in _CIPHERIV.finditer(codice):
        args, _ = argomenti(codice, m.end() - 1)
        r = riga(codice, m.start())
        if _algoritmo_ecb(args, costanti):
            out.append(_ecb(rel, r))
        if len(args) > 1 and _js_fisso(args[1], costanti):
            out.append(_chiave_fissa(rel, r))
        if len(args) > 2 and args[2].strip() not in ("null", "undefined", "''", '""') and _js_fisso(args[2], costanti):
            out.append(_iv_fisso(rel, r))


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
    description = ("Interno: chiavi e IV scritti nel codice, modalita' ECB, password con hash veloci o senza sale, "
                   "random e Math.random per token e segreti (Python, JavaScript, TypeScript), controllo dei "
                   "certificati spento in Node")
    builtin = True
    cacheable = True

    def applicable(self, ctx: ProjectContext):
        return bool(file_codice(ctx)), "niente codice Python o JavaScript"

    def relevant(self, ctx: ProjectContext) -> bool:
        return ctx.touches(file_codice(ctx))

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        out: list[Finding] = []
        n = 0
        for rel, testo, albero in sorgenti(ctx.root, ctx.scan_files, _INTERESSA, _INTERESSA):
            n += 1
            out += analizza_py(rel, testo, albero) if albero is not None else analizza_js(rel, testo)
        return out, f"{n} file con cifratura, hash o numeri casuali"


_INTERESSA = re.compile(r"Cipher|cipher|hashlib|createHash|CryptoJS|MODE_ECB|Fernet|AESGCM|random|md5|sha1|sha256"
                        r"|rejectUnauthorized|NODE_TLS_REJECT|strictSSL|checkServerIdentity|secureProtocol|minVersion",
                        re.I)
