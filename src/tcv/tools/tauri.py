"""Strumento interno `tauri`: le impostazioni di sicurezza delle app Tauri, versione 1 e 2.

La pagina di un'app Tauri parla con il computer attraverso le API e i comandi che la
configurazione le concede. Se nella pagina finisce uno script estraneo (un XSS, un sito
remoto caricato nella finestra) usa gli stessi permessi. Si guarda:

- v1 (`tauri.conf.json` > `tauri`): allowlist con `all: true`, scope del filesystem o del
  protocollo asset su tutto il disco o la cartella utente, comandi della shell con argomenti
  liberi (soprattutto interpreti come cmd, powershell, sh), `shell.open` con un'espressione
  che accetta tutto, scope `http` con `*`, `dangerousRemoteDomainIpcAccess`;
- v2 (`app` e le capability in `capabilities/*.json|toml` o dentro la configurazione):
  permessi del filesystem sulla cartella utente o con scope ampio, `shell:allow-execute`/
  `allow-spawn` con argomenti liberi, scope `http` con `*`, pagine remote (`remote.urls`)
  che ricevono i permessi;
- per tutte e due: CSP assente o `null`, `dangerousDisableAssetCspModification`,
  `withGlobalTauri`, devtools nelle build di rilascio (feature `devtools` in Cargo.toml).

La CSP di Tauri vale per le pagine dell'app: se le finestre caricano solo siti esterni la
mancanza diventa una nota informativa.

Nel codice Rust, i comandi `#[tauri::command]` ricevono i loro argomenti dalla pagina: se un
argomento testo arriva senza controllo a `Command::new`/`.arg` (un programma da eseguire) o a
`std::fs`/`File::open` (un percorso), uno script finito nella pagina lancia programmi o legge e
scrive file a scelta.
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path, PurePosixPath
from typing import NamedTuple

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.tools.base import Tool
from tcv.tools.configurazioni import senza_commenti
from tcv.tools.rust import senza_commenti_rs
from tcv.tools.sorgente import leggi
from tcv.lingua import M_, N_, tr, tr_n

_CONF = re.compile(r"^(?:tauri(?:\.(?:windows|macos|linux|android|ios))?\.conf\.json5?"
                   r"|Tauri(?:\.(?:windows|macos|linux|android|ios))?\.toml)$")
_INTERPRETI = {"sh", "bash", "zsh", "fish", "dash", "cmd", "powershell", "pwsh", "python", "python3", "py", "node",
               "perl", "ruby", "wscript", "cscript", "osascript", "env", "deno", "bun"}
_VALIDATORE_LARGO = {".*", ".+", "^.*$", "^.+$", "\\S+", "\\S*", "[\\s\\S]*", "[\\s\\S]+", "^\\S+$"}
_PERMESSI_FORTI = re.compile(r"^(?:fs|shell|process|http|opener|updater|sql|store|os|cli|dialog):", re.I)


def _norm(k: str) -> str:
    return k.replace("-", "").replace("_", "").lower()


def _get(d, *chiavi):
    """d[k1][k2]... senza badare a maiuscole, trattini e trattini bassi (Tauri.toml usa il kebab-case)."""
    for k in chiavi:
        if not isinstance(d, dict):
            return None
        d = next((v for kk, v in d.items() if isinstance(kk, str) and _norm(kk) == _norm(k)), None)
    return d


def _ha(d, chiave: str) -> bool:
    return isinstance(d, dict) and any(isinstance(k, str) and _norm(k) == _norm(chiave) for k in d)


def carica(rel: str, testo: str) -> dict | None:
    if rel.lower().endswith(".toml"):
        try:
            return tomllib.loads(testo)
        except tomllib.TOMLDecodeError:
            return None
    for t in (testo, senza_commenti(testo)):
        try:
            dati = json.loads(t)
            return dati if isinstance(dati, dict) else None
        except ValueError:
            continue
    return None


def _riga_di(testo: str, chiave: str, valore: str | None = None) -> int | None:
    """La riga dove compare la chiave (scritta in camelCase o kebab-case), o il valore se dato."""
    if valore is not None:
        i = testo.find(valore)
        if i >= 0:
            return testo.count("\n", 0, i) + 1
    kebab = re.sub(r"(?<=[a-z])([A-Z])", lambda m: "-" + m.group(1).lower(), chiave)
    m = re.search(rf"[\"']?(?:{re.escape(chiave)}|{re.escape(kebab)})[\"']?\s*[:=]", testo)
    return testo.count("\n", 0, m.start()) + 1 if m else None


def _scope(valore) -> list[str]:
    """I percorsi permessi di uno scope: un elenco, oppure {allow: [...]}, con voci testo o {path|url: ...}."""
    if isinstance(valore, dict):
        valore = valore.get("allow")
    out = []
    for v in valore if isinstance(valore, list) else []:
        if isinstance(v, str):
            out.append(v)
        elif isinstance(v, dict):
            out += [str(v[k]) for k in ("path", "url") if isinstance(v.get(k), str)]
    return out


def percorso_largo(p: str) -> bool:
    """`**`, `/**`, `C:/**`, `$HOME/**`, `$HOME/*`...: tutto il disco o tutta la cartella dell'utente."""
    q = p.strip().replace("\\", "/")
    return bool(re.fullmatch(r"(?:\$HOME|~|/|[A-Za-z]:/?|/home/[^/]+|/Users/[^/]+|C:/Users/[^/]+)?/?\*\*?(?:/\*+)*/?",
                             q, re.I))


def url_largo(u: str) -> bool:
    """`*`, `https://*`, `https://**`, `http://*/*`, `*://*`...: qualsiasi sito."""
    q = u.strip()
    return bool(re.fullmatch(r"\*+|(?:\*|https?|wss?)://\*+(?:[:/].*)?", q, re.I))


def _comando_largo(voce: dict) -> Severity | None:
    """Una voce dello scope della shell: HIGH se un interprete accetta argomenti liberi, MEDIUM se un
    altro programma li accetta, None se gli argomenti sono fissi o controllati."""
    if not isinstance(voce, dict):
        return None
    cmd = str(voce.get("cmd") or voce.get("name") or "")
    prog = PurePosixPath(cmd.replace("\\", "/")).name.lower().removesuffix(".exe")
    args = voce.get("args")
    liberi = args is True or (isinstance(args, list) and any(
        isinstance(a, dict) and str(a.get("validator", "")) in _VALIDATORE_LARGO for a in args))
    if not liberi or voce.get("sidecar") is True:
        return None
    return Severity.HIGH if prog in _INTERPRETI else Severity.MEDIUM


def _azione(scrive: bool):
    """Cosa fa la pagina con i file: «legge e scrive» o «legge» (un Testo, per i messaggi)."""
    return M_("legge e scrive") if scrive else M_("legge")


class _Analisi:
    def __init__(self, rel: str, testo: str):
        self.rel, self.testo = rel, testo
        self.out: list[Finding] = []
        self.poteri = False  # la pagina ha permessi che toccano il computer

    def f(self, regola, msg, sev, riga=None, cwe=None, rel=None):
        self.out.append(Finding(tool="tauri", rule_id=f"tauri-{regola}", message=msg, severity=sev,
                                category=Category.SECURITY, path=rel or self.rel, line=riga,
                                cwe=list(cwe or ["CWE-250"])))


def _v1(a: _Analisi, conf: dict) -> None:
    allow = _get(conf, "tauri", "allowlist") or {}
    tutto = _get(allow, "all") is True
    if tutto:
        a.poteri = True
        a.f("allowlist-tutto", M_("allowlist con \"all\": true: la pagina puo' usare ogni API di Tauri (file, "
            "comandi, rete, finestre, appunti); abilitare solo quelle che servono"), Severity.MEDIUM,
            _riga_di(a.testo, "all"))
    _v1_fs(a, _get(allow, "fs") or {}, tutto)
    _v1_protocollo(a, _get(allow, "protocol") or {}, tutto)
    _v1_shell(a, _get(allow, "shell") or {}, tutto)
    _v1_http(a, _get(allow, "http") or {}, tutto)
    sic = _get(conf, "tauri", "security") or {}
    _v1_remoti(a, sic)
    if _get(conf, "build", "withGlobalTauri") is True:
        _global_tauri(a)
    _csp_e_modifica(a, sic)


def _v1_fs(a: _Analisi, fs, tutto: bool) -> None:
    if not (isinstance(fs, dict) and (tutto or any(v is True for v in fs.values()))):
        return
    a.poteri = True
    scrive = tutto or _get(fs, "all") is True or any(
        _get(fs, k) is True for k in ("writeFile", "removeFile", "removeDir", "renameFile", "createDir", "copyFile"))
    for p in _scope(_get(fs, "scope")):
        if percorso_largo(p):
            a.f("fs-scope", M_("scope del filesystem \"{p}\": la pagina {azione} tutti i file dell'utente (chiavi "
                "SSH, documenti, password salvate dei browser); limitarlo alle cartelle dell'app ($APPDATA/...)",
                p=p, azione=_azione(scrive)), Severity.HIGH if scrive else Severity.MEDIUM,
                _riga_di(a.testo, "scope", p), ["CWE-732"])


def _v1_protocollo(a: _Analisi, proto, tutto: bool) -> None:
    if not (isinstance(proto, dict) and (tutto or _get(proto, "asset") is True or _get(proto, "all") is True)):
        return
    for p in _scope(_get(proto, "assetScope")):
        if percorso_largo(p):
            a.f("asset-scope", M_("protocollo asset con scope \"{p}\": la pagina legge qualsiasi file con un "
                "indirizzo asset://", p=p), Severity.MEDIUM, _riga_di(a.testo, "assetScope", p), ["CWE-732"])


def _v1_shell(a: _Analisi, shell, tutto: bool) -> None:
    if not isinstance(shell, dict):
        return
    esegue = tutto or _get(shell, "all") is True or _get(shell, "execute") is True or _get(shell, "sidecar") is True
    if esegue:
        a.poteri = True
        _v1_comandi(a, _get(shell, "scope") or [])
    apri = _get(shell, "open")
    if isinstance(apri, str) and (apri.strip() in _VALIDATORE_LARGO or "file" in apri.lower()):
        a.f("shell-open", M_("shell.open accetta \"{apri}\": la pagina apre anche file locali o protocolli che "
            "avviano programmi; lasciare true (solo http, https, mailto, tel)", apri=apri), Severity.MEDIUM,
            _riga_di(a.testo, "open"), ["CWE-939"])


def _v1_comandi(a: _Analisi, scope) -> None:
    for voce in scope:
        sev = _comando_largo(voce)
        if sev:
            nome = voce.get("name") or voce.get("cmd")
            msg = (M_("il comando \"{nome}\" ({cmd}) accetta argomenti liberi dalla pagina: e' un interprete, "
                      "quindi la pagina esegue qualsiasi comando sul computer; fissare gli argomenti o controllarli "
                      "con un validator stretto", nome=nome, cmd=voce.get("cmd")) if sev is Severity.HIGH else
                   M_("il comando \"{nome}\" ({cmd}) accetta argomenti liberi dalla pagina: la pagina sceglie cosa "
                      "fargli fare; fissare gli argomenti o controllarli con un validator stretto", nome=nome,
                      cmd=voce.get("cmd")))
            a.f("shell", msg, sev,
                _riga_di(a.testo, "cmd", str(voce.get("cmd"))), ["CWE-78"])


def _v1_http(a: _Analisi, http, tutto: bool) -> None:
    if not (isinstance(http, dict) and (tutto or _get(http, "all") is True or _get(http, "request") is True)):
        return
    a.poteri = True
    for u in _scope(_get(http, "scope")):
        if url_largo(u):
            a.f("http-scope", M_("scope http \"{u}\": la pagina chiama qualsiasi sito senza i limiti del browser "
                "(CORS) e puo' mandare fuori i dati dell'app; elencare solo i server che servono", u=u),
                Severity.MEDIUM, _riga_di(a.testo, "scope", u), ["CWE-918"])


def _v1_remoti(a: _Analisi, sic) -> None:
    for chiave in ("dangerousRemoteDomainIpcAccess", "dangerousRemoteUrlIpcAccess"):
        for voce in _get(sic, chiave) or []:
            if not isinstance(voce, dict):
                continue
            api = _get(voce, "enableTauriAPI") is True
            sito = voce.get("domain") or voce.get("url")
            msg = (M_("{chiave}: le pagine di {sito} chiamano i comandi dell'app e le API di Tauri: chi controlla "
                      "quel sito, o vi inietta uno script, agisce sul computer", chiave=chiave, sito=sito) if api else
                   M_("{chiave}: le pagine di {sito} chiamano i comandi dell'app: chi controlla quel sito, o vi "
                      "inietta uno script, agisce sul computer", chiave=chiave, sito=sito))
            a.f("remoto", msg, Severity.HIGH if api else Severity.MEDIUM, _riga_di(a.testo, chiave), ["CWE-749"])


def _global_tauri(a: _Analisi) -> None:
    a.f("global-tauri", M_("withGlobalTauri: true: window.__TAURI__ e' a disposizione di ogni script della "
        "pagina, anche di uno iniettato; meglio importare le API dal pacchetto"), Severity.LOW,
        _riga_di(a.testo, "withGlobalTauri"))


def _csp_e_modifica(a: _Analisi, sic) -> None:
    mod = _get(sic, "dangerousDisableAssetCspModification")
    if mod is True or (isinstance(mod, list) and mod):
        script = mod is True or any("script" in str(x) for x in mod)
        msg = (M_("dangerousDisableAssetCspModification: Tauri non aggiunge piu' i nonce e gli hash alla CSP: gli "
                  "script inseriti nella pagina non vengono bloccati") if mod is True else
               M_("dangerousDisableAssetCspModification: Tauri non aggiunge piu' i nonce e gli hash alla CSP per "
                  "{direttive}: gli script inseriti nella pagina non vengono bloccati",
                  direttive=", ".join(map(str, mod))))
        a.f("csp-modifica", msg, Severity.MEDIUM if script else Severity.LOW,
            _riga_di(a.testo, "dangerousDisableAssetCspModification"), ["CWE-1021"])


class _Cap(NamedTuple):
    """Una capability: il suo nome, il file in cui sta e il testo del file (per le righe)."""
    nome: str
    rel: str
    testo: str


def _capability(a: _Analisi, rel: str, testo: str, cap: dict) -> None:
    c = _Cap(cap.get("identifier") or PurePosixPath(rel).stem, rel, testo)
    grezzi = cap.get("permissions")
    permessi: list = grezzi if isinstance(grezzi, list) else []
    ids = [p if isinstance(p, str) else str(p.get("identifier", "")) for p in permessi if isinstance(p, (str, dict))]
    scrive = any(i.startswith("fs:") and ("write" in i or "remove" in i or "rename" in i) for i in ids)
    forti = [i for i in ids if _PERMESSI_FORTI.match(i)]
    if forti:
        a.poteri = True
    _cap_home(a, c, ids)
    _cap_permessi(a, c, permessi, scrive)
    _cap_remoti(a, c, cap, forti)


def _cap_permessi(a: _Analisi, c: _Cap, permessi: list, scrive: bool) -> None:
    """I permessi scritti come oggetti, con lo scope accanto: file, comandi della shell, indirizzi http."""
    for p in permessi:
        if not isinstance(p, dict):
            continue
        ident = str(p.get("identifier", ""))
        if ident.startswith("fs:"):
            _cap_fs(a, c, p, ident, scrive)
        elif ident in ("shell:allow-execute", "shell:allow-spawn"):
            _cap_shell(a, c, p, ident)
        elif ident.startswith("http:"):
            _cap_http(a, c, p)


def _cap_home(a: _Analisi, c: _Cap, ids: list[str]) -> None:
    for i in ids:
        if i.startswith("fs:") and "-home" in i:
            scrive = "write" in i
            a.f("fs-scope", M_("la capability {nome} concede {permesso}: la pagina {azione} tutta la cartella "
                "dell'utente (chiavi, documenti, dati dei browser); limitarla alle cartelle dell'app", nome=c.nome,
                permesso=i, azione=_azione(scrive)), Severity.HIGH if scrive else Severity.MEDIUM,
                _riga_di(c.testo, "identifier", i), ["CWE-732"], c.rel)


def _cap_fs(a: _Analisi, c: _Cap, p: dict, ident: str, scrive: bool) -> None:
    for x in _scope(p):
        if percorso_largo(x):
            a.f("fs-scope", M_("la capability {nome} apre {permesso} su \"{x}\": la pagina {azione} tutti i file "
                "dell'utente; limitarlo alle cartelle dell'app ($APPDATA/...)", nome=c.nome, permesso=ident, x=x,
                azione=_azione(scrive)), Severity.HIGH if scrive else Severity.MEDIUM,
                _riga_di(c.testo, "path", x), ["CWE-732"], c.rel)


def _cap_shell(a: _Analisi, c: _Cap, p: dict, ident: str) -> None:
    for voce in p.get("allow") or []:
        sev = _comando_largo(voce)
        if sev:
            valori = {"nome": c.nome, "permesso": ident, "programma": voce.get("name"), "cmd": voce.get("cmd")}
            msg = (M_("la capability {nome} permette {permesso} di \"{programma}\" ({cmd}) con argomenti liberi: e' "
                      "un interprete, quindi la pagina esegue qualsiasi comando sul computer; fissare gli argomenti o "
                      "usare un validator stretto", **valori) if sev is Severity.HIGH else
                   M_("la capability {nome} permette {permesso} di \"{programma}\" ({cmd}) con argomenti liberi: la "
                      "pagina sceglie cosa fargli fare; fissare gli argomenti o usare un validator stretto", **valori))
            a.f("shell", msg, sev,
                _riga_di(c.testo, "cmd", str(voce.get("cmd"))), ["CWE-78"], c.rel)


def _cap_http(a: _Analisi, c: _Cap, p: dict) -> None:
    for u in _scope(p):
        if url_largo(u):
            a.f("http-scope", M_("la capability {nome} permette richieste http a \"{u}\": la pagina chiama "
                "qualsiasi sito senza i limiti del browser e puo' mandare fuori i dati; elencare solo i "
                "server che servono", nome=c.nome, u=u), Severity.MEDIUM, _riga_di(c.testo, "url", u), ["CWE-918"], c.rel)


def _cap_remoti(a: _Analisi, c: _Cap, cap: dict, forti: list[str]) -> None:
    remoti = [str(u) for u in (_get(cap, "remote", "urls") or []) if isinstance(u, str)]
    if not remoti:
        return
    largo = any(url_largo(u) or re.match(r"https?://\*", u) for u in remoti)
    sev = Severity.HIGH if (largo or forti) else Severity.MEDIUM
    cosa = M_("i permessi {elenco}", elenco=", ".join(forti[:4])) if forti else M_("i suoi permessi")
    a.f("remoto", M_("la capability {nome} da' {cosa} alle pagine remote {siti}: chi controlla quei siti, o vi "
        "inietta uno script, li usa sul computer dell'utente", nome=c.nome, cosa=cosa, siti=", ".join(remoti[:3])),
        sev,
        _riga_di(c.testo, "urls"), ["CWE-749"], c.rel)


def _v2(a: _Analisi, conf: dict, capability: list[tuple[str, str, dict]]) -> None:
    app = _get(conf, "app") or {}
    sic = _get(app, "security") or {}
    if _get(app, "withGlobalTauri") is True:
        _global_tauri(a)
    asset = _get(sic, "assetProtocol") or {}
    if isinstance(asset, dict) and _get(asset, "enable") is True:
        for p in _scope(_get(asset, "scope")):
            if percorso_largo(p):
                a.f("asset-scope", M_("protocollo asset con scope \"{p}\": la pagina legge qualsiasi file con un "
                    "indirizzo asset://", p=p), Severity.MEDIUM, _riga_di(a.testo, "scope", p), ["CWE-732"])
    for c in _get(sic, "capabilities") or []:
        if isinstance(c, dict):
            _capability(a, a.rel, a.testo, c)
    for rel, testo, cap in capability:
        _capability(a, rel, testo, cap)
    _csp_e_modifica(a, sic)


def _solo_siti_esterni(conf: dict, v2: bool, rust: str) -> bool:
    finestre = _get(conf, "app", "windows") if v2 else _get(conf, "tauri", "windows")
    finestre = finestre if isinstance(finestre, list) else []
    urls = [str(_get(w, "url") or "") for w in finestre if isinstance(w, dict)]
    if any(not re.match(r"https?://", u) for u in urls):
        return False
    if not urls:  # finestre create dal codice Rust
        return bool(re.search(r"WebviewUrl::External|WindowUrl::External", rust)) and not re.search(
            r"WebviewUrl::App|WindowUrl::App|WebviewUrl::default|WindowUrl::default", rust)
    return True


def analizza(rel: str, testo: str, conf: dict, capability: list[tuple[str, str, dict]] | None = None,
             cargo: str = "", rust: str = "", rel_cargo: str | None = None) -> list[Finding]:
    """Una configurazione di Tauri con le sue capability (v2), il Cargo.toml e il codice Rust accanto."""
    v1 = _ha(conf, "tauri") and not _ha(conf, "app")
    a = _Analisi(rel, testo)
    if v1:
        _v1(a, conf)
        sic = _get(conf, "tauri", "security")
    else:
        _v2(a, conf, capability or [])
        sic = _get(conf, "app", "security")
    globale = _get(conf, "build" if v1 else "app", "withGlobalTauri") is True
    if not _ha(sic, "csp") or _get(sic, "csp") in (None, "", {}):
        come = "null" if _ha(sic, "csp") else M_("assente")
        if _solo_siti_esterni(conf, not v1, rust):
            a.f("csp", M_("CSP {come}, ma le finestre caricano solo siti esterni: la CSP di Tauri vale per le "
                "pagine dell'app, da impostare se un giorno ne carichera' una", come=come), Severity.INFO,
                _riga_di(testo, "csp"),
                ["CWE-1021"])
        else:
            sev = Severity.MEDIUM if (a.poteri or globale) else Severity.LOW
            msg = (M_("nessuna Content Security Policy (csp {come}): uno script che finisce nella pagina (un "
                      "messaggio o un file mostrato come HTML, un pacchetto compromesso) gira senza limiti e usa i "
                      "permessi dell'app; impostarne una, per esempio \"default-src 'self'\"", come=come)
                   if sev is Severity.MEDIUM else
                   M_("nessuna Content Security Policy (csp {come}): uno script che finisce nella pagina (un "
                      "messaggio o un file mostrato come HTML, un pacchetto compromesso) gira senza limiti; "
                      "impostarne una, per esempio \"default-src 'self'\"", come=come))
            a.f("csp", msg, sev, _riga_di(testo, "csp"), ["CWE-1021"])
    m = re.search(r"^\s*tauri\s*=\s*\{[^}\n]*features\s*=\s*\[[^\]]*[\"']devtools[\"']", cargo, re.M) or \
        re.search(r"^\[dependencies\.tauri\][^\[]*features\s*=\s*\[[^\]]*[\"']devtools[\"']", cargo, re.M | re.S)
    if m and rel_cargo:
        a.f("devtools", M_("la feature devtools di tauri e' attiva: anche la versione distribuita apre gli "
            "strumenti di sviluppo, da cui chiunque usi il programma chiama i comandi dell'app e legge i dati della "
            "pagina; tenerla solo per lo sviluppo"), Severity.LOW, cargo.count("\n", 0, m.start()) + 1, ["CWE-489"],
            rel_cargo)
    return a.out


def _cartella_app(rel: str) -> str:
    return str(PurePosixPath(rel).parent)


class Tauri(Tool):
    name = "tauri"
    description = (N_("Interno: app Tauri v1 e v2, allowlist e capability troppo larghe (file, shell, http), pagine "
                   "remote con i permessi, CSP assente, withGlobalTauri, devtools nella versione distribuita, "
                   "argomenti dei comandi Rust che arrivano a programmi o file"))
    builtin = True
    cacheable = True

    def _conf(self, ctx: ProjectContext) -> list[str]:
        return [f for f in ctx.files if _CONF.match(PurePosixPath(f).name)]

    def applicable(self, ctx: ProjectContext):
        return bool(self._conf(ctx)), tr("nessuna configurazione di Tauri (tauri.conf.json, Tauri.toml)")

    def relevant(self, ctx: ProjectContext) -> bool:
        return ctx.touches([f for f in ctx.files if _CONF.match(PurePosixPath(f).name) or "/capabilities/" in f"/{f}"
                            or PurePosixPath(f).name == "Cargo.toml"])

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        out: list[Finding] = []
        confs = self._conf(ctx)
        for rel in confs:
            out += _app_tauri(ctx, rel)
        return _senza_doppioni(out), tr_n(N_("{n} configurazione"), N_("{n} configurazioni"), n=len(confs))


def _rs_dell_app(rel: str, prefisso: str) -> bool:
    """Un file Rust dell'app (sotto la sua cartella, fuori da target/)."""
    return rel.endswith(".rs") and rel.startswith(prefisso) and "/target/" not in f"/{rel}"


def _app_tauri(ctx: ProjectContext, rel: str) -> list[Finding]:
    """I risultati di una configurazione di Tauri: la configurazione, le capability, Cargo.toml e i comandi Rust."""
    testo = leggi(ctx.root / rel)
    conf = carica(rel, testo) if testo else None
    if conf is None:
        return []
    base = _cartella_app(rel)
    prefisso = "" if base == "." else base + "/"
    capability = _capability_di(ctx, rel, prefisso)
    cargo_rel = f"{base}/Cargo.toml" if base != "." else "Cargo.toml"
    cargo = leggi(ctx.root / cargo_rel)
    rust = "\n".join(leggi(ctx.root / f) for f in ctx.files if _rs_dell_app(f, prefisso))[:4_000_000]
    out = list(analizza(rel, testo, conf, capability, cargo, rust, cargo_rel if cargo else None))
    for rs in ctx.scan_files:
        if _rs_dell_app(rs, prefisso):
            sorgente = leggi(ctx.root / rs)
            if "tauri::command" in sorgente:
                out += comandi_rust(rs, sorgente)
    return out


# ------------------------------------------------------------ comandi Rust
_COMANDO = re.compile(r"#\[\s*tauri::command\b[^\]]*\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?"
                      r"(?:async\s+)?fn\s+(\w+)\s*(?:<[^>]*>)?\s*\(")
_TIPO_TESTO = re.compile(r"\b(?:String|str|PathBuf|Path|OsString|Value|Url)\b")
_TIPO_TAURI = re.compile(r"\b(?:State|AppHandle|Window|WebviewWindow|Webview|Channel|Manager|Runtime|ipc::)\b")
_PROCESSO = re.compile(r"\b(?:std::process::)?Command::new\s*\(|\.\s*args?\s*\(|\b(?:open::that|opener::open|"
                       r"webbrowser::open|open::with)\s*\(|\.\s*shell\s*\(\s*\)\s*\.\s*(?:command|open)\s*\(")
_FILE = re.compile(r"\b(?:(?:std|tokio|async_std)::)?fs::(?:read|read_to_string|write|remove_file|remove_dir|remove_dir_all|"
                   r"create_dir|create_dir_all|copy|rename|read_dir|metadata|hard_link|set_permissions)\s*\("
                   r"|\bFile::(?:open|create|create_new)\s*\(|\.\s*open\s*\((?=[^)]*\w)")


def _chiusa(testo: str, i: int, apre: str, chiude: str) -> int:
    """La posizione dopo la parentesi che chiude quella in `i`, saltando testi e caratteri tra apici."""
    livello = 0
    n = len(testo)
    while i < n:
        c = testo[i]
        if c == '"':
            i += 1
            while i < n and testo[i] != '"':
                i += 2 if testo[i] == "\\" else 1
        elif c == apre:
            livello += 1
        elif c == chiude:
            livello -= 1
            if livello == 0:
                return i + 1
        i += 1
    return n


def _parametri_testo(firma: str) -> list[str]:
    """I parametri di tipo testo o percorso (non State, AppHandle, Window...)."""
    pezzi, livello, attuale = [], 0, ""
    for c in firma:
        livello += c in "<(["
        livello -= c in ">)]"
        if c == "," and livello == 0:
            pezzi.append(attuale)
            attuale = ""
        else:
            attuale += c
    pezzi.append(attuale)
    out = []
    for p in pezzi:
        nome, _, tipo = p.partition(":")
        nome = re.sub(r"^\s*(?:mut\s+)?", "", nome).strip()
        if re.fullmatch(r"[a-z_]\w*", nome) and _TIPO_TESTO.search(tipo) and not _TIPO_TAURI.search(tipo):
            out.append(nome)
    return out


def _sporchi(corpo: str, nomi: list[str]) -> set[str]:
    """I parametri e le variabili che ne derivano (let x = ...parametro...), fino a tre passi."""
    sporchi = set(nomi)
    for _ in range(3):
        for m in re.finditer(r"\blet\s+(?:mut\s+)?(\w+)(?:\s*:[^=;]+)?\s*=\s*([^;]+);", corpo):
            if m.group(1) not in sporchi and any(re.search(rf"\b{re.escape(n)}\b", m.group(2)) for n in sporchi) \
                    and not re.search(r"\.\s*(?:len|is_empty|parse::<\s*(?:u|i|f)\d+\s*>)\s*\(", m.group(2)):
                sporchi.add(m.group(1))
    return sporchi


def _controllato(corpo: str, nome: str) -> bool:
    """Il valore e' confrontato con un elenco fisso (== "x", match) prima dell'uso."""
    n = re.escape(nome)
    return bool(re.search(rf"\b{n}(?:\.as_str\(\))?\s*[!=]=\s*\"|\"\s*[!=]=\s*{n}\b|\bmatch\s+{n}\b"
                          rf"|\.contains\s*\(\s*&?\s*{n}(?:\.as_str\(\))?\s*\)", corpo))


def comandi_rust(rel: str, testo: str) -> list[Finding]:
    """Argomenti dei comandi #[tauri::command] che arrivano a un programma da eseguire o a un percorso di file."""
    codice = senza_commenti_rs(testo)
    out: list[Finding] = []
    for m in _COMANDO.finditer(codice):
        out += _comando_rust(rel, codice, m)
    return out


def _percorsi_controllati(corpo: str) -> bool:
    """Il comando risolve il percorso e lo confronta con la cartella prevista, o rifiuta i '..'."""
    return bool(re.search(r"canonicalize", corpo) and re.search(r"starts_with", corpo)) or \
        bool(re.search(r"ParentDir|contains\s*\(\s*\"\.\.\"", corpo))


def _comando_rust(rel: str, codice: str, m: re.Match) -> list[Finding]:
    """Un comando #[tauri::command]: il primo argomento sporco che arriva a un programma e il primo a un file."""
    fine_firma = _chiusa(codice, m.end() - 1, "(", ")")
    nomi = _parametri_testo(codice[m.end():fine_firma - 1])
    inizio = codice.find("{", fine_firma)
    if not nomi or inizio < 0:
        return []
    corpo = codice[inizio:_chiusa(codice, inizio, "{", "}")]
    sporchi = {n for n in _sporchi(corpo, nomi) if not _controllato(corpo, n)}
    schemi = ((_PROCESSO, "processo"),) if _percorsi_controllati(corpo) else ((_PROCESSO, "processo"), (_FILE, "file"))
    out: list[Finding] = []
    for schema, regola in schemi:
        for s_ in schema.finditer(corpo):
            fine = _chiusa(corpo, s_.end() - 1, "(", ")")
            argomento = corpo[s_.end():fine - 1]
            usati = sorted(n for n in sporchi if re.search(rf"\b{re.escape(n)}\b", argomento))
            if usati:
                riga_ = codice.count("\n", 0, inizio + s_.start()) + 1
                out.append(_avviso_comando(rel, regola, m.group(1), usati[0], riga_, s_.group()))
                break
    return out


def _avviso_comando(rel: str, regola: str, comando: str, usato: str, riga_: int, chiamata: str) -> Finding:
    if regola == "processo":
        programma = "Command::new" in chiamata or "shell" in chiamata
        return Finding(
            tool="tauri", rule_id="tauri-comando-processo", category=Category.SECURITY, path=rel,
            line=riga_, cwe=["CWE-78"], severity=Severity.HIGH if programma else Severity.MEDIUM,
            message=M_("il comando {comando} passa '{usato}', che arriva dalla pagina, come programma da "
                       "eseguire: uno script finito nella pagina (un XSS, un sito caricato nella finestra) lancia "
                       "quello che vuole. Accettare solo valori di un elenco fisso", comando=comando, usato=usato)
            if programma else
            M_("il comando {comando} passa '{usato}', che arriva dalla pagina, a un programma o a un'apertura: uno "
               "script finito nella pagina (un XSS, un sito caricato nella finestra) lancia quello che vuole. "
               "Accettare solo valori di un elenco fisso", comando=comando, usato=usato))
    return Finding(
        tool="tauri", rule_id="tauri-comando-file", category=Category.SECURITY, path=rel, line=riga_,
        cwe=["CWE-22"], severity=Severity.MEDIUM,
        message=M_("il comando {comando} usa '{usato}', che arriva dalla pagina, come percorso di "
                   "file senza controllarlo: con ../ o un percorso intero la pagina legge o scrive "
                   "qualsiasi file. Risolvere con canonicalize e controllare starts_with sulla cartella "
                   "prevista", comando=comando, usato=usato))


def _capability_di(ctx: ProjectContext, rel: str, prefisso: str) -> list[tuple[str, str, dict]]:
    """Le capability (file, testo, capability) nella cartella capabilities dell'app; solo per la configurazione
    principale, non per quelle di una piattaforma."""
    capability: list[tuple[str, str, dict]] = []
    if PurePosixPath(rel).name not in ("tauri.conf.json", "tauri.conf.json5", "Tauri.toml"):
        return capability
    for c in ctx.files:
        p = PurePosixPath(c)
        if not (c.startswith(prefisso) and "capabilities" in p.parts and "gen" not in p.parts
                and p.suffix.lower() in (".json", ".json5", ".toml")):
            continue
        t = leggi(ctx.root / c)
        dati = carica(c, t) if t else None
        if isinstance(dati, dict):
            elenco = dati.get("capabilities")
            voci: list = elenco if isinstance(elenco, list) else [dati]
            capability += [(c, t, v) for v in voci if isinstance(v, dict)]
    return capability


def _senza_doppioni(out: list[Finding]) -> list[Finding]:
    """Piu' file di configurazione (per piattaforma) possono ripetere la stessa capability: un risultato per
    regola, file, riga e messaggio."""
    visti: set[tuple] = set()
    unici = []
    for f in out:
        k = (f.rule_id, f.path, f.line, f.message)
        if k not in visti:
            visti.add(k)
            unici.append(f)
    return unici
