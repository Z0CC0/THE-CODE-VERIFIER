"""Strumento interno `electron`: le impostazioni di sicurezza delle app Electron.

Nelle finestre (BrowserWindow, WebContentsView, webview) e nel preload:
- nodeIntegration attivo, contextIsolation spento, webSecurity spento, contenuti http misti,
  modulo remote, Node nei frame e nei worker: una pagina che riesce a eseguire JavaScript (un
  XSS, un sito esterno caricato nella finestra) arriva a Node e quindi al computer;
- sandbox spenta, tag webview attivo;
- shell.openExternal con un indirizzo non controllato: apre anche file:// o protocolli che
  avviano programmi;
- errori dei certificati ignorati;
- un preload che passa al renderer tutto ipcRenderer, o un canale qualsiasi;
- loadURL su http:// verso un altro computer (non cifrato);
- funzioni sperimentali di Chromium accese, opzioni della riga di comando che spengono le protezioni
  (`disable-web-security`, `no-sandbox`, `remote-debugging-port`), avvisi di sicurezza spenti;
- gestori di protocollo (`protocol.handle`, `registerFileProtocol`) che leggono il file indicato dall'indirizzo
  senza controllare che resti nella cartella dell'app; `executeJavaScript`/`insertCSS` con un testo costruito;
- per tutto il progetto: finestre senza limiti alla navigazione (`will-navigate`, `setWindowOpenHandler`),
  nessun `setPermissionRequestHandler` (Electron concede da solo fotocamera, microfono, notifiche...), pagine
  HTML senza Content-Security-Policy, webview senza `will-attach-webview`, e le fuse del programma distribuito
  (RunAsNode, NODE_OPTIONS, integrita' dell'asar) quando lo si costruisce con electron-builder, Forge o
  @electron/fuses;
- l'aggiornamento automatico che accetta versioni piu' vecchie, o le scarica senza cifratura o senza guardare la
  firma, e i canali di ipcMain che fanno cose sul computer senza controllare chi chiama (in `locali.py`).

Le impostazioni solo per lo sviluppo (`webSecurity: !isDev`) non contano. Gravita' piu' alta
quando la stessa finestra carica un sito esterno.
"""

from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.tools import locali
from tcv.tools.base import Tool
from tcv.tools.sorgente import argomenti, js_senza_commenti, leggi, stringa_js
from tcv.lingua import M_, N_, tr, tr_n

_JS = (".js", ".cjs", ".mjs", ".ts", ".cts", ".mts", ".jsx", ".tsx")
_IMPOSTAZIONI = [
    (re.compile(r"\bnodeIntegration\s*:\s*true\b"), "nodeintegration",
     M_("nodeIntegration: true: il JavaScript della pagina usa Node (file, processi)"), Severity.MEDIUM),
    (re.compile(r"\bcontextIsolation\s*:\s*false\b"), "context-isolation",
     M_("contextIsolation: false: la pagina puo' toccare gli oggetti del preload e di Electron"), Severity.MEDIUM),
    (re.compile(r"\bwebSecurity\s*:\s*false\b"), "web-security",
     M_("webSecurity: false: niente stessa origine, la pagina legge file e siti che non sono suoi"), Severity.MEDIUM),
    (re.compile(r"\ballowRunningInsecureContent\s*:\s*true\b"), "contenuti-misti",
     M_("allowRunningInsecureContent: true: script http dentro una pagina https"), Severity.MEDIUM),
    (re.compile(r"\benableRemoteModule\s*:\s*true\b"), "remote",
     M_("enableRemoteModule: true: il renderer chiama il processo principale senza filtri"), Severity.MEDIUM),
    (re.compile(r"\bnodeIntegrationIn(?:SubFrames|Worker)\s*:\s*true\b"), "nodeintegration",
     M_("Node attivo nei frame o nei worker"), Severity.MEDIUM),
    (re.compile(r"\bsandbox\s*:\s*false\b"), "sandbox",
     M_("sandbox: false: il renderer non e' isolato dal sistema"), Severity.LOW),
    (re.compile(r"\bwebviewTag\s*:\s*true\b"), "webview",
     M_("webviewTag: true: le pagine possono creare webview con impostazioni proprie"), Severity.LOW),
    (re.compile(r"\bexperimentalFeatures\s*:\s*true\b"), "funzioni-sperimentali",
     M_("experimentalFeatures: true: funzioni di Chromium non ancora finite (e non ancora controllate) attive nella pagina"),
     Severity.LOW),
    (re.compile(r"\benableBlinkFeatures\s*:\s*(?![`'\"]\s*[`'\"])[`'\"\w]"), "funzioni-sperimentali",
     M_("enableBlinkFeatures: funzioni di Chromium spente di serie accese a mano nella pagina"), Severity.LOW),
]
_SWITCH = re.compile(r"""appendSwitch\(\s*[`'"](?P<s>disable-web-security|no-sandbox|disable-site-isolation-trials"""
                     r"""|remote-debugging-port|remote-debugging-pipe|allow-running-insecure-content|disable-gpu-sandbox"""
                     r"""|inspect(?:-brk)?|js-flags)[`'"]""")
_AVVISI = re.compile(r"""ELECTRON_DISABLE_SECURITY_WARNINGS['"\]]?\s*=\s*(?:true|1|['"](?:true|1)['"])""")
_PROTOCOLLO = re.compile(r"\bprotocol\s*\.\s*(?:handle|registerFileProtocol|registerBufferProtocol|"
                         r"registerStreamProtocol|interceptFileProtocol)\s*\(")
_DA_URL = re.compile(r"\b(?:req|request|richiesta|r)\s*\.\s*url\b|new URL\(|decodeURI(?:Component)?\(|fileURLToPath\(")
_A_FILE = re.compile(r"path\s*\.\s*(?:join|resolve|normalize)|fileURLToPath|pathToFileURL|['\"`]file:|readFile|"
                     r"createReadStream|\bpath\s*:")
_CONTENUTO = re.compile(r"\.\s*startsWith\(|path\s*\.\s*relative\(|includes\(\s*['\"`]\.\.|\.\.[/\\\\]|isInside|dentro|"
                        r"consentit|allowed|ammess|whitelist|safe|sicur|basename\(", re.IGNORECASE)
_ESEGUI = re.compile(r"\.\s*(?P<m>executeJavaScript|insertCSS)\s*\(")
_PREDEFINITO = re.compile(r"\bsetAsDefaultProtocolClient\s*\(")
_ESTERNO = re.compile(r"\.loadURL\(\s*[`'\"]https?://(?!127\.0\.0\.1|localhost|\[::1\])", re.I)
_HTTP_REMOTO = re.compile(r"\.loadURL\(\s*[`'\"]http://(?!127\.0\.0\.1|localhost|\[::1\])", re.I)
_OPEN_EXTERNAL = re.compile(r"\bopenExternal\(\s*(?P<arg>[^)]*)\)")
_CONTROLLO_URL = re.compile(r"startsWith\(\s*['\"`]https?:|/\^https\??:|\^https\?|new URL\(|\.protocol\s*[!=]==?"
                            r"|consentit|ammess|allowed|valid|sicur|safe|whitelist|permess|trusted", re.I)
_CERTIFICATI = re.compile(r"ignore-certificate-errors|setCertificateVerifyProc\([^)]*\)\s*=>\s*\w+\(\s*0\s*\)"
                          r"|['\"]certificate-error['\"][\s\S]{0,300}?callback\(\s*true\s*\)")
_PRELOAD_TUTTO = re.compile(r"exposeInMainWorld\([^,]+,\s*(?:ipcRenderer\s*\)|\{\s*ipcRenderer\s*[,}])")
_PRELOAD_CANALE = re.compile(r"\(\s*(?P<c>\w+)\s*,[^)]*\)\s*=>\s*ipcRenderer\.(?:send|invoke|on|sendSync)\(\s*(?P=c)\b")


def _riga(testo: str, pos: int) -> int:
    return testo.count("\n", 0, pos) + 1


def _zone_esposte(testo: str) -> list[tuple[int, int]]:
    """Dove stanno gli argomenti di exposeInMainWorld (cio' che la pagina riceve davvero)."""
    zone = []
    for m in re.finditer(r"exposeInMainWorld\(", testo):
        livello, j = 0, m.end() - 1
        for j in range(m.end() - 1, min(len(testo), m.end() + 20000)):
            livello += {"(": 1, ")": -1}.get(testo[j], 0)
            if livello == 0:
                break
        zone.append((m.start(), j))
    return zone


def usa_electron(ctx: ProjectContext) -> bool:
    try:
        pkg = json.loads((ctx.root / "package.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    tutte = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})} if isinstance(pkg, dict) else {}
    return "electron" in tutte


def _avviso(rel: str, testo: str, regola: str, msg: str, pos: int, sev: Severity, cwe=None) -> Finding:
    return Finding(tool="electron", rule_id=f"electron-{regola}", message=msg, severity=sev, category=Category.SECURITY,
                   path=rel, line=_riga(testo, pos), cwe=list(cwe or ["CWE-1188"]))


def _impostazioni(rel: str, testo: str) -> list[Finding]:
    out = []
    esterno = bool(_ESTERNO.search(testo))
    for schema, regola, msg, sev in _IMPOSTAZIONI:
        for m in schema.finditer(testo):
            grave = esterno and sev is Severity.MEDIUM
            out.append(_avviso(rel, testo, regola, msg + (M_("; la finestra carica anche un sito esterno") if grave else ""),
                               m.start(), Severity.HIGH if grave else sev))
    return out


def _open_external(rel: str, testo: str) -> list[Finding]:
    out = []
    for m in _OPEN_EXTERNAL.finditer(testo):
        arg = m.group("arg").strip()
        if not arg or re.match(r"[`'\"]https?://", arg):
            continue  # lo schema e' scritto nel codice: resta https anche con un pezzo variabile dopo
        prima = testo[max(0, m.start() - 400):m.start()].splitlines()[-4:]
        if _CONTROLLO_URL.search("\n".join(prima) + testo[m.start():m.end()]):
            continue
        out.append(_avviso(rel, testo, "open-external", M_("shell.openExternal con un indirizzo non controllato: "
                           "apre anche file://, smb:// o protocolli che avviano programmi; controllare che sia https:// "
                           "prima"), m.start(), Severity.MEDIUM, ["CWE-939"]))
    return out


def _certificati_e_preload(rel: str, testo: str) -> list[Finding]:
    out = []
    for m in _CERTIFICATI.finditer(testo):
        out.append(_avviso(rel, testo, "certificati", M_("errori dei certificati ignorati: chi sta in mezzo alla rete "
                           "legge e cambia il traffico"), m.start(), Severity.HIGH, ["CWE-295"]))
    for m in _PRELOAD_TUTTO.finditer(testo):
        out.append(_avviso(rel, testo, "preload-ipc", M_("il preload passa al renderer tutto ipcRenderer: la pagina "
                           "manda qualsiasi messaggio al processo principale"), m.start(), Severity.MEDIUM, ["CWE-749"]))
    esposti = _zone_esposte(testo)
    for m in _PRELOAD_CANALE.finditer(testo):
        if not any(a <= m.start() < b for a, b in esposti):
            continue  # una funzione d'aiuto del preload, usata con canali scritti nel codice
        out.append(_avviso(rel, testo, "preload-ipc", M_("il preload inoltra un canale IPC scelto dalla pagina: meglio "
                           "una funzione per ogni canale permesso"), m.start(), Severity.MEDIUM, ["CWE-749"]))
    for m in _HTTP_REMOTO.finditer(testo):
        out.append(_avviso(rel, testo, "http", M_("loadURL su http:// verso un altro computer: la pagina arriva senza "
                           "cifratura e si puo' cambiare"), m.start(), Severity.MEDIUM, ["CWE-319"]))
    return out


def _switch_e_avvisi(rel: str, testo: str, codice: str) -> list[Finding]:
    out = []
    for m in _SWITCH.finditer(codice):
        out.append(_avviso(rel, testo, "switch", M_("appendSwitch('{opzione}'): un'opzione di Chromium che toglie una "
                           "protezione a tutte le finestre dell'app (o la lascia comandare da fuori)",
                           opzione=m.group("s")), m.start(), Severity.MEDIUM, ["CWE-693"]))
    for m in _AVVISI.finditer(codice):
        out.append(_avviso(rel, testo, "avvisi-spenti", M_("ELECTRON_DISABLE_SECURITY_WARNINGS: gli avvisi di sicurezza "
                           "di Electron nella console non si vedono piu', anche quelli che indicano un errore vero"),
                           m.start(), Severity.LOW, ["CWE-778"]))
    return out


def _protocolli_e_script(rel: str, testo: str, codice: str) -> list[Finding]:
    out = []
    for m in _PROTOCOLLO.finditer(codice):
        args, fine = argomenti(codice, m.end() - 1)
        corpo = codice[m.end():fine]
        if len(args) >= 2 and _DA_URL.search(corpo) and _A_FILE.search(corpo) and not _CONTENUTO.search(corpo):
            out.append(_avviso(rel, testo, "protocollo", M_("il gestore del protocollo trasforma l'indirizzo richiesto "
                               "in un file senza controllare che resti nella cartella dell'app: una pagina chiede ../../ "
                               "e legge qualsiasi file del computer"), m.start(), Severity.MEDIUM, ["CWE-22"]))
    for m in _ESEGUI.finditer(codice):
        args, _ = argomenti(codice, m.end() - 1)
        if args and _costruito(args[0]):
            out.append(_avviso(rel, testo, "esegui-script", M_("{metodo} con un testo costruito: se dentro finisce "
                               "un dato esterno (un titolo, un messaggio, un indirizzo) la pagina esegue codice scelto "
                               "da altri. Passare i dati con JSON.stringify o con IPC", metodo=m.group("m")),
                               m.start(), Severity.LOW, ["CWE-94"]))
    for m in _PREDEFINITO.finditer(codice):
        out.append(_avviso(rel, testo, "protocollo-predefinito", M_("setAsDefaultProtocolClient: qualsiasi sito o "
                           "documento puo' aprire l'app con un indirizzo scelto da lui (arriva in open-url o negli "
                           "argomenti di second-instance): va controllato prima di usarlo"), m.start(), Severity.INFO,
                           ["CWE-939"]))
    return out


def analizza(rel: str, testo: str) -> list[Finding]:
    out = _impostazioni(rel, testo) + _open_external(rel, testo) + _certificati_e_preload(rel, testo)
    codice = js_senza_commenti(testo)
    return out + _switch_e_avvisi(rel, testo, codice) + _protocolli_e_script(rel, testo, codice)


def _costruito(arg: str) -> bool:
    """Un testo costruito li' (template con ${} o concatenazione con +) che non passa i dati con JSON.stringify. Una
    variabile o una funzione da sole non bastano: non si sa cosa contengono."""
    a = arg.strip()
    if stringa_js(a) is not None or re.fullmatch(r"[A-Z_][A-Z0-9_]*", a):
        return False
    if "JSON.stringify" in a and not re.search(r"\$\{(?!\s*JSON\.stringify)", a):
        return False
    return bool(re.search(r"\$\{", a) or re.search(r"""['"`]\s*\+|\+\s*['"`]""", a))


# ------------------------------------------------------------------ controlli su tutto il progetto
_FINESTRA = re.compile(r"\bnew\s+(?:BrowserWindow|BaseWindow|WebContentsView|BrowserView)\s*\(")
_APRI_SEMPRE = re.compile(r"setWindowOpenHandler\s*\(\s*(?:\(\s*[\w{}\s,]*\)|\w+)\s*=>\s*\(?\s*\{\s*action\s*:\s*['\"`]allow")
_CSP_META = re.compile(r"<meta[^>]+http-equiv\s*=\s*['\"]?Content-Security-Policy", re.IGNORECASE)
_CSP_CODICE = re.compile(r"Content-Security-Policy", re.IGNORECASE)
_CARICA = re.compile(r"\.\s*load(?:File|URL)\s*\(\s*(?P<a>[^)]{0,300})\)")
_HTML_NOME = re.compile(r"([\w.-]+\.html?)\b")
_FUSE_CHIAVI = {  # nome in electron-builder, nome in @electron/fuses, valore sicuro
    "runAsNode": ("RunAsNode", False), "enableNodeOptionsEnvironmentVariable": ("EnableNodeOptionsEnvironmentVariable", False),
    "enableNodeCliInspectArguments": ("EnableNodeCliInspectArguments", False),
    "enableEmbeddedAsarIntegrityValidation": ("EnableEmbeddedAsarIntegrityValidation", True),
    "onlyLoadAppFromAsar": ("OnlyLoadAppFromAsar", True),
}
_BUILDER_FILE = re.compile(r"(?:^|/)(?:electron-builder\.(?:ya?ml|json5?|toml|[cm]?[jt]s)|forge\.config\.[cm]?[jt]s)$")


def _pkg(ctx: ProjectContext) -> dict:
    try:
        dati = json.loads((ctx.root / "package.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return dati if isinstance(dati, dict) else {}


def _costruito_da_pkg(pkg: dict) -> bool:
    tutte = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})}
    return bool(pkg.get("build")) or any(k in tutte for k in ("electron-builder", "@electron-forge/cli",
                                                               "electron-packager", "@electron/packager"))


def _fonti_fuse(testi: dict[str, str], ctx: ProjectContext, pkg: dict) -> dict[str, str]:
    """I file in cui si possono impostare le fuse: chiamate a flipFuses o al plugin di Forge, configurazione di
    electron-builder (anche electronFuses in package.json) e gli script dei suoi ganci."""
    # le fuse si impostano con flipFuses, con il plugin di Forge o nella configurazione di electron-builder: un file
    # che nomina soltanto FuseV1Options (per esempio per leggerle da un altro programma) non conta
    fonti = {r: t for r, t in testi.items() if re.search(r"\bflipFuses\s*\(|\baddElectronFuses\s*\(|\bFusesPlugin\b", t)}
    for rel in ctx.files:
        if _BUILDER_FILE.search(rel) and rel not in fonti:
            fonti[rel] = leggi(ctx.root / rel)
    build: dict = pkg["build"] if isinstance(pkg.get("build"), dict) else {}
    if isinstance(build.get("electronFuses"), dict):
        fonti["package.json"] = json.dumps(build, indent=1)
    for gancio in ("afterPack", "afterSign", "beforePack", "afterAllArtifactBuild"):
        script = build.get(gancio)
        if isinstance(script, str) and not script.startswith(("http", "/")) and ".." not in script:
            rel = script.removeprefix("./").replace("\\", "/")
            fonti.setdefault(rel, leggi(ctx.root / rel))  # anche in build/, che TCV non elenca tra i file
    return fonti


def _leggi_fuse(testo: str, valori: dict[str, bool]) -> None:
    for chiave, (nome_v1, _) in _FUSE_CHIAVI.items():
        m = re.search(rf"(?:\b{chiave}|FuseV1Options\.{nome_v1}\]?)['\"]?\s*[:=]\s*(true|false)\b", testo)
        if m:
            valori[chiave] = m.group(1) == "true"
        elif re.search(rf"\b{nome_v1}\b", testo):
            valori.setdefault(chiave, _FUSE_CHIAVI[chiave][1])  # impostata in un modo che non si legge: si crede


def _fuse(testi: dict[str, str], ctx: ProjectContext) -> tuple[bool, dict[str, bool], str | None]:
    """(il programma si costruisce per la distribuzione, fuse impostate -> valore, file con le fuse)."""
    pkg = _pkg(ctx)
    costruito = _costruito_da_pkg(pkg)
    valori: dict[str, bool] = {}
    dove = None
    for rel, testo in _fonti_fuse(testi, ctx, pkg).items():
        if ctx.is_test_path(rel) or ctx.is_example_path(rel):
            continue
        if not testo or not re.search(r"electronFuses|FuseV1Options|flipFuses|\bRunAsNode\b", testo):
            continue
        costruito = True
        dove = dove or rel
        _leggi_fuse(testo, valori)
    return costruito, valori, dove


def _avviso_progetto(regola: str, msg: str, rel: str, riga: int, sev: Severity, cwe: str) -> Finding:
    return Finding(tool="electron", rule_id=f"electron-{regola}", message=msg, severity=sev,
                   category=Category.SECURITY, path=rel, line=riga, cwe=[cwe])


def _navigazione(tutto: str, esterno: bool, rel0: str, riga0: int) -> list[Finding]:
    mancano = [n for n, schema in (("will-navigate", r"['\"`]will-navigate['\"`]"),
                                    ("setWindowOpenHandler", r"setWindowOpenHandler\s*\(")) if not re.search(schema, tutto)]
    sempre = _APRI_SEMPRE.search(tutto)
    if not (mancano or sempre):
        return []
    if len(mancano) == 2:
        manca = M_("manca {primo} e {secondo}", primo=mancano[0], secondo=mancano[1])
    else:
        manca = M_("manca {nome}", nome=mancano[0]) if mancano else ""
    cosa = manca + ("; " if mancano and sempre else "") + \
        (M_("setWindowOpenHandler permette sempre nuove finestre") if sempre else "")
    return [_avviso_progetto("navigazione", M_("le finestre non limitano dove si puo' andare ({cosa}): un link o un "
                             "redirect porta la finestra, con il suo preload, su un sito qualsiasi", cosa=cosa),
                             rel0, riga0, Severity.MEDIUM if esterno else Severity.LOW, "CWE-1021")]


def _permessi(tutto: str, esterno: bool, rel0: str, riga0: int) -> list[Finding]:
    if re.search(r"setPermissionRequestHandler\s*\(", tutto):
        return []
    return [_avviso_progetto("permessi", M_("nessun setPermissionRequestHandler: Electron concede da solo a ogni "
                             "pagina fotocamera, microfono, posizione, notifiche e lettura degli appunti")
                             + (M_("; e una finestra carica un sito esterno") if esterno else ""),
                             rel0, riga0, Severity.MEDIUM if esterno else Severity.LOW, "CWE-276")]


def _webview_controllo(testi: dict[str, str], tutto: str) -> list[Finding]:
    if not re.search(r"\bwebviewTag\s*:\s*true\b", tutto) or re.search(r"['\"`]will-attach-webview['\"`]", tutto):
        return []
    for rel_w, t_w in testi.items():
        m = re.search(r"\bwebviewTag\s*:\s*true\b", t_w)
        if m:
            return [_avviso_progetto("webview-controllo", M_("webviewTag attivo senza un gestore will-attach-webview: "
                                     "una pagina puo' creare una webview con le impostazioni che vuole (anche "
                                     "nodeIntegration) e con l'indirizzo che vuole"), rel_w, _riga(t_w, m.start()),
                                     Severity.MEDIUM, "CWE-1188")]
    return []


def _avviso_fuse(testi: dict[str, str], ctx: ProjectContext) -> list[Finding]:
    costruito, valori, dove = _fuse(testi, ctx)
    if not costruito:
        return []
    cattive = [c for c, (_, sicuro) in _FUSE_CHIAVI.items() if c in valori and valori[c] != sicuro]
    assenti = [c for c in _FUSE_CHIAVI if c not in valori]
    if cattive or (dove and assenti):
        return [_avviso_progetto(
            "fuse", M_("fuse di Electron non sicure: {fuse}{nota}. Con RunAsNode o NODE_OPTIONS chiunque puo' usare "
                       "il programma firmato per eseguire altro codice; senza il controllo dell'asar si cambia il "
                       "codice dell'app senza toccare la firma", fuse=", ".join(cattive + assenti),
                       nota=M_(" (non impostate: restano come di serie)") if assenti and not cattive else ""),
            dove or "package.json", 1,
            Severity.MEDIUM if set(cattive) & {"runAsNode", "enableNodeOptionsEnvironmentVariable",
                                               "enableNodeCliInspectArguments"} else Severity.LOW, "CWE-693")]
    if not dove:
        return [_avviso_progetto(
            "fuse", M_("il programma si costruisce per la distribuzione senza impostare le fuse di Electron: "
                       "RunAsNode e NODE_OPTIONS restano attivi (chiunque usa il programma firmato per eseguire altro "
                       "codice) e l'asar non viene controllato. Impostare electronFuses in electron-builder o "
                       "@electron/fuses"),
            "package.json", 1, Severity.LOW, "CWE-693")]
    return []


def analizza_progetto(ctx: ProjectContext, testi: dict[str, str]) -> list[Finding]:
    """I controlli che dipendono da tutto il codice dell'app (testi: i file JavaScript/TypeScript letti)."""
    finestre = [(rel, m.start(), t) for rel, t in testi.items() if not ctx.is_test_path(rel)
                for m in _FINESTRA.finditer(t)]
    if not finestre:
        return []
    tutto = "\n".join(js_senza_commenti(t) for rel, t in testi.items() if not ctx.is_test_path(rel))
    esterno = bool(_ESTERNO.search(tutto))
    rel0, pos0, t0 = finestre[0]
    riga0 = _riga(t0, pos0)
    navigazione = _navigazione(tutto, esterno, rel0, riga0)
    return (navigazione + _permessi(tutto, esterno, rel0, riga0) + _webview_controllo(testi, tutto)
            + _csp(ctx, testi, tutto) + _avviso_fuse(testi, ctx)
            + (locali.ipc_senza_mittente(ctx, testi) if navigazione or esterno else []))


# ------------------------------------------------------------------ aggiornamento automatico
_VERSIONI_VECCHIE = re.compile(r"\ballowDowngrade\s*=\s*true\b")
# nella configurazione di electron-builder o nel codice: la firma del programma scaricato non si guarda, o il programma
# si scarica da un indirizzo http
_SENZA_FIRMA = re.compile(r"\bverifyUpdateCodeSignature['\"]?\s*[:=]\s*(?:false\b|(?:async\s*)?\([^()]*\)\s*=>\s*(?:Promise\s*\.\s*resolve"
                          r"\(\s*null\s*\)|null\b))")
_DA_HTTP = re.compile(r"\b(?:setFeedURL\s*\(\s*(?:\{[^{}]*\burl\s*:\s*)?|autoUpdater\b[^;\n]*\burl\s*:\s*)[`'\"]http://(?!127\.0\.0\.1|localhost)")
_PUBBLICA_HTTP = re.compile(r"\bpublish['\"]?\s*:[^{}\[\]]*[\[{\n][^}\]]{0,300}?\burl['\"]?\s*:\s*['\"]?http://(?!127\.0\.0\.1|localhost)")


def _aggiornamento(rel: str, testo: str) -> list[Finding]:
    """`testo`: codice senza commenti, o la configurazione di electron-builder."""
    out = [_avviso(rel, testo, "aggiornamento-indietro", M_("allowDowngrade = true: l'aggiornamento automatico installa anche "
                   "una versione piu' vecchia. Chi riesce a pubblicare (o a rimettere in giro) una versione vecchia con un "
                   "difetto noto la fa installare a tutti. Accenderlo solo per il tempo che serve a tornare indietro"),
                   m.start(), Severity.LOW, ["CWE-1328"]) for m in _VERSIONI_VECCHIE.finditer(testo)]
    out += [_avviso(rel, testo, "aggiornamento-senza-firma", M_("verifyUpdateCodeSignature spento: l'aggiornamento si installa "
                    "senza guardare chi ha firmato il programma scaricato. Chi arriva al sito degli aggiornamenti installa "
                    "quello che vuole su tutti i computer. Togliere l'opzione e firmare le versioni"), m.start(),
                    Severity.MEDIUM, ["CWE-347", "CWE-494"]) for m in _SENZA_FIRMA.finditer(testo)]
    out += [_avviso(rel, testo, "aggiornamento-senza-firma", M_("gli aggiornamenti si scaricano da un indirizzo http://, senza "
                    "cifratura: chi sta in mezzo alla rete cambia la versione annunciata e il file scaricato. Usare https://"),
                    m.start(), Severity.MEDIUM, ["CWE-319", "CWE-494"])
            for schema in (_DA_HTTP, _PUBBLICA_HTTP) for m in schema.finditer(testo)]
    return out


def _aggiornamenti(ctx: ProjectContext, testi: dict[str, str]) -> list[Finding]:
    out: list[Finding] = []
    for rel in ctx.scan_files:
        if ctx.is_test_path(rel) or ctx.is_example_path(rel):
            continue
        if rel in testi:
            out += _aggiornamento(rel, js_senza_commenti(testi[rel]))
        elif rel == "package.json" or _BUILDER_FILE.search(rel):
            out += _aggiornamento(rel, leggi(ctx.root / rel) or "")
    return out


_USCITA = {"dist", "out", "build", "..", ".", "app", "renderer-dist", "__dirname"}
_RADICI_PAGINE = {"src", "renderer", "app", "ui", "public", "static", "web", "pages", "electron", "frontend"}


def _pezzi_caricati(arg: str) -> list[str]:
    """I pezzi scritti nel codice del percorso passato a loadFile/loadURL, senza le cartelle della build."""
    pezzi = []
    for testo in re.findall(r"""['"`]([^'"`$]*)['"`]""", arg):
        pezzi += [p for p in re.split(r"[/\\]+", testo.split("?")[0].split("#")[0]) if p and p.lower() not in _USCITA
                  and ":" not in p]
    return [p.lower() for p in pezzi] if pezzi and pezzi[-1].lower().endswith((".html", ".htm")) else []


def _pagina_caricata(rel: str, pezzi: list[str]) -> bool:
    """Il file HTML e' quello caricato: con le cartelle scritte nel codice, nell'ordine; con il solo nome del file,
    solo nella radice o in una cartella tipica delle pagine (src/, renderer/...)."""
    if not pezzi:
        return False
    parti = [p.lower() for p in PurePosixPath(rel).parts]
    if parti[-1] != pezzi[-1]:
        return False
    if len(pezzi) == 1:
        return len(parti) == 1 or (len(parti) == 2 and parti[0] in _RADICI_PAGINE)
    it = iter(parti[:-1])
    return all(any(c == p for c in it) for p in pezzi[:-1])


def _pagine_senza_csp(ctx: ProjectContext, tutto: str) -> list[str]:
    """Le pagine HTML caricate dall'app, con uno script, senza Content-Security-Policy nel file."""
    percorsi = [_pezzi_caricati(m.group("a")) for m in _CARICA.finditer(tutto)]
    pagine = [r for r in ctx.files if r.lower().endswith((".html", ".htm")) and not ctx.is_test_path(r)
              and not ctx.is_example_path(r) and any(_pagina_caricata(r, p) for p in percorsi + [["index.html"]])]
    senza = []
    for rel in pagine:
        testo = leggi(ctx.root / rel)
        if testo and not _CSP_META.search(testo) and re.search(r"<script\b", testo, re.IGNORECASE):
            senza.append(rel)
    return senza


def _csp(ctx: ProjectContext, testi: dict[str, str], tutto: str) -> list[Finding]:
    """Le pagine HTML dell'app senza Content-Security-Policy (ne' nel file ne' nelle intestazioni impostate dal codice)."""
    if _CSP_CODICE.search(tutto):
        return []
    senza = _pagine_senza_csp(ctx, tutto)
    if not senza:
        return []
    altre = M_(" (e altre {n}: {pagine}{segue})", n=len(senza) - 1, pagine=", ".join(senza[1:4]),
               segue=" ..." if len(senza) > 4 else "") if senza[1:] else ""
    return [Finding(tool="electron", rule_id="electron-csp", severity=Severity.LOW, category=Category.SECURITY,
                    path=senza[0], line=1, cwe=["CWE-1021"],
                    message=M_("la pagina dell'app non ha una Content-Security-Policy{altre}: se un testo mostrato "
                               "senza protezione contiene uno script, la pagina lo esegue (e carica script da qualsiasi "
                               "sito)", altre=altre))]


class Electron(Tool):
    name = "electron"
    description = (N_("Interno: app Electron, nodeIntegration, contextIsolation, webSecurity, openExternal, preload, "
                   "certificati, navigazione, permessi, CSP, protocolli, fuse, aggiornamento automatico, chi manda i "
                   "messaggi IPC"))
    builtin = True
    cacheable = True

    def applicable(self, ctx: ProjectContext):
        return usa_electron(ctx), tr("il progetto non usa Electron (package.json)")

    def relevant(self, ctx: ProjectContext) -> bool:
        return ctx.touches([f for f in ctx.files if f.lower().endswith(_JS)])

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        out: list[Finding] = []
        testi: dict[str, str] = {}
        for rel in ctx.files:
            if not rel.lower().endswith(_JS) or rel.lower().endswith((".min.js", ".d.ts")):
                continue
            testo = leggi(ctx.root / rel)
            if testo and re.search(r"electron|BrowserWindow|ipcRenderer|webPreferences|webContents", testo):
                testi[rel] = testo
        for rel, testo in testi.items():
            if ctx.changed is None or rel in ctx.changed:
                out += analizza(rel, testo)
        out += analizza_progetto(ctx, testi) + _aggiornamenti(ctx, testi)
        for rel in ctx.scan_files:
            if rel.lower().endswith((".html", ".htm", ".jsx", ".tsx", ".vue")) and not ctx.is_test_path(rel):
                testo = leggi(ctx.root / rel)
                for m in re.finditer(r"<webview\b[^>]*\ballowpopups\b", testo or "", re.IGNORECASE):
                    out.append(Finding(tool="electron", rule_id="electron-webview-popup", severity=Severity.LOW,
                                       category=Category.SECURITY, path=rel, line=_riga(testo, m.start()),
                                       cwe=["CWE-1021"], message=M_("webview con allowpopups: la pagina dentro "
                                       "puo' aprire nuove finestre di Electron")))
        return out, tr_n(N_("un file con Electron"), N_("{n} file con Electron"), n=len(testi))
