"""Strumento interno `archivi`: gli archivi salvati nel progetto (zip, jar, war, tar.gz...) e le app
Android (.apk) e iOS (.ipa), aperti in memoria con `tcv.archivi` (niente si estrae su disco).

Segnala:
- archivio-percorso-fuori: voci con `../`, percorsi assoluti o collegamenti che escono dalla cartella:
  l'archivio e' costruito per scrivere fuori da dove lo si estrae (zip slip);
- archivio-programma: programmi compilati dentro (PE, ELF, Mach-O, riconosciuti dai primi byte), che chi
  guarda il repository non vede;
- archivio-segreto / archivio-file-sensibile: password, chiavi e token nei file di testo dentro (gli stessi
  modelli di `secrets`), file come .env, id_rsa, .p12 dentro l'archivio;
- APK: il manifest binario (AXML) con `debuggable`, `allowBackup`, `usesCleartextTraffic` e i componenti
  esportati senza permesso; le librerie native lette come i programmi di `binari`;
- IPA: `Info.plist` con `NSAllowsArbitraryLoads` (http in chiaro verso tutti) e le eccezioni per dominio; il
  programma e le librerie dell'app letti con il lettore Mach-O.

Il valore di un segreto non entra mai nel report: solo il tipo, il file dentro l'archivio e la riga.
"""

from __future__ import annotations

import plistlib
import re
from pathlib import Path, PurePosixPath

from tcv import archivi, axml
from tcv.binari import formato
from tcv.config import Config
from tcv.context import LOCKFILES, ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.tools.base import Tool
from tcv.lingua import M_, N_, tr
from tcv.letture import righe as righe_di

MAX_ARCHIVI = 200
MAX_PROGRAMMI_APP = 20       # programmi letti dentro un .apk o un .ipa
MAX_TESTO = 1_000_000
_ESEMPI = 3


def _f(rel: str, regola: str, msg: str, sev: Severity, cat: Category = Category.SECURITY, cwe=None,
       confidenza: str | None = None) -> Finding:
    return Finding(tool="archivi", rule_id=regola, message=msg, severity=sev, category=cat, path=rel,
                   cwe=list(cwe or []), confidence=confidenza)


def _esempi(nomi: list[str]) -> str:
    primi = ", ".join(nomi[:_ESEMPI])
    return M_("{nomi} e altri {n}", nomi=primi, n=len(nomi) - _ESEMPI) if len(nomi) > _ESEMPI else primi


def _testo(nome: str, dati: bytes) -> bool:
    from tcv.tools.secrets import SKIP_EXT
    n = PurePosixPath(nome).name
    return (PurePosixPath(n).suffix.lower() not in SKIP_EXT and n not in LOCKFILES and ".min." not in n
            and len(dati) <= MAX_TESTO and b"\0" not in dati[:4096] and not archivi.e_archivio(n))


def _segreti(rel: str, nome: str, dati: bytes) -> list[Finding]:
    from tcv.tools.secrets import _BARE_VALUES, MAX_LINE, RIGHE_DEL_CORPO, check_line
    n = PurePosixPath(nome).name
    bare = n.startswith(".env") or PurePosixPath(n).suffix.lower() in _BARE_VALUES
    out, visti = [], set()
    righe = righe_di(dati.decode("utf-8", "replace"))
    for riga, linea in enumerate(righe, 1):
        trovato = check_line(linea, bare, "\n".join(righe[riga:riga + RIGHE_DEL_CORPO])) if len(linea) <= MAX_LINE else None
        if trovato and trovato[0] not in visti:
            visti.add(trovato[0])
            regola, cosa, sev = trovato
            out.append(_f(rel, "archivio-segreto", M_("{cosa} nel file {nome} dentro l'archivio (riga {riga}, "
                                                      "{regola}): chi ha l'archivio puo' leggerla. Toglierla e "
                                                      "sostituirla, perche' va considerata gia' nota", cosa=cosa,
                                                      nome=nome, riga=riga, regola=regola),
                          sev, Category.SECRET, ["CWE-798"], "high" if sev is Severity.HIGH else "medium"))
    return out


def analizza(rel: str, dati: bytes) -> tuple[list[Finding], archivi.Lettura]:
    """I risultati di un archivio (rel = il suo percorso nel progetto)."""
    from tcv.tools.secrets import _SENSIBILI

    basso = rel.lower()
    app = "apk" if basso.endswith(".apk") else ("ipa" if basso.endswith(".ipa") else "")
    stato = archivi.Lettura()
    out: list[Finding] = []
    fuori: list[str] = []
    programmi: list[tuple[str, bytes]] = []
    sensibili: list[str] = []
    manifest = plist = None
    for v in archivi.voci(dati, rel, stato):
        if archivi.percorso_fuori(v.nome) or (v.collegamento is not None
                                              and archivi.collegamento_fuori(v.nome, v.collegamento)):
            fuori.append(v.nome + (f" -> {v.collegamento}" if v.collegamento else ""))
        if _SENSIBILI.search(v.nome.rsplit("!", 1)[-1]):
            sensibili.append(v.nome)
        if not v.dati:
            continue
        if formato(v.dati[:8]):
            programmi.append((v.nome, v.dati if app else b""))
        elif app == "apk" and v.nome == "AndroidManifest.xml":
            manifest = v.dati
        elif app == "ipa" and re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", v.nome):
            plist = (v.nome, v.dati)
        elif _testo(v.nome, v.dati):
            out += _segreti(rel, v.nome, v.dati)
    if fuori:
        out.append(_f(rel, "archivio-percorso-fuori",
                      M_("{n} voci dell'archivio, estratte, finirebbero fuori dalla cartella ({esempi}): un archivio "
                         "costruito cosi' scrive o sostituisce file del computer di chi lo apre con un programma che "
                         "non controlla i nomi (zip slip). Se non e' un esempio per i collaudi va tolto",
                         n=len(fuori), esempi=_esempi(fuori)),
                      Severity.HIGH, cwe=["CWE-22"]))
    if sensibili:
        out.append(_f(rel, "archivio-file-sensibile",
                      M_("dentro l'archivio ci sono file che di solito contengono password, chiavi o token "
                         "({esempi}): chi ha l'archivio li legge. Toglierli e cambiare le credenziali",
                         esempi=_esempi(sensibili)),
                      Severity.HIGH, Category.SECRET, ["CWE-538"], "medium"))
    if app == "apk":
        out += _apk(rel, manifest, programmi)
    elif app == "ipa":
        out += _ipa(rel, plist, programmi)
    elif programmi:
        nomi = [n for n, _ in programmi]
        out.append(_f(rel, "archivio-programma",
                      M_("dentro l'archivio ci sono {n} programmi compilati ({esempi}): non si vede da quale sorgente "
                         "vengono e chi controlla il repository non li apre. Meglio costruirli nella CI o scaricarli "
                         "da una release ufficiale controllando l'impronta", n=len(nomi), esempi=_esempi(nomi)),
                      Severity.LOW, Category.SUPPLY_CHAIN, ["CWE-1357"]))
    return out, stato


# ---------------------------------------------------------------------- APK
_ESPORTABILI = ("activity", "activity-alias", "service", "receiver", "provider")


def _lanciatore(el: axml.Elemento) -> bool:
    for filtro in (f for f in el.figli if f.nome == "intent-filter"):
        azioni = {a.attributi.get("name") for a in filtro.figli if a.nome == "action"}
        categorie = {c.attributi.get("name") for c in filtro.figli if c.nome == "category"}
        if "android.intent.action.MAIN" in azioni and categorie & {"android.intent.category.LAUNCHER",
                                                                   "android.intent.category.LEANBACK_LAUNCHER"}:
            return True
    return False


def controlla_manifest(rel: str, radice: axml.Elemento) -> list[Finding]:
    out: list[Finding] = []
    target = next((u.attributi.get("targetSdkVersion") for u in radice.trova("uses-sdk")), None)
    target = target if isinstance(target, int) else None
    app = next(radice.trova("application"), None)
    if app is None:
        return out
    a = app.attributi
    if a.get("debuggable") is True:
        out.append(_f(rel, "apk-debuggable", M_("l'app e' costruita in modalita' debug (android:debuggable=\"true\"): "
                                                "chi ha il telefono collegato a un computer legge i suoi dati ed "
                                                "esegue codice al suo posto. Una versione da distribuire va costruita "
                                                "in release"), Severity.HIGH, cwe=["CWE-489"]))
    if a.get("allowBackup") is True:
        out.append(_f(rel, "apk-backup", M_("android:allowBackup=\"true\": i dati dell'app (anche token e sessioni) "
                                            "finiscono nei backup e si copiano su un altro telefono; se l'app tiene "
                                            "dati riservati metterlo a false o escluderli con fullBackupContent"),
                      Severity.LOW, cwe=["CWE-530"]))
    elif "allowBackup" not in a:
        out.append(_f(rel, "apk-backup", M_("android:allowBackup non e' scritto, quindi vale true: i dati dell'app "
                                            "finiscono nei backup; deciderlo esplicitamente"),
                      Severity.INFO, cwe=["CWE-530"]))
    if a.get("usesCleartextTraffic") is True:
        out.append(_f(rel, "apk-cleartext", M_("android:usesCleartextTraffic=\"true\": l'app puo' collegarsi in http "
                                               "senza cifratura, e chi sta sulla stessa rete (un Wi-Fi pubblico) legge "
                                               "e cambia i dati. Usare https, o permettere http solo ai domini che "
                                               "servono con networkSecurityConfig"),
                      Severity.MEDIUM, cwe=["CWE-319"]))
    elif "usesCleartextTraffic" not in a and "networkSecurityConfig" not in a and target is not None and target < 28:
        out.append(_f(rel, "apk-cleartext", M_("l'app e' fatta per Android {target} (sotto il 28) e non dice nulla "
                                               "sull'http in chiaro, quindi lo permette: scrivere "
                                               "android:usesCleartextTraffic=\"false\"", target=target),
                      Severity.LOW, cwe=["CWE-319"]))
    esposti = []
    for tipo in _ESPORTABILI:
        for el in app.trova(tipo):
            esportato = el.attributi.get("exported")
            filtri = any(f.nome == "intent-filter" for f in el.figli)
            if esportato is None:
                esportato = (target is not None and target < 17) if tipo == "provider" else filtri
            if esportato is not True or _lanciatore(el):
                continue
            if any(el.attributi.get(k) for k in ("permission", "readPermission", "writePermission")):
                continue
            esposti.append(f"{tipo} {el.attributi.get('name') or '?'}")
    if esposti:
        out.append(_f(rel, "apk-componente-esportato",
                      M_("{n} componenti esportati senza permesso ({esempi}): qualunque altra app sul telefono puo' "
                         "avviarli e mandargli dati. Se non servono ad altre app mettere android:exported=\"false\", "
                         "altrimenti proteggerli con android:permission", n=len(esposti), esempi=_esempi(esposti)),
                      Severity.MEDIUM, cwe=["CWE-926"]))
    return out


def _apk(rel: str, manifest: bytes | None, programmi: list[tuple[str, bytes]]) -> list[Finding]:
    from tcv.tools.binari import analizza as analizza_programma
    out: list[Finding] = []
    if manifest:
        try:
            out += controlla_manifest(rel, axml.leggi(manifest))
        except axml.ErroreAxml as exc:
            out.append(_f(rel, "apk-manifest-illeggibile", M_("AndroidManifest.xml dentro l'APK non si legge "
                                                              "({errore}): i controlli del manifest non sono stati "
                                                              "fatti", errore=exc), Severity.INFO, Category.QUALITY))
    # le librerie native ci sono per ogni processore: se ne legge uno solo (arm64 se c'e')
    abi = {PurePosixPath(n).parts[1] for n, _ in programmi if n.startswith("lib/") and len(PurePosixPath(n).parts) > 2}
    scelto = next((a for a in ("arm64-v8a", "armeabi-v7a", "x86_64", "x86") if a in abi), min(abi) if abi else "")
    for nome, dati in [p for p in programmi if not scelto or p[0].startswith(f"lib/{scelto}/")][:MAX_PROGRAMMI_APP]:
        out += analizza_programma(rel, dati, dentro=nome)
    return out


# ---------------------------------------------------------------------- IPA
def controlla_plist(rel: str, nome: str, dati: bytes) -> list[Finding]:
    try:
        info = plistlib.loads(dati)
    except Exception as exc:  # plistlib da' errori di tipi diversi per un file rovinato
        return [_f(rel, "ipa-plist-illeggibile", M_("{nome} dentro l'IPA non si legge ({errore}): i controlli di App "
                                                    "Transport Security non sono stati fatti", nome=nome,
                                                    errore=exc.__class__.__name__), Severity.INFO, Category.QUALITY)]
    ats = info.get("NSAppTransportSecurity") if isinstance(info, dict) else None
    if not isinstance(ats, dict):
        return []
    out = []
    if ats.get("NSAllowsArbitraryLoads") is True:
        out.append(_f(rel, "ipa-ats-spento", M_("App Transport Security spento (NSAllowsArbitraryLoads = true in "
                                                "Info.plist): l'app si collega in http senza cifratura a qualunque "
                                                "sito, e chi sta sulla stessa rete legge e cambia i dati. Toglierlo e "
                                                "mettere eccezioni solo per i domini che servono"),
                      Severity.MEDIUM, cwe=["CWE-319"]))
    elif ats.get("NSAllowsArbitraryLoadsInWebContent") is True:
        out.append(_f(rel, "ipa-ats-spento", M_("NSAllowsArbitraryLoadsInWebContent = true: le pagine web dentro "
                                                "l'app possono caricare contenuti in http senza cifratura"),
                      Severity.LOW, cwe=["CWE-319"]))
    domini = ats.get("NSExceptionDomains")
    insicuri = sorted(d for d, regole in (domini.items() if isinstance(domini, dict) else [])
                      if isinstance(regole, dict) and (regole.get("NSExceptionAllowsInsecureHTTPLoads") is True
                                                       or regole.get("NSTemporaryExceptionAllowsInsecureHTTPLoads") is True))
    if insicuri:
        out.append(_f(rel, "ipa-ats-eccezione", M_("http senza cifratura permesso verso {domini} "
                                                   "(NSExceptionAllowsInsecureHTTPLoads): i dati scambiati con questi "
                                                   "domini si leggono e si cambiano sulla rete",
                                                   domini=_esempi(insicuri)), Severity.LOW, cwe=["CWE-319"]))
    return out


def _ipa(rel: str, plist: tuple[str, bytes] | None, programmi: list[tuple[str, bytes]]) -> list[Finding]:
    from tcv.tools.binari import analizza as analizza_programma
    out = controlla_plist(rel, *plist) if plist else []
    for nome, dati in programmi[:MAX_PROGRAMMI_APP]:
        out += analizza_programma(rel, dati, dentro=nome)
    return out


# --------------------------------------------------------------- strumento
class Archivi(Tool):
    name = "archivi"
    description = (N_("Interno: archivi nel progetto (zip, jar, war, tar.gz) e app .apk/.ipa aperti in memoria: "
                   "percorsi che escono dalla cartella, programmi e segreti dentro, manifest Android, Info.plist"))
    builtin = True
    cacheable = True

    def applicable(self, ctx: ProjectContext):
        return any(archivi.e_archivio(f) for f in ctx.files), tr("nessun archivio (.zip, .jar, .tar.gz, .apk, .ipa...)")

    def relevant(self, ctx: ProjectContext) -> bool:
        return ctx.touches([f for f in ctx.files if archivi.e_archivio(f)])

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        from tcv.tools.secrets import _git_ignored, _in_git
        out: list[Finding] = []
        letti, parziali, rotti, grandi = 0, [], [], 0
        tutti = [f for f in ctx.scan_files if archivi.e_archivio(f)]
        if len(tutti) > MAX_ARCHIVI:  # prima quelli salvati in git: sono quelli che si pubblicano
            in_git = set(_in_git(ctx))
            tutti.sort(key=lambda f: f not in in_git)
        for rel in tutti[:MAX_ARCHIVI]:
            p = ctx.root / rel
            try:
                if p.stat().st_size > archivi.MAX_ARCHIVIO:
                    grandi += 1
                    continue
                dati = p.read_bytes()
            except OSError:
                continue
            letti += 1
            trovati, stato = analizza(rel, dati)
            out += trovati
            if stato.limite:
                parziali.append(f"{rel} ({stato.limite})")
            if stato.errore:
                rotti.append(rel)
        ignorati = _git_ignored(ctx, sorted({f.path for f in out if f.path and f.category is Category.SECRET}))
        for f in out:
            if f.path in ignorati and f.category is Category.SECRET:
                f.original_severity, f.severity = f.severity, Severity.INFO
                f.nota(M_("Gravita' ridotta: l'archivio e' ignorato da Git, quindi non viene pubblicato"))
        parti = [f"{letti} archivi letti in memoria"]
        if parziali:
            parti.append(f"letti solo in parte (limiti): {', '.join(parziali[:3])}")
        if rotti:
            parti.append(f"non leggibili: {', '.join(rotti[:3])}")
        if grandi:
            parti.append(f"{grandi} oltre {archivi.MAX_ARCHIVIO // 2**20} MB, saltati")
        if len(tutti) > MAX_ARCHIVI:
            parti.append(f"altri {len(tutti) - MAX_ARCHIVI} non letti (oltre i primi {MAX_ARCHIVI}, "
                         "prima quelli salvati in git)")
        return out, "; ".join(parti)
