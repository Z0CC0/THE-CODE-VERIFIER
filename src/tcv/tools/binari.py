"""Strumento interno `binari`: i programmi compilati nel progetto (.exe, .dll, .so, .dylib, .node...,
e i file senza estensione che dai primi byte sono programmi).

Legge le intestazioni con `tcv.binari` (niente si esegue) e segnala:
- binario-protezioni: ASLR o DEP/NX spenti, PIE spento in un eseguibile Mach-O (medium); CFG, RELRO o PIE
  mancanti (low/info); CFG non si chiede agli assembly .NET con solo codice intermedio, dove non si applica;
- binario-non-firmato: un .exe o un eseguibile Mach-O senza firma digitale (non si puo' verificare chi
  l'ha fatto); firmato solo ad-hoc su macOS (info);
- binario-percorso-scrivibile: un Mach-O che cerca librerie (LC_RPATH, LC_LOAD_DYLIB) in cartelle che
  altri possono scrivere o in percorsi relativi (dylib hijacking);
- binario-iniezione / binario-tasti / binario-scarica-esegue: funzioni di sistema importate
  che insieme permettono di scrivere in altri processi, leggere i tasti di tutto il sistema,
  scaricare ed eseguire programmi (da verificare che servano davvero);
- binario-impacchettato: file compresso o offuscato (UPX, Themida, VMProtect...): il contenuto
  non si puo' controllare;
- binario-segreto: token, chiavi private, password negli indirizzi dentro il file;
- binario-nel-repository: un programma compilato salvato in git (non si vede da che sorgente viene).

Le capacita' lette dalle importazioni sono indizi: un programma puo' cercare le funzioni a
runtime (GetProcAddress) e non importarle. Per leggere il codice macchina c'e' lo strumento `capa`.
"""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath

from tcv.binari import Binario, formato, leggi, testi
from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import run, which
from tcv.tools.base import Tool
from tcv.lingua import M_, N_, tr, tr_n, unisci

ESTENSIONI = (".exe", ".dll", ".sys", ".ocx", ".cpl", ".scr", ".so", ".node", ".pyd", ".dylib")
MAX_SENZA_ESTENSIONE = 2000  # file senza estensione di cui si guardano i primi byte
MAX_BYTES = 300_000_000
MAX_FILE = 200

_INIEZIONE_A = {"VirtualAllocEx", "WriteProcessMemory"}
_INIEZIONE_B = {"CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "RtlCreateUserThread",
                "QueueUserAPC", "NtQueueApcThread", "SetThreadContext"}
_GANCI = {"SetWindowsHookExA", "SetWindowsHookExW"}
_TASTI = {"GetAsyncKeyState", "GetKeyState", "GetKeyboardState"}
_SCARICA = {"URLDownloadToFileA", "URLDownloadToFileW", "URLDownloadToCacheFileA", "URLDownloadToCacheFileW"}
_RETE = {"InternetOpenUrlA", "InternetOpenUrlW", "InternetReadFile", "WinHttpReadData", "HttpOpenRequestA",
         "HttpOpenRequestW", "WinHttpOpenRequest", *_SCARICA}
_ESEGUE = {"WinExec", "ShellExecuteA", "ShellExecuteW", "ShellExecuteExA", "ShellExecuteExW", "CreateProcessA",
           "CreateProcessW"}
# macOS: scrivere nella memoria di un altro processo e avviarvi un thread
_MAC_PORTA = {"task_for_pid"}
_MAC_SCRIVE = {"mach_vm_write", "vm_write"}
_MAC_THREAD = {"thread_create_running", "thread_create"}
# Cartelle dove chiunque scrive (gravi) o dove scrive l'utente senza essere amministratore (Homebrew).
_SCRIVIBILI_TUTTI = ("/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/users/shared/")  # tcv: ignore[B108] cartelle da riconoscere, non usate
_SCRIVIBILI_UTENTE = ("/usr/local/", "/opt/homebrew/")
_IMPACCHETTATI = {"upx0": "UPX", "upx1": "UPX", ".aspack": "ASPack", ".adata": "ASPack", ".themida": "Themida",
                  ".winlice": "Themida", ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".enigma1": "Enigma",
                  ".mpress1": "MPRESS", ".petite": "Petite", ".nsp0": "NsPack", ".packed": "?"}


def _f(rel: str, regola: str, msg: str, sev: Severity, cat: Category = Category.SECURITY, cwe=None) -> Finding:
    return Finding(tool="binari", rule_id=regola, message=msg, severity=sev, category=cat, path=rel,
                   cwe=list(cwe or []))


def _percorso_scrivibile(percorso: str) -> str | None:
    """"tutti", "utente" o None: chi puo' mettere una libreria in quel percorso (Mach-O)."""
    if percorso.startswith("@") or not percorso:
        return None  # @executable_path, @loader_path, @rpath: dentro il pacchetto dell'app
    if not percorso.startswith("/"):
        return "tutti"  # relativo: si cerca dalla cartella in cui il programma viene avviato
    basso = percorso.lower().rstrip("/") + "/"
    if basso.startswith(_SCRIVIBILI_TUTTI):
        return "tutti"
    if basso.startswith(_SCRIVIBILI_UTENTE):
        return "utente"
    return None


def analizza(rel: str, dati: bytes, dentro: str = "") -> list[Finding]:
    """I risultati di un programma; `dentro` dice dove sta se e' dentro un archivio (es. "Payload/App.app/App")."""
    b = leggi(dati)
    if not b.formato:
        return []
    chi = _chi(b, dentro)
    out: list[Finding] = []
    for regola in (_protezioni, _amministratore, _non_firmato, _percorsi_scrivibili, _capacita, _impacchettato,
                   _segreti):
        out += regola(rel, b, chi, dati)
    return out


def _chi(b: Binario, dentro: str) -> str:
    """Come si nomina il file nei messaggi: "programma PE a 64 bit (.NET) (Payload/App.app/App)"."""
    nome_formato = "Mach-O" if b.formato == "macho" else b.formato.upper()
    chi = (M_("libreria {formato} a {bit} bit", formato=nome_formato, bit=b.bit) if b.tipo == "libreria"
           else M_("programma {formato} a {bit} bit", formato=nome_formato, bit=b.bit))
    return chi + (" (.NET)" if b.dotnet else "") + (f" ({dentro})" if dentro else "")


def _protezioni(rel: str, b: Binario, chi: str, dati: bytes) -> list[Finding]:
    # CFG protegge le chiamate indirette del codice macchina: un assembly .NET con solo codice intermedio non ne ha
    # (lo compila il runtime, e il compilatore C# non chiede CFG), quindi li' non si applica.
    spente = [n for n, attiva in b.protezioni.items() if not attiva and not (n == "CFG" and b.solo_il)]
    if not spente:
        return []
    gravi = [n for n in spente if n in ("ASLR", "DEP", "NX") or (n == "PIE" and b.formato == "macho")]
    sev = Severity.MEDIUM if gravi else (Severity.LOW if b.formato == "elf" else Severity.INFO)
    elenco = unisci(", ", spente)
    msg = (M_("{chi}: protezioni spente: {elenco} (gli attacchi alla memoria diventano piu' facili: si attivano con "
              "le opzioni del compilatore e del linker)", chi=chi, elenco=elenco) if gravi
           else M_("{chi}: protezioni spente: {elenco}", chi=chi, elenco=elenco))
    return [_f(rel, "binario-protezioni", msg, sev, cwe=["CWE-693"])]


def _amministratore(rel: str, b: Binario, chi: str, dati: bytes) -> list[Finding]:
    if b.formato != "pe" or not re.search(rb"requestedExecutionLevel\s+level=[\"']requireAdministrator", dati):
        return []
    return [_f(rel, "binario-amministratore", M_("{chi} chiede sempre i permessi di amministratore (manifest "
                                                 "requireAdministrator): ogni suo difetto vale per tutto il computer; "
                                                 "chiederli solo quando servono", chi=chi),
               Severity.INFO, cwe=["CWE-250"])]


def _non_firmato(rel: str, b: Binario, chi: str, dati: bytes) -> list[Finding]:
    if b.tipo != "eseguibile":
        return []
    if b.formato == "pe" and not b.firmato:
        return [_f(rel, "binario-non-firmato", M_("{chi} senza firma digitale: chi lo scarica non puo' verificare chi "
                                                  "l'ha fatto e Windows lo segnala (SmartScreen)", chi=chi),
                   Severity.LOW, cwe=["CWE-347"])]
    if b.formato != "macho":
        return []
    if not b.firmato:
        return [_f(rel, "binario-non-firmato", M_("{chi} senza firma: sui Mac con Apple Silicon non parte nemmeno, e "
                                                  "chi lo scarica non puo' verificare chi l'ha fatto", chi=chi),
                   Severity.LOW, cwe=["CWE-347"])]
    if b.firma_adhoc:
        return [_f(rel, "binario-non-firmato", M_("{chi} firmato solo ad-hoc (senza certificato di uno "
                                                  "sviluppatore): macOS lo blocca se viene scaricato da internet "
                                                  "(Gatekeeper)", chi=chi),
                   Severity.INFO, cwe=["CWE-347"])]
    return []


def _percorsi_scrivibili(rel: str, b: Binario, chi: str, dati: bytes) -> list[Finding]:
    if b.formato != "macho":
        return []
    scrivibili = [(p, _percorso_scrivibile(p)) for p in [*b.rpath, *b.librerie]]
    scrivibili = [(p, chi_scrive) for p, chi_scrive in scrivibili if chi_scrive]
    if not scrivibili:
        return []
    tutti = [p for p, c in scrivibili if c == "tutti"]
    elenco_p = ", ".join(p for p, _ in scrivibili[:4]) + (" ..." if len(scrivibili) > 4 else "")
    msg = (M_("{chi} cerca librerie in {percorsi}: cartelle che chiunque puo' scrivere, o percorsi relativi alla "
              "cartella da cui parte, quindi un altro programma puo' mettere li' una libreria che verra' caricata al "
              "posto di quella vera (dylib hijacking)", chi=chi, percorsi=elenco_p) if tutti else
           M_("{chi} cerca librerie in {percorsi}: cartelle che l'utente scrive senza essere amministratore "
              "(Homebrew): un programma dell'utente puo' sostituire la libreria. Meglio @rpath dentro l'app",
              chi=chi, percorsi=elenco_p))
    return [_f(rel, "binario-percorso-scrivibile", msg, Severity.MEDIUM if tutti else Severity.LOW, cwe=["CWE-426"])]


def _capacita(rel: str, b: Binario, chi: str, dati: bytes) -> list[Finding]:
    """Le capacita' lette dalle funzioni importate (i programmi .NET non importano le funzioni di sistema)."""
    fn = b.funzioni
    if b.formato == "macho":
        return _capacita_mac(rel, fn, chi)
    if b.dotnet:
        return []
    return _capacita_windows_linux(rel, fn, chi)


def _capacita_mac(rel: str, fn: set[str], chi: str) -> list[Finding]:
    if not (fn & _MAC_PORTA and fn & _MAC_SCRIVE and fn & _MAC_THREAD):
        return []
    usate = ", ".join(sorted(fn & (_MAC_PORTA | _MAC_SCRIVE | _MAC_THREAD)))
    return [_f(rel, "binario-iniezione", M_("{chi}: puo' scrivere nella memoria di altri processi e avviarvi codice "
                                            "({funzioni}): da verificare che serva", chi=chi, funzioni=usate),
               Severity.MEDIUM, cwe=["CWE-506"])]


def _capacita_windows_linux(rel: str, fn: set[str], chi: str) -> list[Finding]:
    out = []
    if (fn & _INIEZIONE_A == _INIEZIONE_A and fn & _INIEZIONE_B) or {"ptrace", "process_vm_writev"} <= fn:
        usate = sorted((fn & (_INIEZIONE_A | _INIEZIONE_B)) or {"ptrace", "process_vm_writev"})
        out.append(_f(rel, "binario-iniezione", M_("{chi}: puo' scrivere nella memoria di altri processi e avviarvi "
                                                   "codice ({funzioni}): da verificare che serva", chi=chi,
                                                   funzioni=", ".join(usate)), Severity.MEDIUM, cwe=["CWE-506"]))
    if fn & _GANCI and fn & _TASTI:
        out.append(_f(rel, "binario-tasti", M_("{chi}: puo' leggere i tasti premuti in tutto il sistema ({funzioni}): "
                                               "scorciatoie globali o registrazione dei tasti", chi=chi,
                                               funzioni=", ".join(sorted(fn & (_GANCI | _TASTI)))),
                      Severity.LOW, cwe=["CWE-506"]))
    if fn & _SCARICA or (fn & _RETE and fn & _ESEGUE):
        out.append(_f(rel, "binario-scarica-esegue", M_("{chi}: puo' scaricare file e avviare programmi ({funzioni}): "
                                                        "un aggiornamento automatico deve controllare firma o "
                                                        "impronta di cio' che scarica", chi=chi,
                                                        funzioni=", ".join(sorted(fn & (_RETE | _ESEGUE)))),
                      Severity.LOW, cwe=["CWE-494"]))
    return out


def _impacchettato(rel: str, b: Binario, chi: str, dati: bytes) -> list[Finding]:
    packer = next((_IMPACCHETTATI[s.nome.lower()] for s in b.sezioni if s.nome.lower() in _IMPACCHETTATI), None)
    densa = next((s for s in b.sezioni if s.eseguibile and s.entropia > 7.2 and s.dimensione > 4096), None)
    if not (packer or densa):
        return []
    come = M_("compresso con {packer}", packer=packer) if packer and packer != "?" else (
        M_("sezione di codice {nome} quasi casuale (entropia {entropia})", nome=densa.nome, entropia=densa.entropia)
        if densa else M_("impacchettato"))
    return [_f(rel, "binario-impacchettato", M_("{chi} {come}: il codice vero compare solo quando parte, quindi non si "
                                                "puo' controllare (ed e' cio' che fanno anche i malware)",
                                                chi=chi, come=come), Severity.LOW, cwe=["CWE-656"])]


def _segreti(rel: str, b: Binario, chi: str, dati: bytes) -> list[Finding]:
    from tcv.tools.secrets import check_line
    out = []
    visti = set()
    for s in testi(dati):
        trovato = check_line(s)
        if trovato and trovato[0] != "generic-secret" and trovato[0] not in visti:
            visti.add(trovato[0])
            out.append(_f(rel, "binario-segreto", M_("{chi}: dentro il file c'e' un {cosa} ({regola}): chiunque abbia "
                                                     "il programma puo' leggerlo", chi=chi, cosa=trovato[1],
                                                     regola=trovato[0]), Severity.HIGH, Category.SECRET,
                          cwe=["CWE-798"]))
    return out


def _candidati(files: list[str]) -> list[str]:
    """I file con l'estensione di un programma, piu' quelli senza estensione (un eseguibile di Linux o di
    macOS di solito non ne ha), che si riconoscono poi dai primi byte."""
    con = [f for f in files if f.lower().endswith(ESTENSIONI)]
    senza = [f for f in files if "." not in PurePosixPath(f).name][:MAX_SENZA_ESTENSIONE]
    return con + senza


def _in_git(ctx: ProjectContext, file: list[str]) -> set[str]:
    git = which("git")
    if not (ctx.is_git_repo and git and file):
        return set()
    res = run([git, "ls-files", "-z", "--", *file], cwd=ctx.root, timeout=60)
    return {p for p in res.stdout.split("\0") if p} if res.returncode == 0 else set()


def _sorgente_accanto(ctx: ProjectContext, rel: str) -> str | None:
    cartella = PurePosixPath(rel).parent
    for nome in ("Cargo.toml", "CMakeLists.txt", "Makefile", "go.mod", "package.json", "build.rs", "meson.build"):
        if (ctx.root / cartella / nome).is_file():
            return nome
    if any(PurePosixPath(f).parent == cartella and f.lower().endswith((".csproj", ".vcxproj", ".sln"))
           for f in ctx.files):
        return M_("il progetto Visual Studio")
    return None


class Binari(Tool):
    name = "binari"
    description = (N_("Interno: programmi compilati nel progetto (Windows, Linux, macOS; .exe, .dll, .so, .dylib e "
                   "senza estensione): protezioni, firma, capacita' pericolose, librerie da cartelle scrivibili, "
                   "impacchettati, segreti dentro, binari salvati in git"))
    builtin = True
    cacheable = True

    def applicable(self, ctx: ProjectContext):
        return bool(_candidati(ctx.files)), tr("nessun programma compilato (.exe, .dll, .so, .dylib...)")

    def relevant(self, ctx: ProjectContext) -> bool:
        return ctx.touches(_candidati(ctx.files))

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        out: list[Finding] = []
        letti, file = 0, list[str]()
        for rel in _candidati(ctx.scan_files):
            if len(file) >= MAX_FILE:
                break
            p = ctx.root / rel
            try:
                if p.stat().st_size > MAX_BYTES:
                    continue
                if not rel.lower().endswith(ESTENSIONI):  # senza estensione: prima i primi byte
                    with p.open("rb") as fh:
                        if not formato(fh.read(8)):
                            continue
                dati = p.read_bytes()
            except OSError:
                continue
            if formato(dati):
                letti += 1
                file.append(rel)
                out += analizza(rel, dati)
        for rel in sorted(_in_git(ctx, file)):
            accanto = _sorgente_accanto(ctx, rel)
            msg = (M_("programma compilato salvato in git: non si vede da quale sorgente e' stato costruito, e ogni "
                      "versione resta per sempre nella storia del repository; il sorgente e' accanto ({accanto}): "
                      "meglio costruirlo nella CI e pubblicarlo come release", accanto=accanto) if accanto else
                   M_("programma compilato salvato in git: non si vede da quale sorgente e' stato costruito, e ogni "
                      "versione resta per sempre nella storia del repository; meglio scaricarlo da una release "
                      "ufficiale controllando l'impronta"))
            out.append(_f(rel, "binario-nel-repository", msg, Severity.LOW, Category.SUPPLY_CHAIN, cwe=["CWE-1357"]))
        return out, tr_n(N_("{n} programma compilato letto"), N_("{n} programmi compilati letti"), n=letti)
