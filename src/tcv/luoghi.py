"""Dove THE CODE VERIFIER tiene i suoi file: strumenti scaricati, progetti seguiti, cache.

La cartella dei dati:
- Windows: %USERPROFILE%\\.the-code-verifier. Fuori da AppData di proposito: un programma lanciato da un'app
  impacchettata (MSIX, come l'app di Claude) scrive le cartelle nuove di AppData in una copia privata del pacchetto,
  che il resto del computer (menu Start, terminale, la finestra) non vede e che sparisce disinstallando l'app; la
  cartella del profilo non e' virtualizzata. Fino alla 1.1.2 era %LOCALAPPDATA%\\THE-CODE-VERIFIER: al primo uso TCV
  sposta da li' (e dalle copie private dei pacchetti) tutto nella cartella nuova, una volta sola (`sposta()`).
- macOS: ~/Library/Application Support/THE-CODE-VERIFIER; Linux: $XDG_DATA_HOME/the-code-verifier.

TCV_HOME sposta tutto in una cartella scelta; le variabili piu' precise (TCV_TOOLS_DIR, TCV_PROGETTI_DIR,
TCV_CACHE_DIR) vincono su TCV_HOME. I percorsi che TCV salva dentro le sue cartelle (strumenti.json, progetti.json)
sono relativi (`relativo()`, `assoluto()`): spostando la cartella non si perde niente.

TCV_TOOLS_READONLY_DIR e' una seconda cartella di strumenti, solo da leggere (`strumenti_in_lettura()`): TCV ci cerca
i programmi dopo quella di lavoro e non ci scrive mai. La usano i collaudi, per lanciare gli strumenti veri della
persona senza poterli toccare.
"""

from __future__ import annotations

import errno
import json
import os
import shutil
import sys
import tempfile
import time
from contextlib import suppress
from pathlib import Path, PurePath, PurePosixPath

from tcv.letture import cifre

NOME_WINDOWS = ".the-code-verifier"
NOME_VECCHIO = "THE-CODE-VERIFIER"          # la cartella in AppData fino alla 1.1.2
SPOSTATA = "SPOSTATA.txt"                   # lasciato nella cartella vecchia: dice dove sono andati i dati
DA_SPOSTARE = ".da-spostare.json"           # nella cartella nuova: pezzi non spostati (in uso), si riprova
UNITA = ("strumenti", "progetti/cloni", "progetti/report")  # i figli di queste si spostano interi, mai mescolati
MANIFESTI = ("strumenti/strumenti.json", "progetti/progetti.json")
BLOCCO_VECCHIO = 30 * 60                    # secondi: un blocco piu' vecchio e' di un TCV fermato a meta'
ATTESA_BLOCCO = 120.0                       # secondi: quanto aspetta un secondo TCV che il primo finisca


def _windows() -> bool:
    return sys.platform.startswith("win")


def _dati_di_sistema() -> Path:
    if _windows():
        return Path.home() / NOME_WINDOWS
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "THE-CODE-VERIFIER"
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "the-code-verifier"


def base() -> Path:
    """La cartella di THE CODE VERIFIER: TCV_HOME se impostata, altrimenti quella del sistema (su Windows, al primo
    uso, ci sposta i dati della cartella vecchia)."""
    if os.environ.get("TCV_HOME"):
        return Path(os.environ["TCV_HOME"]).expanduser()
    nuova = _dati_di_sistema()
    if _windows():
        _sposta_una_volta(nuova)
    return nuova


def strumenti() -> Path:
    if os.environ.get("TCV_TOOLS_DIR"):
        return Path(os.environ["TCV_TOOLS_DIR"]).expanduser()
    return base() / "strumenti"


def strumenti_in_lettura() -> Path | None:
    """La cartella di strumenti solo da leggere (TCV_TOOLS_READONLY_DIR), o None: non impostata o uguale a quella
    di lavoro. Chi scrive (setup, manifesto, npm, ambienti virtuali) usa sempre e solo strumenti()."""
    valore = os.environ.get("TCV_TOOLS_READONLY_DIR")
    if not valore:
        return None
    cartella = Path(valore).expanduser()
    if os.path.normcase(os.path.abspath(cartella)) == os.path.normcase(os.path.abspath(strumenti())):
        return None
    return cartella


def progetti() -> Path:
    if os.environ.get("TCV_PROGETTI_DIR"):
        return Path(os.environ["TCV_PROGETTI_DIR"]).expanduser()
    return base() / "progetti"


def cache() -> Path:
    if os.environ.get("TCV_CACHE_DIR"):
        return Path(os.environ["TCV_CACHE_DIR"]).expanduser()
    if os.environ.get("TCV_HOME") or _windows():
        return base() / "cache"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "THE-CODE-VERIFIER"
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "the-code-verifier"


# ------------------------------------------------------------------ percorsi salvati nei file di TCV
def relativo(percorso, radice: Path) -> str:
    """Il percorso da scrivere in un file che sta in `radice`: relativo (con /) se e' dentro `radice`, altrimenti
    com'e' (la cartella di un progetto, per esempio)."""
    testo = str(percorso)
    try:
        parti, parti_radice = Path(os.path.abspath(testo)).parts, Path(os.path.abspath(str(radice))).parts
    except (OSError, ValueError):
        return testo
    uguali = all(os.path.normcase(a) == os.path.normcase(b) for a, b in zip(parti, parti_radice))
    if len(parti) > len(parti_radice) and uguali:
        return PurePosixPath(*parti[len(parti_radice):]).as_posix()
    return testo


def assoluto(valore, radice: Path, segmento: str | None = None) -> Path:
    """Il percorso letto da un file che sta in `radice`. Relativo: dentro `radice`. Assoluto e sparito: se era
    dentro una cartella vecchia di TCV si ribasa sulla nuova; con `segmento` (il nome di uno strumento, `cloni`) si
    cerca in `radice` dal segmento in poi (la cartella di TCV spostata a mano). Altrimenti resta com'e'."""
    p = Path(str(valore))
    if not p.is_absolute():
        return radice / p
    if p.exists():
        return p
    rel = _dentro_una_vecchia(p)
    if rel is not None:
        return _ribasa(rel)  # anche se non c'e' ancora (un clone da fare): mai piu' nella cartella vecchia
    if segmento:
        parti = p.parts
        for i in range(len(parti) - 1, 0, -1):
            if os.path.normcase(parti[i]) == os.path.normcase(segmento):
                nuovo = radice.joinpath(*parti[i:])
                if nuovo.exists():
                    return nuovo
                break
    return p


def _dentro_una_vecchia(p: Path) -> PurePath | None:
    """La parte di `p` dopo una cartella vecchia di TCV su Windows (%LOCALAPPDATA%\\THE-CODE-VERIFIER, o un
    ...\\Local\\THE-CODE-VERIFIER qualunque, come la copia di un pacchetto: ...\\LocalCache\\Local\\THE-CODE-VERIFIER),
    se `p` ci sta dentro."""
    if not _windows():
        return None
    if os.environ.get("LOCALAPPDATA"):
        rel = relativo(p, Path(os.environ["LOCALAPPDATA"]) / NOME_VECCHIO)
        if not Path(rel).is_absolute():
            return PurePath(rel)
    parti = p.parts
    for i in range(len(parti) - 1, 0, -1):
        if os.path.normcase(parti[i]) == os.path.normcase(NOME_VECCHIO) and \
                os.path.normcase(parti[i - 1]) == os.path.normcase("Local") and i + 1 < len(parti):
            return PurePath(*parti[i + 1:])
    return None


def _ribasa(rel: PurePath) -> Path:
    testa = {"strumenti": strumenti, "progetti": progetti, "cache": cache}.get(rel.parts[0].lower())
    return testa().joinpath(*rel.parts[1:]) if testa else base().joinpath(*rel.parts)


# ------------------------------------------------------------------ lo spostamento dalle cartelle vecchie (Windows)
_controllate: set[str] = set()


def _sposta_una_volta(nuova: Path) -> None:
    """Una volta per processo (e per cartella): lo spostamento, se serve, e il messaggio, una volta sola."""
    chiave = os.path.normcase(str(nuova))
    if chiave in _controllate:
        return
    _controllate.add(chiave)  # prima di spostare: tr() del messaggio rilegge le preferenze da base()
    try:
        messaggio = sposta(nuova)
    except OSError as exc:
        from tcv.lingua import tr
        messaggio = tr("THE CODE VERIFIER: spostamento dei dati in {nuova} non riuscito ({errore}): i file restano "
                       "dove sono, si riprova al prossimo avvio.", nuova=nuova, errore=exc)
    if messaggio:
        print(messaggio, file=sys.stderr)


def cartelle_vecchie() -> list[Path]:
    """Le cartelle dove TCV teneva i dati su Windows fino alla 1.1.2, prima le copie private dei pacchetti
    (%LOCALAPPDATA%\\Packages\\<app>\\LocalCache\\Local\\THE-CODE-VERIFIER) e poi %LOCALAPPDATA%\\THE-CODE-VERIFIER
    (che dentro un pacchetto e' la vista unita delle due)."""
    if not _windows():
        return []
    locale = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    try:
        pacchetti = sorted(os.listdir(locale / "Packages"))
    except OSError:
        pacchetti = []
    candidate = [locale / "Packages" / n / "LocalCache" / "Local" / NOME_VECCHIO for n in pacchetti]
    return [c for c in [*candidate, locale / NOME_VECCHIO] if _cartella(c)]


def contenuto(cartella: Path) -> list[str]:
    """Cosa c'e' ancora in una cartella vecchia (senza SPOSTATA.txt)."""
    try:
        return sorted(n for n in os.listdir(cartella) if n != SPOSTATA)
    except OSError:
        return []


def sposta(nuova: Path) -> str | None:
    """Sposta (non copia: stesso disco, si rinomina) i dati delle cartelle vecchie in `nuova`: prima la piu' completa
    (con progetti.json o strumenti.json), poi dalle altre solo cio' che manca; nella vecchia resta SPOSTATA.txt.
    La prima volta si lavora in una cartella provvisoria rinominata alla fine (chi parte insieme vede la cartella
    intera o niente), sotto un blocco (un secondo TCV aspetta). Un pezzo che non si sposta (file in uso) resta dove
    e': TCV usa comunque la cartella nuova e riprova al prossimo avvio. Restituisce il messaggio da mostrare (solo
    la prima volta) o None."""
    provvisoria = nuova.with_name(nuova.name + ".spostamento")
    marcatore = nuova / DA_SPOSTARE
    if nuova.exists() and not provvisoria.exists() and not marcatore.exists():
        return None  # il caso di ogni giorno: due controlli e via
    vecchie = [c for c in cartelle_vecchie() if contenuto(c) and not _stessa(c, nuova)]
    if not vecchie and not provvisoria.exists():
        with suppress(OSError):
            marcatore.unlink()
        return None
    blocco = nuova.with_name(nuova.name + ".lock")
    if not _prendi(blocco):
        return None  # un altro TCV ha spostato o sta spostando: si usa la cartella nuova
    try:
        primo = not nuova.exists()
        dest = provvisoria if primo else nuova
        errori: list[str] = []
        if not primo and provvisoria.exists():  # uno spostamento interrotto, e intanto e' nata la cartella nuova
            _unisci(provvisoria, nuova, PurePosixPath(), [])
            _togli_se_vuota(provvisoria)
        spostate = []
        for vecchia in sorted(vecchie, key=_completezza, reverse=True):  # a parita', l'ordine di cartelle_vecchie()
            suoi: list[str] = []
            if _unisci(vecchia, dest, PurePosixPath(), suoi):
                spostate.append(vecchia)
            errori += [str(vecchia / Path(e)) for e in suoi]
            _scrivi(vecchia / SPOSTATA, f"THE CODE VERIFIER ora tiene i suoi dati in: {nuova}\n"
                    f"THE CODE VERIFIER now keeps its data in: {nuova}\n\n"
                    "Cio' che resta qui non e' stato spostato: era in uso, oppure c'era gia' nella cartella nuova.\n"
                    "Whatever is left here was not moved: it was in use, or already in the new folder.\n")
        if primo:
            dest.mkdir(parents=True, exist_ok=True)
            try:
                os.rename(dest, nuova)
            except OSError:
                if not nuova.exists():
                    raise
                _unisci(dest, nuova, PurePosixPath(), errori)  # nata intanto da un TCV che non ha aspettato
                _togli_se_vuota(dest)
        if errori:
            _scrivi(marcatore, json.dumps({"schema": 1, "non_spostati": errori}, indent=2, ensure_ascii=False) + "\n")
        else:
            with suppress(OSError):
                marcatore.unlink()
    finally:
        with suppress(OSError):
            blocco.unlink()
    if not primo or not (spostate or errori):
        return None  # i tentativi dopo il primo non dicono niente: tcv dottore mostra cosa resta
    return _messaggio(nuova, spostate, errori)


def _messaggio(nuova: Path, spostate: list[Path], errori: list[str]) -> str:
    from tcv.lingua import tr
    righe = [tr("THE CODE VERIFIER: i dati (strumenti, progetti, cache) ora stanno in {nuova}, fuori da AppData; "
                "spostati da {vecchie}.", nuova=nuova, vecchie=", ".join(str(v) for v in spostate) or "-")]
    if errori:
        righe.append(tr("Non spostati perche' in uso: {elenco}. Restano dove sono e TCV riprova al prossimo avvio "
                        "(tcv dottore dice cosa resta).", elenco=", ".join(errori[:5])
                        + (f" (+{len(errori) - 5})" if len(errori) > 5 else "")))
    if (nuova / "progetti" / "notte.pyw").is_file():
        righe.append(tr("L'attivita' notturna usa ancora la cartella vecchia: rilanciare `tcv progetti pianifica`."))
    return "\n".join(righe)


def _unisci(da: Path, a: Path, rel: PurePosixPath, errori: list[str]) -> int:
    """Sposta in `a` cio' che di `da` manca in `a` (le cartelle presenti in tutte e due si uniscono, salvo i figli
    di UNITA: uno strumento o un clone non si mescolano). Cio' che c'e' gia' in `a` resta, e il doppione resta in
    `da`; i due elenchi (strumenti.json, progetti.json) si uniscono. Restituisce quanti pezzi ha spostato e
    aggiunge a `errori` quelli che non si sono potuti spostare."""
    try:
        voci = sorted(da.iterdir(), key=lambda p: p.name)
    except OSError:
        errori.append(rel.as_posix() if rel.parts else ".")
        return 0
    a.mkdir(parents=True, exist_ok=True)
    mossi = 0
    elenchi = []
    unita = rel.as_posix() in UNITA
    for voce in voci:
        r = rel / voce.name
        if not rel.parts and voce.name in (SPOSTATA, DA_SPOSTARE):
            continue
        dest = a / voce.name
        cartella = voce.is_dir() and not voce.is_symlink()
        if r.as_posix() in MANIFESTI and os.path.lexists(dest):
            elenchi.append((voce, dest))
        elif not os.path.lexists(dest):
            try:
                _muovi(voce, dest)
                mossi += 1
            except OSError:
                if cartella and not unita:  # una cartella con un file in uso: si sposta il resto, pezzo per pezzo
                    mossi += _unisci(voce, dest, r, errori)
                    _togli_se_vuota(voce)
                else:
                    errori.append(r.as_posix())
        elif cartella and dest.is_dir() and not unita:
            mossi += _unisci(voce, dest, r, errori)
            _togli_se_vuota(voce)
    for vecchio, nuovo in elenchi:  # dopo le cartelle: strumenti.json guarda quali strumenti sono arrivati
        mossi += _unisci_elenco(vecchio, nuovo)
    return mossi


def _muovi(da: Path, a: Path) -> None:
    try:
        os.rename(da, a)
    except OSError as exc:
        if exc.errno != errno.EXDEV and getattr(exc, "winerror", None) != 17:  # 17: un altro disco
            raise
        shutil.move(str(da), str(a))


def _unisci_elenco(vecchio: Path, nuovo: Path) -> int:
    """strumenti.json (strumento -> dati) o progetti.json ({"progetti": [...]}): aggiunge al nuovo le voci che
    mancano e toglie il vecchio. Un file che non si legge resta com'e'."""
    try:
        v = json.loads(vecchio.read_text(encoding="utf-8"))
        n = json.loads(nuovo.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return 0
    if vecchio.name == "strumenti.json":
        if not isinstance(v, dict) or not isinstance(n, dict):
            return 0
        arrivati = {k: x for k, x in v.items() if k not in n and isinstance(x, dict)
                    and ((nuovo.parent / k).exists() or Path(str(x.get("percorso", ""))).is_absolute()
                         and Path(str(x.get("percorso"))).exists())}
        n.update(arrivati)
    else:
        if not (isinstance(v, dict) and isinstance(n, dict) and isinstance(v.get("progetti"), list)
                and isinstance(n.get("progetti"), list)) or v.get("schema", 1) != n.get("schema", 1):
            return 0
        ids = {p.get("id") for p in n["progetti"] if isinstance(p, dict)}
        arrivati = [p for p in v["progetti"] if isinstance(p, dict) and p.get("id") and p.get("id") not in ids]
        n["progetti"] += arrivati
    _scrivi(nuovo, json.dumps(n, indent=2, ensure_ascii=False) + "\n")
    with suppress(OSError):
        vecchio.unlink()
    return 1 if arrivati else 0


def _completezza(cartella: Path) -> int:
    return sum(_file(cartella / m) for m in MANIFESTI)


def _prendi(blocco: Path) -> bool:
    """Il blocco dello spostamento (un file creato in esclusiva con il PID). Se c'e' gia', aspetta che sparisca
    (al massimo ATTESA_BLOCCO) e restituisce False; un blocco di un processo che non c'e' piu' si toglie."""
    for _ in range(3):
        try:
            blocco.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(blocco, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            if _blocco_abbandonato(blocco):
                with suppress(OSError):
                    blocco.unlink()
                continue
            fine = time.monotonic() + ATTESA_BLOCCO
            while blocco.exists() and time.monotonic() < fine and not _blocco_abbandonato(blocco):
                time.sleep(0.2)
            return False
        except OSError:
            return False
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(f"{os.getpid()}\n")
        return True
    return False


def _blocco_abbandonato(blocco: Path) -> bool:
    try:
        eta = time.time() - blocco.stat().st_mtime
        testo = blocco.read_text(encoding="utf-8").strip()
    except OSError:
        return False
    if eta > BLOCCO_VECCHIO:
        return True
    return cifre(testo) and not _vivo(int(testo))


def _vivo(pid: int) -> bool:
    if pid == os.getpid():
        return True
    if sys.platform == "win32":  # os.kill su Windows termina il processo: si chiede al sistema
        import ctypes
        from ctypes import wintypes
        k = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
        k.OpenProcess.restype = wintypes.HANDLE
        aperto = k.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not aperto:
            return ctypes.get_last_error() == 5  # type: ignore[attr-defined]  # accesso negato: c'e', e' di un altro
        h = wintypes.HANDLE(aperto)
        codice = ctypes.c_ulong()
        try:
            return bool(k.GetExitCodeProcess(h, ctypes.byref(codice))) and codice.value == 259  # STILL_ACTIVE
        finally:
            k.CloseHandle(h)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


def _scrivi(path: Path, testo: str) -> None:
    """Scrittura che non lascia mai un file a meta' (provvisorio accanto, poi rinomina)."""
    tmp = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(testo)
        os.replace(tmp, path)
    except OSError:
        if tmp:
            with suppress(OSError):
                os.unlink(tmp)


def _togli_se_vuota(cartella: Path) -> None:
    with suppress(OSError):
        cartella.rmdir()


def _cartella(p: Path) -> bool:
    try:
        return p.is_dir()
    except OSError:
        return False


def _file(p: Path) -> bool:
    try:
        return p.is_file()
    except OSError:
        return False


def _stessa(a: Path, b: Path) -> bool:
    try:
        return a.exists() and b.exists() and os.path.samefile(a, b)
    except OSError:
        return False
