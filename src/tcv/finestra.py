"""La finestra di THE CODE VERIFIER (`finestra/` nel repository: Rust e Slint, l'aspetto di THE QUANT).

La finestra non ha logica sua: ogni bottone lancia un comando del registro (`tcv exec <comando> --json`,
le letture con `tcv run - --json`) e mostra il JSON che torna, cosi' finestra e terminale fanno la stessa
cosa. Qui si trova l'eseguibile costruito, lo si apre dicendogli quale Python usare, e si scrive il
collegamento per il menu Start (solo quando la persona lo chiede: `tcv finestra --menu-start`).
Aprire la finestra non e' un comando del registro: e' per una persona (vedi NOT_COMMANDS in comandi.py).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import tcv
from tcv.lingua import fonte, lingua, tr

NOME = "THE CODE VERIFIER"
ESEGUIBILE = "tcv-finestra.exe" if os.name == "nt" else "tcv-finestra"


def radice() -> Path:
    """La cartella del repository di TCV (quella con `finestra/`), vista dal pacchetto installato con -e."""
    return Path(tcv.__file__).resolve().parents[2]


def cartella_pacchetto() -> Path:
    """La cartella che contiene il pacchetto `tcv`: va nel PYTHONPATH di chi lancia `python -m tcv.cli`."""
    return Path(tcv.__file__).resolve().parents[1]


def eseguibile() -> Path:
    """L'eseguibile della finestra: TCV_FINESTRA_EXE, oppure dove lo mette `cargo build --release`."""
    if os.environ.get("TCV_FINESTRA_EXE"):
        return Path(os.environ["TCV_FINESTRA_EXE"])
    return radice() / "finestra" / "target" / "release" / ESEGUIBILE


def comando_costruzione() -> str:
    return f'cargo build --release --manifest-path "{radice() / "finestra" / "Cargo.toml"}"'


def ambiente() -> dict[str, str]:
    """L'ambiente della finestra: con quale Python lanciare tcv, e dove sta il pacchetto."""
    env = os.environ.copy()
    env["TCV_FINESTRA_PYTHON"] = sys.executable
    env["TCV_FINESTRA_PERCORSO"] = str(cartella_pacchetto())
    # La lingua: con `--lang` resta quella (la finestra e i tcv dei bottoni); se no la finestra parte in
    # quella in uso e poi segue la preferenza, che si cambia nelle sue Impostazioni (preferences.change).
    # Un TCV_LANG gia' nell'ambiente passa cosi' com'e' e vale anche li'.
    if fonte() == "option":
        env["TCV_LANG"] = lingua()
    env["TCV_FINESTRA_LINGUA"] = lingua()
    # Misura e posizione dell'ultima volta (preferenze, chiave window; vuota se non c'e'): la finestra si apre
    # subito li', senza leggere le preferenze da sola (finestra/src/schermo.rs le riporta dentro lo schermo).
    from tcv.comandi_prompt import finestra
    posto = finestra()
    env["TCV_FINESTRA_GEOMETRIA"] = json.dumps(posto, separators=(",", ":")) if posto else ""
    return env


def apri(extra: list[str] | None = None, attendi: bool = False) -> int:
    """Apre la finestra. Se non e' costruita dice il comando che la costruisce (non la costruisce da sola)."""
    exe = eseguibile()
    if not exe.is_file():
        print(tr("tcv finestra: la finestra non e' ancora costruita ({exe}); costruirla con:\n  {comando}", exe=exe,
                 comando=comando_costruzione()), file=sys.stderr)
        return 1
    staccata = 0
    if os.name == "nt" and not attendi:
        staccata = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP  # type: ignore[attr-defined]
    # tcv: ignore[B603] l'eseguibile della finestra di TCV, lista di argomenti senza shell
    proc = subprocess.Popen([str(exe), *(extra or [])], env=ambiente(), stdin=subprocess.DEVNULL,
                            close_fds=True, creationflags=staccata, start_new_session=os.name != "nt" and not attendi)
    if attendi:
        return proc.wait()
    print(tr("aperta la finestra di {nome}", nome=NOME))
    return 0


def cartella_menu_start() -> Path:
    """I programmi del menu Start dell'utente: %APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs."""
    base = Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")
    return base / "Microsoft" / "Windows" / "Start Menu" / "Programs"


# Lo script di PowerShell riceve i valori nell'ambiente, mai dentro il testo: un percorso con apici o
# con `$` non puo' diventare codice.
_COLLEGAMENTO = (
    "$c = (New-Object -ComObject WScript.Shell).CreateShortcut($env:TCV_LNK); "
    "$c.TargetPath = $env:TCV_LNK_EXE; $c.Arguments = $env:TCV_LNK_ARGOMENTI; "
    "$c.WorkingDirectory = $env:TCV_LNK_CARTELLA; $c.IconLocation = $env:TCV_LNK_EXE + ',0'; "
    "$c.Description = $env:TCV_LNK_DESCRIZIONE; $c.Save()"
)


def argomenti_collegamento() -> str:
    """Gli argomenti con cui il collegamento apre la finestra: quale Python e dove sta il pacchetto."""
    return f'--python "{sys.executable}" --percorso "{cartella_pacchetto()}"'


def menu_start(cartella: Path | None = None) -> int:
    """Scrive il collegamento «THE CODE VERIFIER» nel menu Start (o nella cartella data). Solo Windows."""
    from tcv.runner import run, which

    if os.name != "nt":
        print(tr("tcv finestra --menu-start: il menu Start c'e' solo su Windows"), file=sys.stderr)
        return 1
    exe = eseguibile()
    if not exe.is_file():
        print(tr("tcv finestra: prima va costruita la finestra:\n  {comando}", comando=comando_costruzione()),
              file=sys.stderr)
        return 1
    ps = which("powershell", "pwsh")
    if not ps:
        print(tr("tcv finestra --menu-start: serve PowerShell"), file=sys.stderr)
        return 1
    dove = cartella or cartella_menu_start()
    dove.mkdir(parents=True, exist_ok=True)
    lnk = dove / f"{NOME}.lnk"
    res = run([ps, "-NoProfile", "-NonInteractive", "-Command", _COLLEGAMENTO], timeout=60, env={
        "TCV_LNK": str(lnk), "TCV_LNK_EXE": str(exe), "TCV_LNK_ARGOMENTI": argomenti_collegamento(),
        "TCV_LNK_CARTELLA": str(Path.home()), "TCV_LNK_DESCRIZIONE": tr("{nome}: la finestra dell'analizzatore del codice", nome=NOME)})
    if res.returncode != 0 or not lnk.is_file():
        print(tr("tcv finestra --menu-start: collegamento non scritto: {errore}",
                 errore=res.stderr.strip() or res.returncode), file=sys.stderr)
        return 1
    print(tr("scritto il collegamento {lnk}", lnk=lnk))
    return 0
