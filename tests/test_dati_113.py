"""1.1.3, gruppo 3: la cartella dei dati fuori da AppData (e lo spostamento da quella vecchia), i percorsi relativi.

Nessun collaudo tocca le cartelle vere: profilo, AppData e TCV_HOME sono cartelle finte in tmp_path."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

import pytest

from tcv import download, luoghi, progetti

_SPOSTA_VERA = luoghi._sposta_una_volta  # conftest la spegne in ogni collaudo; qui si riaccende con cartelle finte


def _scrivi(path: Path, testo: str = "x") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(testo, encoding="utf-8")
    return path


@pytest.fixture
def windows_finto(tmp_path, monkeypatch):
    """Un Windows senza TCV_HOME, con il profilo e AppData in tmp_path (anche sulla CI di Linux e macOS)."""
    for v in ("TCV_HOME", "TCV_TOOLS_DIR", "TCV_PROGETTI_DIR", "TCV_CACHE_DIR"):
        monkeypatch.delenv(v, raising=False)
    casa = tmp_path / "casa"
    locale = casa / "AppData" / "Local"
    locale.mkdir(parents=True)
    monkeypatch.setenv("USERPROFILE", str(casa))
    monkeypatch.setenv("HOME", str(casa))
    monkeypatch.setenv("LOCALAPPDATA", str(locale))
    monkeypatch.setattr(luoghi, "_windows", lambda: True, raising=False)  # raising: fallisce l'assert, non la preparazione
    monkeypatch.setattr(luoghi, "_controllate", set(), raising=False)
    monkeypatch.setattr(luoghi, "_sposta_una_volta", _SPOSTA_VERA)
    return casa, locale


# ------------------------------------------------------------------ 25. la cartella nuova
def test_cartella_predefinita_su_windows_e_nel_profilo_fuori_da_appdata(windows_finto):
    casa, locale = windows_finto
    nuova = casa / ".the-code-verifier"
    assert luoghi.base() == nuova
    assert luoghi.strumenti() == nuova / "strumenti" == download.tools_dir()
    assert luoghi.progetti() == nuova / "progetti" == progetti.cartella()
    assert luoghi.cache() == nuova / "cache"
    assert not (locale / "THE-CODE-VERIFIER").exists()  # niente piu' in AppData


def test_tcv_home_e_le_variabili_precise_vincono_ancora(windows_finto, tmp_path, monkeypatch):
    monkeypatch.setenv("TCV_HOME", str(tmp_path / "scelta"))
    monkeypatch.setenv("TCV_CACHE_DIR", str(tmp_path / "cache-scelta"))
    assert luoghi.base() == tmp_path / "scelta" and luoghi.strumenti() == tmp_path / "scelta" / "strumenti"
    assert luoghi.cache() == tmp_path / "cache-scelta"


def _cartelle_vecchie_come_su_questo_pc(locale: Path) -> tuple[Path, Path]:
    """Come sul PC dell'utente: i dati veri nella copia del pacchetto dell'app di Claude (percorsi assoluti scritti
    da dentro il pacchetto, cioe' con %LOCALAPPDATA%\\THE-CODE-VERIFIER), in AppData solo cache e flow-js."""
    vista = locale / "THE-CODE-VERIFIER"
    pacchetto = locale / "Packages" / "Claude_finto" / "LocalCache" / "Local" / "THE-CODE-VERIFIER"
    _scrivi(pacchetto / "strumenti" / "gitleaks" / "gitleaks.exe", "MZ")
    _scrivi(pacchetto / "strumenti" / "strumenti.json", json.dumps({"gitleaks": {
        "versione": "v1", "percorso": str(vista / "strumenti" / "gitleaks" / "gitleaks.exe")}}))
    _scrivi(pacchetto / "progetti" / "cloni" / "o__r" / "README.it.md")
    _scrivi(pacchetto / "progetti" / "progetti.json", json.dumps({"schema": 1, "progetti": [
        {"id": "aaaaaaaaaaaa", "nome": "r", "sorgente": "github:o/r",
         "percorso": str(vista / "progetti" / "cloni" / "o__r")},
        {"id": "bbbbbbbbbbbb", "nome": "da-clonare", "sorgente": "github:o/nuovo",
         "percorso": str(vista / "progetti" / "cloni" / "o__nuovo")}]}))
    _scrivi(pacchetto / "cache" / "comune.json", "dal pacchetto")
    _scrivi(pacchetto / "preferences.json", json.dumps({"schema": 1, "language": "it"}))
    _scrivi(vista / "cache" / "comune.json", "da appdata")      # c'e' anche nella nuova: resta dov'e'
    _scrivi(vista / "cache" / "solo-qui.json", "da appdata")
    _scrivi(vista / "strumenti" / "flow-js" / "index.js")
    return vista, pacchetto


def test_spostamento_dalle_due_cartelle_vecchie(windows_finto, capsys):
    casa, locale = windows_finto
    vista, pacchetto = _cartelle_vecchie_come_su_questo_pc(locale)
    nuova = luoghi.base()  # il primo uso sposta
    assert nuova == casa / ".the-code-verifier"
    err = capsys.readouterr().err
    assert str(nuova) in err and str(pacchetto) in err and err.count("THE CODE VERIFIER:") == 1
    # tutto nella nuova: prima il pacchetto (la piu' completa), poi da AppData solo cio' che mancava
    assert (nuova / "strumenti" / "gitleaks" / "gitleaks.exe").read_text(encoding="utf-8") == "MZ"
    assert (nuova / "progetti" / "cloni" / "o__r" / "README.it.md").is_file()
    assert (nuova / "cache" / "comune.json").read_text(encoding="utf-8") == "dal pacchetto"
    assert (nuova / "cache" / "solo-qui.json").is_file() and (nuova / "strumenti" / "flow-js" / "index.js").is_file()
    assert (nuova / "preferences.json").is_file()
    # nelle vecchie resta SPOSTATA.txt con il percorso nuovo, e il doppione che non si e' spostato
    assert luoghi.contenuto(pacchetto) == []
    assert str(nuova) in (pacchetto / "SPOSTATA.txt").read_text(encoding="utf-8")
    assert luoghi.contenuto(vista) == ["cache"] and (vista / "cache" / "comune.json").is_file()
    assert not (casa / ".the-code-verifier.spostamento").exists() and not (casa / ".the-code-verifier.lock").exists()
    # i percorsi assoluti vecchi si ribasano sulla cartella nuova
    assert download.find("gitleaks") == str(nuova / "strumenti" / "gitleaks" / "gitleaks.exe")
    elenco = {p["id"]: p for p in progetti.carica()[0]}
    assert elenco["aaaaaaaaaaaa"]["percorso"] == str(nuova / "progetti" / "cloni" / "o__r")
    assert elenco["bbbbbbbbbbbb"]["percorso"] == str(nuova / "progetti" / "cloni" / "o__nuovo")  # mai la vecchia
    # una volta sola: il processo dopo non sposta e non dice niente
    luoghi._controllate.clear()
    assert luoghi.base() == nuova and capsys.readouterr().err == ""


def test_pezzo_in_uso_resta_dove_e_e_si_riprova(windows_finto, capsys, monkeypatch):
    casa, locale = windows_finto
    vista, pacchetto = _cartelle_vecchie_come_su_questo_pc(locale)
    vero = luoghi._muovi

    def occupato(da, a):  # come un gitleaks.exe in esecuzione: la sua cartella (e quelle sopra) non si rinominano
        if "gitleaks" in str(da) or Path(da).name in ("strumenti", "THE-CODE-VERIFIER"):
            raise PermissionError(13, "in uso")
        vero(da, a)
    monkeypatch.setattr(luoghi, "_muovi", occupato)
    nuova = luoghi.base()
    err = capsys.readouterr().err
    assert "gitleaks" in err and "riprova" in err
    assert (pacchetto / "strumenti" / "gitleaks" / "gitleaks.exe").is_file()  # non perso: e' rimasto li'
    assert (nuova / "progetti" / "cloni" / "o__r" / "README.it.md").is_file()      # il resto e' arrivato
    assert (nuova / luoghi.DA_SPOSTARE).is_file()
    # al processo dopo il file non e' piu' in uso: si sposta, in silenzio
    monkeypatch.setattr(luoghi, "_muovi", vero)
    luoghi._controllate.clear()
    assert luoghi.base() == nuova and capsys.readouterr().err == ""
    assert (nuova / "strumenti" / "gitleaks" / "gitleaks.exe").is_file()
    assert not (nuova / luoghi.DA_SPOSTARE).exists() and luoghi.contenuto(pacchetto) == []


def test_due_tcv_che_partono_insieme_spostano_una_volta(windows_finto, capsys):
    casa, locale = windows_finto
    _, pacchetto = _cartelle_vecchie_come_su_questo_pc(locale)
    nuova = casa / ".the-code-verifier"
    messaggi, errori = [], []

    def parti():
        try:
            messaggi.append(luoghi.sposta(nuova))
        except Exception as exc:  # pragma: no cover - lo dice l'assert
            errori.append(exc)
    fili = [threading.Thread(target=parti) for _ in range(4)]
    for f in fili:
        f.start()
    for f in fili:
        f.join(30)
    assert not errori
    assert sum(1 for m in messaggi if m) == 1  # uno solo ha spostato e lo dice
    assert (nuova / "strumenti" / "gitleaks" / "gitleaks.exe").is_file() and luoghi.contenuto(pacchetto) == []
    assert not (casa / ".the-code-verifier.lock").exists()


def test_blocco_di_un_processo_morto_si_toglie_quello_vivo_si_aspetta(windows_finto, monkeypatch):
    casa, locale = windows_finto
    _cartelle_vecchie_come_su_questo_pc(locale)
    nuova = casa / ".the-code-verifier"
    blocco = _scrivi(casa / ".the-code-verifier.lock", f"{os.getpid()}\n")  # vivo: si aspetta e non si tocca niente
    monkeypatch.setattr(luoghi, "ATTESA_BLOCCO", 0.3)
    assert luoghi.sposta(nuova) is None and not nuova.exists()
    monkeypatch.setattr(luoghi, "_vivo", lambda pid: False)  # fermato a meta': il blocco si toglie e si sposta
    assert luoghi.sposta(nuova) and (nuova / "strumenti" / "strumenti.json").is_file() and not blocco.exists()


def test_spostamento_interrotto_riprende(windows_finto):
    casa, locale = windows_finto
    _, pacchetto = _cartelle_vecchie_come_su_questo_pc(locale)
    nuova = casa / ".the-code-verifier"
    provvisoria = casa / ".the-code-verifier.spostamento"
    provvisoria.mkdir()  # un TCV spento a meta': i progetti erano gia' arrivati qui
    os.rename(pacchetto / "progetti", provvisoria / "progetti")
    assert luoghi.sposta(nuova)
    assert (nuova / "progetti" / "progetti.json").is_file() and (nuova / "strumenti" / "strumenti.json").is_file()
    assert not provvisoria.exists()


def test_elenchi_uniti_se_ci_sono_in_tutte_e_due(windows_finto):
    casa, locale = windows_finto
    vista, pacchetto = _cartelle_vecchie_come_su_questo_pc(locale)
    _scrivi(vista / "progetti" / "progetti.json", json.dumps({"schema": 1, "progetti": [
        {"id": "cccccccccccc", "nome": "solo-in-appdata", "sorgente": str(casa), "percorso": str(casa)},
        {"id": "aaaaaaaaaaaa", "nome": "doppione", "sorgente": "github:o/r", "percorso": "x"}]}))
    nuova = luoghi.base()
    nomi = {p["id"]: p["nome"] for p in progetti.carica()[0]}
    assert nomi == {"aaaaaaaaaaaa": "r", "bbbbbbbbbbbb": "da-clonare", "cccccccccccc": "solo-in-appdata"}
    assert not (vista / "progetti" / "progetti.json").exists()  # unito: non resta come doppione
    assert (nuova / "progetti" / "progetti.json").is_file()


def test_niente_da_spostare_niente_cartelle(windows_finto, capsys):
    casa, _ = windows_finto
    assert luoghi.base() == casa / ".the-code-verifier"
    assert not (casa / ".the-code-verifier").exists() and capsys.readouterr().err == ""


def test_i_collaudi_senza_cartelle_finte_non_spostano_mai_i_dati_veri(tmp_path, monkeypatch):
    """Un collaudo qualsiasi che toglie TCV_HOME (come test_g10) chiede luoghi.base(): niente spostamento."""
    monkeypatch.delenv("TCV_HOME")
    chiamate = []
    monkeypatch.setattr(luoghi, "sposta", lambda nuova: chiamate.append(nuova))
    monkeypatch.setattr(luoghi, "_controllate", set())
    luoghi.base()
    luoghi.strumenti()
    assert chiamate == [] and luoghi._sposta_una_volta is not _SPOSTA_VERA


def test_su_macos_e_linux_niente_cambia(tmp_path, monkeypatch):
    for v in ("TCV_HOME", "TCV_TOOLS_DIR", "TCV_PROGETTI_DIR", "TCV_CACHE_DIR", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setattr(luoghi, "_windows", lambda: False)
    monkeypatch.setattr(luoghi.sys, "platform", "linux")
    assert luoghi.base() == tmp_path / ".local" / "share" / "the-code-verifier"
    assert luoghi.cache() == tmp_path / ".cache" / "the-code-verifier"
    monkeypatch.setattr(luoghi.sys, "platform", "darwin")
    assert luoghi.base() == tmp_path / "Library" / "Application Support" / "THE-CODE-VERIFIER"
    assert luoghi.cartelle_vecchie() == []


# ------------------------------------------------------------------ 25. percorsi relativi nei file di TCV
def test_strumenti_e_progetti_salvati_con_percorsi_relativi(tmp_path, monkeypatch):
    for v in ("TCV_TOOLS_DIR", "TCV_PROGETTI_DIR"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setenv("TCV_HOME", str(tmp_path / "prima"))
    staging = tmp_path / "prima" / "strumenti" / ".staging"  # come fetch(): dentro la cartella degli strumenti
    _scrivi(staging / "gitleaks.exe", "MZ")
    _scrivi(staging / "gitleaks", "MZ")
    download.place("gitleaks", {"versione": "v1", "file": "gitleaks_1_windows_x64.zip"}, staging)
    locale = tmp_path / "un progetto"
    locale.mkdir()
    progetti.scrivi_elenco([progetti.nuovo("github:o/r"), progetti.nuovo(str(locale))])
    su_disco = json.loads((tmp_path / "prima" / "strumenti" / "strumenti.json").read_text(encoding="utf-8"))
    assert su_disco["gitleaks"]["percorso"] in ("gitleaks/gitleaks.exe", "gitleaks/gitleaks")
    elenco = json.loads((tmp_path / "prima" / "progetti" / "progetti.json").read_text(encoding="utf-8"))["progetti"]
    assert elenco[0]["percorso"] == "cloni/o__r"
    assert elenco[1]["percorso"] == str(locale.resolve())  # fuori dalla cartella di TCV: assoluto
    # la cartella spostata a mano: niente si perde
    os.rename(tmp_path / "prima", tmp_path / "dopo")
    monkeypatch.setenv("TCV_HOME", str(tmp_path / "dopo"))
    assert download.find("gitleaks") is not None
    assert Path(download.find("gitleaks")).parent == tmp_path / "dopo" / "strumenti" / "gitleaks"
    assert download.verifica_integrita() == {"gitleaks": "integro"}
    assert progetti.carica()[0][0]["percorso"] == str(tmp_path / "dopo" / "progetti" / "cloni" / "o__r")


def test_assoluti_scritti_con_tcv_home_si_ritrovano_dopo_lo_spostamento(tmp_path, monkeypatch):
    """strumenti.json e progetti.json della 1.1.2, con i percorsi assoluti di una TCV_HOME poi spostata."""
    for v in ("TCV_TOOLS_DIR", "TCV_PROGETTI_DIR"):
        monkeypatch.delenv(v, raising=False)
    dopo = tmp_path / "dopo"
    _scrivi(dopo / "strumenti" / "trivy" / "trivy.exe", "MZ")
    _scrivi(dopo / "strumenti" / "strumenti.json", json.dumps({"trivy": {
        "versione": "v1", "percorso": str(tmp_path / "prima" / "strumenti" / "trivy" / "trivy.exe")}}))
    _scrivi(dopo / "progetti" / "cloni" / "o__r" / "README.it.md")
    _scrivi(dopo / "progetti" / "progetti.json", json.dumps({"schema": 1, "progetti": [
        {"id": "aaaaaaaaaaaa", "nome": "r", "sorgente": "github:o/r",
         "percorso": str(tmp_path / "prima" / "progetti" / "cloni" / "o__r")}]}))
    monkeypatch.setenv("TCV_HOME", str(dopo))
    assert download.find("trivy") == str(dopo / "strumenti" / "trivy" / "trivy.exe")
    assert progetti.carica()[0][0]["percorso"] == str(dopo / "progetti" / "cloni" / "o__r")


def test_dottore_mostra_la_cartella_vecchia_con_dentro_qualcosa(windows_finto, capsys, monkeypatch):
    from tcv import cli
    casa, locale = windows_finto
    vista, _ = _cartelle_vecchie_come_su_questo_pc(locale)
    luoghi.base()
    capsys.readouterr()
    monkeypatch.setattr(cli, "tool_rows", lambda: [])
    monkeypatch.setattr(cli, "current_os", lambda: "windows")
    cli.main(["dottore"])
    out = capsys.readouterr().out
    assert str(casa / ".the-code-verifier") in out
    assert f"cartella vecchia {vista}" in out and "cache" in out
    assert "copia privata" not in out  # la nota di prima non serve piu'


# ------------------------------------------------------------------ 28. installazione: venv, -e, AGENTS.md nel pacchetto
RADICE = Path(__file__).resolve().parents[1]


def test_readme_installa_con_venv_e_modificabile():
    for nome in ("README.it.md", "README.md"):
        testo = (RADICE / nome).read_text(encoding="utf-8")
        assert "python -m venv .venv" in testo, nome
        assert '.venv\\Scripts\\python -m pip install -e ".[scanners]"' in testo, nome
        assert 'python -m pip install ".[scanners]"' not in testo, nome  # quella non modificabile


def test_agents_md_va_nel_pacchetto_installato_con_pip(tmp_path):
    """setup.py copia AGENTS.md in tcv/ quando costruisce il pacchetto (non con -e: li' vale quello della radice)."""
    setup = (RADICE / "setup.py").read_text(encoding="utf-8")
    assert 'RADICE / "AGENTS.md"' in setup and '"tcv" / "AGENTS.md"' in setup and "editable_mode" in setup
    assert "include AGENTS.md" in (RADICE / "MANIFEST.in").read_text(encoding="utf-8")  # anche nel sorgente (sdist)
    pytest.importorskip("setuptools")
    import subprocess
    import sys
    dest = tmp_path / "lib"
    subprocess.run([sys.executable, str(RADICE / "setup.py"), "-q", "build_py", "-d", str(dest)], cwd=RADICE,
                   check=True, capture_output=True, timeout=300)
    assert (dest / "tcv" / "AGENTS.md").read_bytes() == (RADICE / "AGENTS.md").read_bytes()


def test_installato_con_pip_skill_prompt_e_aiuto_indicano_il_manuale_del_pacchetto(tmp_path, monkeypatch):
    from tcv import claude
    from tcv.cli import build_parser
    copia = _scrivi(tmp_path / "site-packages" / "tcv" / "AGENTS.md", "# manuale")
    monkeypatch.setattr(claude, "radice", lambda: None)
    monkeypatch.setattr(claude, "_copia_nel_pacchetto", lambda: copia, raising=False)
    testo = claude.testo()
    assert f"`{copia}`" in testo and "nessuna cartella)/AGENTS.md" not in testo
    assert str(copia) in (build_parser().epilog or "")
    assert claude.manuale() == copia
    from tcv.prompt import sezione_comandi  # la parte dei comandi di prompt.build
    assert any(str(copia) in r for r in sezione_comandi(None, []))  # type: ignore[arg-type]


# ------------------------------------------------------------------ 29. la skill installata vecchia si dice
def test_skill_installata_vecchia_avvisata_da_dottore_e_verifica(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    from tcv import claude, cli
    assert claude.stato_installata()[0] == "assente" and claude.avviso_skill() is None
    dest = claude.installa()
    assert claude.stato_installata() == ("aggiornata", dest) and claude.avviso_skill() is None
    # installata da un'altra copia di TCV che c'e': stesso testo, nessun allarme
    dest.write_text(claude.testo(tmp_path), encoding="utf-8")
    assert claude.stato_installata()[0] == "aggiornata"
    # di un'altra versione (come quella del 24/12, senza prompt.build): si dice, con il comando
    righe = [r for r in claude.testo().splitlines() if "prompt.build" not in r]
    dest.write_text("\n".join(righe) + "\n", encoding="utf-8")
    assert claude.stato_installata()[0] == "vecchia"
    avviso = claude.avviso_skill()
    assert avviso and str(dest) in avviso and "claude installa" in avviso
    monkeypatch.setattr(cli, "tool_rows", lambda: [])
    assert cli.main(["dottore"]) == 1
    assert "ATTENZIONE: " + avviso in capsys.readouterr().out
    import tcv.verifica
    monkeypatch.setattr(tcv.verifica, "verifica", lambda *a, **k: SimpleNamespace(installati={}, mancanti=[],
                                                                                  result=object()))
    monkeypatch.setattr(cli, "_stampa_verifica", lambda *a: None)
    monkeypatch.setattr(cli, "_esito_verifica", lambda r: 0)
    assert cli.main(["verifica", str(tmp_path), "--no-installa"]) == 0
    assert avviso in capsys.readouterr().out
    # indica una cartella di TCV che non c'e' piu'
    dest.write_text(claude.testo(tmp_path / "sparita"), encoding="utf-8")
    assert claude.stato_installata()[0] == "spostata" and "non c'e' piu'" in claude.avviso_skill()
    # al suo posto un'altra skill: non e' affar nostro
    dest.write_text("---\nname: altra\n---\n", encoding="utf-8")
    assert claude.stato_installata()[0] == "altra" and claude.avviso_skill() is None


# ------------------------------------------------------------------ 36. PowerShell 5.1: "C:\percorso\" --opzioni
@pytest.fixture
def come_windows(monkeypatch):
    from tcv import cli
    monkeypatch.setattr(cli.sys, "platform", "win32")
    monkeypatch.setattr(cli, "_codifiche_per_powershell", lambda: (None, None))  # msvcrt c'e' solo su Windows vero
    return cli


def test_argomento_spezzato_come_lo_scrive_powershell_5(come_windows):
    ripara = come_windows._argomenti_di_powershell
    # l'argv esatto che arriva a Python da `tcv scan "C:\progetto prova\" --only secrets --no-cache` in PowerShell 5.1
    assert ripara(["scan", 'C:\\progetto prova" --only secrets --no-cache']) == \
        ["scan", "C:\\progetto prova\\", "--only", "secrets", "--no-cache"]
    assert ripara(["scan", 'C:\\progetto prova"']) == ["scan", "C:\\progetto prova\\"]
    assert ripara(["scan", 'C:"']) == ["scan", "C:\\"]  # la radice di un disco, non la cartella corrente di C:
    # niente da toccare: JSON, virgolette in mezzo a un valore, argomenti normali
    for giusto in (['exec', 'x', '--params', '{"a": "b c"}'], ['testo=ciao"mondo'], ['scan', 'C:\\a b\\', '--json'],
                   ['testo=lui disse "ciao" a tutti']):
        assert ripara(giusto) == giusto


def test_argomento_di_powershell_dalla_riga_di_comando(come_windows, tmp_path, capsys):
    cartella = tmp_path / "progetto prova"
    cartella.mkdir()
    assert come_windows.main(["config", f'{cartella}" --json']) == 0
    assert json.loads(capsys.readouterr().out)["file"] is None  # --json arrivato come opzione, la cartella giusta


def test_argomenti_intatti_fuori_da_windows(monkeypatch):
    from tcv import cli
    monkeypatch.setattr(cli.sys, "platform", "linux")
    assert cli._argomenti_di_powershell(['a" -b']) == ['a" -b']


# ------------------------------------------------------------------ 37. PowerShell 5.1: lettere accentate catturate
def _powershell_in_una_console(script: str, tmp_path: Path) -> str:
    """Lancia Windows PowerShell 5.1 in una console sua (code page OEM, come un terminale vero) e restituisce cio'
    che lo script scrive in esito.txt."""
    import shutil
    import subprocess
    import sys
    if sys.platform != "win32" or not shutil.which("powershell.exe"):
        pytest.skip("serve Windows PowerShell")
    esito = tmp_path / "esito.txt"
    ps1 = tmp_path / "prova.ps1"
    ps1.write_text(script.replace("{ESITO}", str(esito)), encoding="utf-8-sig")
    info = subprocess.STARTUPINFO()
    info.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    info.wShowWindow = 0
    subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ps1)],
                   creationflags=subprocess.CREATE_NEW_CONSOLE, startupinfo=info, timeout=180)
    return esito.read_text(encoding="utf-8-sig")


def test_uscita_catturata_da_powershell_5_con_le_lettere_giuste(tmp_path, monkeypatch):
    import sys
    sorgenti = str(RADICE / "src")
    monkeypatch.setenv("PYTHONPATH", sorgenti)
    monkeypatch.setenv("TCV_SKILLS_DIR", str(tmp_path / "skills"))
    py = sys.executable
    lettore = _scrivi(tmp_path / "lettore.py", (
        "import subprocess, sys\n"
        "r = subprocess.run([sys.executable, '-m', 'tcv.cli', 'claude', 'mostra'], capture_output=True)\n"
        "print('utf8' if '\\u00abVerifica il progetto\\u00bb' in r.stdout.decode('utf-8', 'replace') else 'rotto')\n"))
    script = f"""
$atteso = [string][char]0xAB + "Verifica il progetto" + [string][char]0xBB
$r = @("cp=" + [Console]::OutputEncoding.CodePage)
$x = & "{py}" -m tcv.cli claude mostra
$r += "variabile=" + (($x -join "`n").Contains($atteso))
& "{py}" -m tcv.cli claude mostra > "{tmp_path}\\out.txt"
$r += "file=" + ((Get-Content "{tmp_path}\\out.txt" -Raw).Contains($atteso))
cmd /c "`"{py}`" -m tcv.cli claude mostra > `"{tmp_path}\\cmd.txt`""
$r += "cmd=" + ([Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes("{tmp_path}\\cmd.txt")).Contains($atteso))
$r += "python=" + (& "{py}" "{lettore}")
$r | Out-File -Encoding utf8 "{{ESITO}}"
"""
    esito = dict(r.split("=", 1) for r in _powershell_in_una_console(script, tmp_path).split())
    if esito["cp"] == "65001":
        pytest.skip("la console di questo computer e' gia' UTF-8")
    assert esito == {"cp": esito["cp"], "variabile": "True", "file": "True", "cmd": "True", "python": "utf8"}


def test_uscita_utf8_se_nessuno_la_legge_con_un_altra_code_page(monkeypatch):
    from tcv import cli
    monkeypatch.setattr(cli.sys, "platform", "linux")
    assert cli._codifiche_per_powershell() == (None, None)


# ------------------------------------------------------------------ 39. la lingua del .tcv.toml del progetto indicato
def test_lingua_del_progetto_indicato_poi_della_cartella_corrente(tmp_path, monkeypatch):
    from tcv import cli, lingua
    import tcv.comandi_cli
    progetto = tmp_path / "progetto"
    corrente = tmp_path / "corrente"
    progetto.mkdir()
    corrente.mkdir()
    _scrivi(progetto / ".tcv.toml", '[generale]\nlingua = "en"\n')
    monkeypatch.chdir(corrente)
    viste = []
    monkeypatch.setattr(tcv.comandi_cli, "main", lambda argv: viste.append(lingua.lingua()) or 0)
    monkeypatch.setattr(cli, "cmd_config", lambda args: viste.append(lingua.lingua()) or 0)
    monkeypatch.setattr(cli, "cmd_review_apply", lambda args: viste.append(lingua.lingua()) or 0)
    cli.main(["status", "--data", str(progetto)])
    cli.main(["exec", "summary.read", f"--data={progetto}"])
    cli.main(["config", str(progetto)])
    cli.main(["review", "apply", "verdetti.json", "--project", str(progetto)])
    monkeypatch.setenv("TCV_DATA", str(progetto))
    cli.main(["status"])
    monkeypatch.delenv("TCV_DATA")
    assert viste == ["en"] * 5
    # il progetto vince sulla cartella corrente; senza lingua nel progetto vale quella della cartella corrente
    _scrivi(corrente / ".tcv.toml", '[generale]\nlingua = "it"\n')
    cli.main(["status", "--data", str(progetto)])
    _scrivi(progetto / ".tcv.toml", "[gate]\nfail_on = \"high\"\n")
    _scrivi(corrente / ".tcv.toml", '[generale]\nlingua = "en"\n')
    cli.main(["status", "--data", str(progetto)])
    _scrivi(progetto / ".tcv.toml", '[generale]\nlingua = "xx"\n')  # sbagliata: non cancella quella della corrente
    cli.main(["status", "--data", str(progetto)])
    assert viste[5:] == ["en", "en", "en"]
