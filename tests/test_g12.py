"""Gruppo 12 (punto 67): la finestra di TCV in Rust e Slint, comandata dagli stessi comandi del terminale.

Qui si controlla la parte di TCV: la tabella dei bottoni della finestra punta a comandi che esistono, la
finestra non scrive file da sola, `tcv finestra` la apre (o dice come costruirla), il collegamento del menu
Start, e cio' che la finestra chiede ai comandi (`dati` in projects.read, i verdetti dei progetti con i
report fuori). La finestra non si costruisce nei collaudi: serve cargo.
"""

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tcv import finestra, progetti
from tcv.cli import main
from tcv.comandi import NON_COMANDI, REGISTRO, carica, commit, esegui

RADICE = Path(__file__).resolve().parents[1]
SORGENTI = RADICE / "finestra" / "src"
UI = RADICE / "finestra" / "ui"

# I colori dell'interfaccia di THE QUANT (desktop/ui/*.slint, letti il 24/12/2026): la finestra di TCV ne usa
# un sottoinsieme e nessun altro ("non inventare colori").
TAVOLOZZA_THE_QUANT = {
    "#000000", "#00000073", "#0000008c", "#00000099", "#000000b3", "#000000b8", "#0a84ff", "#0b0b0d", "#0d0d10",
    "#0e0e11", "#17171a", "#1c1c1e", "#1e1e20", "#222222", "#30d158", "#30d15814", "#30d1581a", "#30d1581f",
    "#30d15826", "#30d15847", "#30d15899", "#30d158b3", "#30d158e6", "#32d74b", "#32d74b26", "#32d74b73", "#434343",
    "#48484a", "#4ec9f2", "#5e9eff", "#636366", "#64d2ff", "#64d2ff1f", "#64d2ff73", "#6e6e73", "#85dcff", "#8a0a15",
    "#8e8e93", "#98989d", "#a0a0a8", "#a1a1a6", "#a6e6ff", "#bf5af2", "#c7c7cc", "#d91414", "#e81123", "#ed1c2999",
    "#f5f5f7", "#ff1f1f", "#ff1f1f0f", "#ff1f1f1f", "#ff1f1f99", "#ff1f1fe6", "#ff453a", "#ff453a1f", "#ff453a6b",
    "#ff453a80", "#ff453a8c", "#ff7ac6", "#ff9f0a", "#ffb86b", "#ffb86b8c", "#ffd60a", "#ffd60a1f", "#ffffff",
    "#ffffff00", "#ffffff05", "#ffffff08", "#ffffff09", "#ffffff0a", "#ffffff0d", "#ffffff0f", "#ffffff12",
    "#ffffff14", "#ffffff1a", "#ffffff1f", "#ffffff24", "#ffffff29", "#ffffff30", "#ffffff40", "#ffffff47",
    "#ffffff59", "#ffffff66", "#ffffff73", "#ffffff8c", "#ffffff99", "#ffffffa6", "#ffffffb3", "#ffffffbf",
    "#ffffffcc",
}


def _bottoni() -> list[tuple[str, str | None, str | None]]:
    testo = (SORGENTI / "bottoni.rs").read_text(encoding="utf-8")
    corpo = testo.split("pub const BUTTONS", 1)[1].split("];", 1)[0]
    voce = re.compile(r'\("(\w+)",\s*(?:Some\("([\w.]+)"\)|None),\s*(?:Some\("([^"]+)"\)|None)\)')
    return [(m.group(1), m.group(2), m.group(3)) for m in voce.finditer(corpo)]


# ------------------------------------------------------------------ la finestra (sorgenti Rust e Slint)
def test_ogni_bottone_lancia_un_comando_del_registro():
    bottoni = _bottoni()
    assert len(bottoni) >= 15
    for nome, comando, motivo in bottoni:
        assert (comando is None) != (motivo is None), nome
        if comando:
            assert comando in REGISTRO, f"il bottone {nome} lancia {comando}, che non c'e' nel registro"
        else:
            assert motivo == "a person is needed"   # THE COMMAND, regola 107
    comandi = {c for _, c, _ in bottoni if c}
    # le tre schermate: Controlla (il riassunto, la verifica, le correzioni automatiche), Problemi (con i verdetti
    # nella vista esperta), Prompt; e le impostazioni dietro l'ingranaggio
    assert {"projects.list", "projects.read", "projects.verify", "projects.add", "summary.read",
            "findings.list", "findings.read", "verdicts.add", "verdicts.delete", "fixes.list",
            "fixes.apply", "settings.read", "settings.change"} <= comandi
    # il prompt per Claude, la spiegazione a parole, i report PDF e TXT, il riepilogo, la lingua e la vista esperta
    assert {"prompt.list", "prompt.build", "findings.explain", "report.read", "report.write",
            "projects.dashboard", "preferences.read", "preferences.change"} <= comandi
    assert {n for n, c, _ in bottoni if c == "preferences.change"} == {"cambia_lingua", "cambia_esperta",
                                                                        "ricorda_finestra"}
    # aprire un documento e copiare negli appunti sono per una persona
    persona = {n for n, c, _ in bottoni if c is None}
    assert {"apri_documento", "apri_riepilogo", "copia_prompt", "copia_comando"} <= persona


def test_la_finestra_usa_solo_i_bottoni_della_tabella():
    nomi = {n for n, _, _ in _bottoni()}
    # tutto il Rust della finestra tranne la tabella stessa (viste.rs, prompt.rs, documenti.rs, ...)
    codice = "\n".join(f.read_text(encoding="utf-8") for f in sorted(SORGENTI.glob("*.rs")) if f.name != "bottoni.rs")
    usati = set(re.findall(r'comando\("(\w+)"\)', codice))
    assert usati and usati <= nomi, usati - nomi
    # ogni bottone con un comando e' usato davvero (quelli senza comando aprono un file o copiano)
    assert all(f'"{n}"' in codice for n, c, _ in _bottoni() if c)
    # nessun comando scritto a mano fuori dalla tabella
    assert not re.search(r'tcv::(?:esegui|leggi)\(\s*&?\[?\(?\s*"', codice)


def test_la_finestra_non_scrive_file():
    """THE COMMAND 2.13: ogni cambiamento e' il commit di un comando di tcv. Solo le foto di prova (--foto)
    scrivono un file, quello chiesto da chi le lancia."""
    vietati = re.compile(r"fs::write|File::create|OpenOptions|create_dir|remove_file|remove_dir|fs::rename|fs::copy")
    for f in SORGENTI.glob("*.rs"):
        testo = f.read_text(encoding="utf-8")
        codice = testo.split("#[cfg(test)]", 1)[0]   # le prove di Rust usano una cartella provvisoria
        trovati = vietati.findall(codice)
        if f.name == "foto.rs":
            assert trovati == ["File::create"], trovati
        else:
            assert not trovati, f"{f.name}: {trovati}"


def test_la_finestra_ha_tre_schermate_e_l_icona():
    """Controlla, Problemi, Prompt nella barra; le correzioni automatiche dentro Controlla; le impostazioni dietro
    l'ingranaggio. Le schermate di prima (cruscotto, verifica, risultati) non ci sono piu'."""
    viste = {f.stem for f in (UI / "viste").glob("*.slint")}
    assert viste == {"controlla", "problemi", "prompt", "correzioni", "impostazioni"}, viste
    laterale = (UI / "laterale.slint").read_text(encoding="utf-8")
    assert [m for m in re.findall(r'id: "(\w+)";', laterale)] == ["controlla", "problemi", "prompt"]
    principale = (UI / "principale.slint").read_text(encoding="utf-8")
    for vista in sorted(viste):
        assert f'Stato.vista == "{vista}"' in principale, vista
    assert 'icon: @image-url("../assets/icona.png")' in principale
    assert (RADICE / "finestra" / "assets" / "icona.ico").is_file()
    # target/ resta fuori da git
    assert "target/" in (RADICE / "finestra" / ".gitignore").read_text(encoding="utf-8").split()


def test_i_colori_sono_quelli_di_the_quant():
    """Nessun colore inventato: il rosso di THE WIDGET (#ff1f1f) e la tavolozza di THE QUANT."""
    assert "#ff1f1f" in (UI / "tema.slint").read_text(encoding="utf-8")
    for f in UI.rglob("*.slint"):
        colori = {c.lower() for c in re.findall(r"#[0-9a-fA-F]{6}(?:[0-9a-fA-F]{2})?\b", f.read_text(encoding="utf-8"))}
        assert colori <= TAVOLOZZA_THE_QUANT, f"{f.name}: colori che THE QUANT non ha {colori - TAVOLOZZA_THE_QUANT}"


# ------------------------------------------------------------------ tcv finestra
def test_senza_eseguibile_dice_come_costruirla(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("TCV_FINESTRA_EXE", str(tmp_path / "non-c-e.exe"))
    assert main(["finestra"]) == 1
    err = capsys.readouterr().err
    assert "non e' ancora costruita" in err and "cargo build --release --manifest-path" in err
    assert str(RADICE / "finestra" / "Cargo.toml") in err


def test_apre_la_finestra_con_il_python_di_tcv(tmp_path, monkeypatch, capsys):
    exe = tmp_path / finestra.ESEGUIBILE
    exe.write_bytes(b"")
    monkeypatch.setenv("TCV_FINESTRA_EXE", str(exe))
    lanciati = []

    class Finto:
        def __init__(self, args, **kw):
            lanciati.append((args, kw))

        def wait(self):
            return 0

    monkeypatch.setattr(finestra.subprocess, "Popen", Finto)
    assert main(["finestra"]) == 0
    assert "aperta la finestra" in capsys.readouterr().out
    args, kw = lanciati[0]
    assert args == [str(exe)]
    assert kw["env"]["TCV_FINESTRA_PYTHON"] == sys.executable
    pacchetto = Path(kw["env"]["TCV_FINESTRA_PERCORSO"])
    assert (pacchetto / "tcv" / "cli.py").is_file()
    assert kw["stdin"] == subprocess.DEVNULL
    if os.name == "nt":
        assert kw["creationflags"] & subprocess.DETACHED_PROCESS   # la finestra vive senza il terminale


def test_finestra_e_un_sottocomando_e_non_un_comando():
    """Aprire la finestra e' per una persona: non e' nel registro, e la riga «Not commands» lo dice."""
    assert not any(c.startswith("finestra") for c in REGISTRO)
    assert any(cosa == "usare la finestra" and "tcv finestra" in come for cosa, come in NON_COMANDI)


@pytest.mark.skipif(os.name != "nt" or not (shutil.which("powershell") or shutil.which("pwsh")),
                    reason="il menu Start c'e' solo su Windows")
def test_menu_start_scrive_il_collegamento(tmp_path, monkeypatch, capsys):
    exe = tmp_path / finestra.ESEGUIBILE
    exe.write_bytes(b"")
    monkeypatch.setenv("TCV_FINESTRA_EXE", str(exe))
    dove = tmp_path / "it's $HOME e `x`"   # apici, $ e backtick: arrivano a PowerShell come dati, non come codice
    assert main(["finestra", "--menu-start", "--cartella", str(dove)]) == 0
    lnk = dove / "THE CODE VERIFIER.lnk"
    assert lnk.is_file() and lnk.stat().st_size > 0
    assert f"scritto il collegamento {lnk}" in capsys.readouterr().out


def test_menu_start_senza_finestra_costruita(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("TCV_FINESTRA_EXE", str(tmp_path / "non-c-e.exe"))
    assert main(["finestra", "--menu-start", "--cartella", str(tmp_path / "menu")]) == 1
    assert not (tmp_path / "menu").exists()
    err = capsys.readouterr().err
    assert "cargo build" in err or "solo su Windows" in err


def test_il_collegamento_passa_python_e_pacchetto():
    a = finestra.argomenti_collegamento()
    assert a == f'--python "{sys.executable}" --percorso "{finestra.cartella_pacchetto()}"'


# ------------------------------------------------------------------ cio' che la finestra chiede ai comandi
@pytest.fixture
def progetto(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    d = tmp_path / "piccolo"
    d.mkdir()
    (d / "app.py").write_text("import os\n\n\ndef lancia():\n    os.system(input())\n", encoding="utf-8")
    ctx = carica(tmp_path)
    esegui(ctx, "projects.add", {"sorgente": str(d)})
    commit(ctx)
    return d


def test_progetti_read_dice_dove_stanno_i_dati(progetto, tmp_path):
    letto = esegui(carica(tmp_path), "projects.read", {"progetto": "piccolo"})["data"]
    pr = progetti.carica()[0][0]
    assert letto["dati"] == str(progetti.dati(pr))
    assert Path(letto["dati"]).parent == progetti.cartella() / "report"   # report fuori dal progetto


def test_i_verdetti_dei_report_fuori_valgono_alla_verifica(progetto, tmp_path, capsys):
    """La finestra salva i verdetti con --data <dati> (accanto ai report): la verifica dopo li applica."""
    assert main(["progetti", "verifica"]) == 0
    capsys.readouterr()
    dati = Path(esegui(carica(tmp_path), "projects.read", {"progetto": "piccolo"})["data"]["dati"])
    ctx = carica(dati)
    righe = esegui(ctx, "findings.list", {})["data"]
    assert righe, "la verifica del progetto piccolo deve trovare os.system(input())"
    scelto = next(r for r in righe if r["category"] == "security")
    esegui(ctx, "verdicts.add", {"risultato": scelto["id"], "verdetto": "false_positive",
                                      "motivo": "input() arriva solo da chi lancia il programma"})
    commit(ctx)
    assert (dati / ".tcv-reviews.json").is_file() and not (progetto / ".tcv-reviews.json").exists()
    ctx = carica(tmp_path)
    esegui(ctx, "projects.verify", {"progetto": "piccolo", "tutto": True})
    commit(ctx)
    report = json.loads((dati / "tcv-report" / "report.json").read_text(encoding="utf-8"))
    trovato = next(f for f in report["findings"] if f.get("id", f.get("fingerprint")) == scelto["id"])
    assert (trovato.get("review") or {}).get("verdict") == "false_positive"


def test_un_verdetto_rotto_fuori_non_ferma_la_verifica(progetto, tmp_path, capsys):
    assert main(["progetti", "verifica"]) == 0
    dati = Path(esegui(carica(tmp_path), "projects.read", {"progetto": "piccolo"})["data"]["dati"])
    (dati / ".tcv-reviews.json").write_text("{rotto", encoding="utf-8")
    ctx = carica(tmp_path)
    res = esegui(ctx, "projects.verify", {"progetto": "piccolo", "tutto": True})
    assert res["data"]["progetti"][0]["errore"] is None
