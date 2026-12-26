"""I file e gli strumenti che la scansione perdeva senza dirlo (falsa sicurezza): ognuno ora finisce fra le lacune
di copertura (`coverage_gaps`) o gli avvisi (`warnings`) del report, con cosa fare.

Ogni collaudo costruisce il suo progetto finto in tmp_path. Quelli che usano uno strumento vero (bandit, mypy,
vulture, osv-scanner, actionlint) si saltano se manca; trivy, osv-scanner e actionlint li prende la fixture
strumenti_veri, in sola lettura, dalla cartella degli strumenti di TCV.
"""

import json
import os
import sys
from pathlib import Path

import pytest

from tcv import letture, lingua
from tcv.context import NON_LETTO_SINTASSI, build_context
from tcv.engine import ScanResult, scan
from tcv.models import ToolState
from tcv.runner import first_line, which

WINDOWS = sys.platform == "win32"
solo_windows = pytest.mark.skipif(not WINDOWS, reason="junction, file bloccati e percorsi lunghi sono di Windows")
# Costruito qui perche' nessuno scanner (ne' GitHub) veda un token in questo file.
TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"  # tcv: ignore[B105] valore finto per il collaudo
# Sintassi di Python 3.14 (PEP 758: except senza parentesi), non valida per il Python 3.12 di TCV.
PY314 = "def f(x):\n    try:\n        return int(x)\n    except ValueError, TypeError:\n        return 0\n"


def _gap(result, *parole) -> str:
    """La lacuna che contiene tutte le parole (errore chiaro se non c'e')."""
    trovate = [g for g in result.coverage_gaps() if all(p in g for p in parole)]
    assert trovate, f"nessuna lacuna con {parole}: {result.coverage_gaps()}"
    return trovate[0]


def _run(result, nome):
    return next(r for r in result.runs if r.name == nome)


def _serve(programma: str) -> None:
    """Salta il collaudo se manca lo strumento. Al momento del collaudo, non alla raccolta: conftest cambia
    TCV_TOOLS_DIR e TCV_TOOLS_READONLY_DIR (fixture strumenti_veri) solo durante il collaudo."""
    if not which(programma):
        pytest.skip(f"{programma} non installato (ne' nel PATH ne' nella cartella degli strumenti di TCV)")


# ---------------------------------------------------------------- 16: sintassi di un Python piu' nuovo

def test_file_con_sintassi_nuova_finiscono_fra_le_lacune(tmp_path):
    (tmp_path / "nuovo.py").write_text(PY314, encoding="utf-8")
    (tmp_path / "vecchio.py").write_text("def g():\n    return 1\n", encoding="utf-8")
    r = scan(tmp_path, only=["complexity", "logic", "flow"], cache=False)
    assert all(run.state is ToolState.OK for run in r.runs)
    gap = _gap(r, "nuovo.py (riga 4)", "complexity", "flow", "logic", letture.versione_python())
    assert "vecchio.py" not in gap and "Cosa fare" in gap


def test_bandit_errori_di_lettura_vanno_fra_le_lacune(tmp_path):
    """bandit mette i file che non legge in `errors`, che TCV prima ignorava."""
    from tcv.tools.bandit import parse
    ctx = build_context(tmp_path)
    dati = {"results": [], "errors": [{"filename": f".{os.sep}nuovo.py", "reason": "syntax error while parsing AST from file"},
                                      {"filename": "./altro.py", "reason": "Exception while scanning file"}]}
    assert parse(json.dumps(dati), ctx) == []
    assert ctx.non_letti_di("bandit") == {"nuovo.py": (NON_LETTO_SINTASSI, ""),
                                          "altro.py": ("altro", "Exception while scanning file")}


def test_bandit_vero_dice_i_file_che_non_legge(tmp_path, strumenti_veri):
    _serve("bandit")
    (tmp_path / "nuovo.py").write_text("import subprocess\n" + PY314, encoding="utf-8")
    (tmp_path / "vecchio.py").write_text("import subprocess\nsubprocess.call(input(), shell=True)\n", encoding="utf-8")
    r = scan(tmp_path, only=["bandit"], cache=False)
    assert _run(r, "bandit").state is ToolState.OK and "1" in _run(r, "bandit").detail
    assert "nuovo.py" in _gap(r, "bandit", "Python")


def test_le_lacune_dei_file_tornano_anche_dalla_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("TCV_CACHE", "1")
    (tmp_path / "nuovo.py").write_text(PY314, encoding="utf-8")
    prima = scan(tmp_path, only=["complexity"], cache=True)
    dopo = scan(tmp_path, only=["complexity"], cache=True)
    assert "cache" in _run(dopo, "complexity").detail
    assert dopo.coverage_gaps() == prima.coverage_gaps() and _gap(dopo, "nuovo.py")
    assert not [f for f in dopo.findings if f.rule_id.startswith("tcv-non-letto")]  # le voci della cache restano li'


def test_report_riletto_in_inglese(tmp_path):
    (tmp_path / "nuovo.py").write_text(PY314, encoding="utf-8")
    r = scan(tmp_path, only=["complexity"], cache=False)
    salvato = tmp_path / "report.json"
    salvato.write_text(json.dumps(r.to_dict(), ensure_ascii=False), encoding="utf-8")
    assert "File Python non letti" in r.to_dict()["coverage_gaps"][0]
    lingua.imposta("en")
    try:
        riletto = ScanResult.from_report(json.loads(salvato.read_text(encoding="utf-8")), tmp_path)
        assert riletto.coverage_gaps()[0].startswith("Python files not read by complexity (1)")
    finally:
        lingua.imposta(None)


# ---------------------------------------------------------------- 17: percorsi oltre i 260 caratteri

def _scrivi_lungo(percorso: Path, testo: str) -> None:
    lungo = letture.percorso_lungo(percorso, sempre=True)
    os.makedirs(os.path.dirname(lungo), exist_ok=True)
    with open(lungo, "w", encoding="utf-8") as fh:
        fh.write(testo)


@solo_windows
def test_file_con_percorsi_lunghi_letti_e_segnalati(tmp_path, monkeypatch):
    monkeypatch.setattr(letture, "percorsi_lunghi_attivi", lambda: False)
    profondo = tmp_path.joinpath(*[f"cartella_annidata_numero_{i:02d}" for i in range(8)])
    _scrivi_lungo(profondo / "conf.py", f'github_token = "{TOKEN}"\n')
    (tmp_path / "vicino.py").write_text("x = 1\n", encoding="utf-8")
    assert len(str(profondo / "conf.py")) >= letture.MAX_PATH
    ctx = build_context(tmp_path)
    rel = ctx.rel(profondo / "conf.py")
    assert rel in ctx.files and ctx.lunghi == [rel]
    r = scan(tmp_path, only=["secrets"], cache=False)
    assert [f.path for f in r.findings] == [rel]  # letto dallo strumento interno
    assert "LongPathsEnabled" in _gap(r, "260")
    from tcv.engine import _vista_esterni
    assert rel not in _vista_esterni(ctx).files and "vicino.py" in _vista_esterni(ctx).files


@solo_windows
def test_percorsi_lunghi_attivi_niente_lacuna(tmp_path, monkeypatch):
    monkeypatch.setattr(letture, "percorsi_lunghi_attivi", lambda: True)
    _scrivi_lungo(tmp_path.joinpath(*[f"cartella_annidata_numero_{i:02d}" for i in range(8)]) / "a.py", "x = 1\n")
    r = scan(tmp_path, only=["complexity"], cache=False)
    assert not [g for g in r.coverage_gaps() if "260" in g]


# ---------------------------------------------------------------- 18: junction e link simbolici

def _junction(destinazione: Path, collegamento: Path) -> None:
    import _winapi
    _winapi.CreateJunction(str(destinazione), str(collegamento))


@solo_windows
def test_junction_non_seguite_e_dette_negli_avvisi(tmp_path):
    fuori, progetto = tmp_path / "fuori", tmp_path / "progetto"
    (fuori / "dir").mkdir(parents=True)
    (progetto / "src").mkdir(parents=True)
    (fuori / "dir" / "segreto_fuori.py").write_text(f'github_token = "{TOKEN}"\n', encoding="utf-8")
    (progetto / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")
    _junction(fuori / "dir", progetto / "giunzione")
    _junction(progetto, progetto / "src" / "ciclo")  # il progetto dentro se stesso
    ctx = build_context(progetto)
    assert ctx.files == ["src/a.py"]
    r = scan(progetto, only=["secrets"], cache=False)
    assert r.findings == []
    avviso = next(str(w) for w in r.warnings if "junction" in str(w))
    assert "giunzione (porta fuori dal progetto)" in avviso and "src/ciclo (porta a ., dentro il progetto)" in avviso
    assert str(fuori) not in avviso  # niente percorsi di altre cartelle in un report da condividere


@solo_windows
def test_strumenti_esterni_non_seguono_le_junction(tmp_path, strumenti_veri):
    """bandit visita la cartella da solo: senza le esclusioni seguiva la junction (e il ciclo) all'infinito."""
    _serve("bandit")
    fuori, progetto = tmp_path / "fuori", tmp_path / "progetto"
    fuori.mkdir()
    progetto.mkdir()
    (fuori / "b.py").write_text("import subprocess\nsubprocess.call(input(), shell=True)\n", encoding="utf-8")
    (progetto / "a.py").write_text("x = 1\n", encoding="utf-8")
    _junction(fuori, progetto / "giunzione")
    r = scan(progetto, only=["bandit"], cache=False)
    assert _run(r, "bandit").state is ToolState.OK
    assert [f.path for f in r.findings] == []


@solo_windows
def test_copia_locale_salta_le_junction(tmp_path):
    from tcv.progetti import copia_locale
    fuori, progetto = tmp_path / "fuori", tmp_path / "progetto"
    fuori.mkdir()
    progetto.mkdir()
    (fuori / "segreto.py").write_text("x = 1\n", encoding="utf-8")
    (progetto / "a.py").write_text("x = 1\n", encoding="utf-8")
    _junction(fuori, progetto / "giunzione")
    saltati: list[str] = []
    copia = copia_locale(progetto, saltati)
    try:
        assert (copia / "a.py").is_file() and not (copia / "giunzione").exists()
        assert saltati == ["giunzione"]
    finally:
        import shutil
        shutil.rmtree(copia, ignore_errors=True)


# ---------------------------------------------------------------- 19: file aperti in esclusiva da un altro programma

class _Bloccato:
    """Il file aperto con condivisione 0, come fa un programma che lo tiene in esclusiva."""

    def __init__(self, percorso: Path):
        import ctypes
        from ctypes import wintypes
        self._k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._k32.CreateFileW.restype = wintypes.HANDLE
        self._k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                                          wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        self._h = self._k32.CreateFileW(str(percorso), 0x80000000, 0, None, 3, 0x80, None)
        assert self._h != wintypes.HANDLE(-1).value, ctypes.get_last_error()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self._k32.CloseHandle(self._h)


@solo_windows
def test_file_bloccato_escluso_e_detto(tmp_path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "aperto.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    with _Bloccato(tmp_path / "pkg" / "aperto.py"):
        ctx = build_context(tmp_path)
        assert ctx.files == ["app.py"]
        assert [rel for rel, _ in ctx.illeggibili] == ["pkg/aperto.py"]
        r = scan(tmp_path, only=["complexity", "secrets"], cache=False)
    assert "pkg/aperto.py (aperto in esclusiva da un altro programma)" in _gap(r, "non si aprono")
    from tcv.config import Config
    from tcv.engine import _esclusioni_della_visita
    assert "pkg/aperto.py" in _esclusioni_della_visita(Config(), ctx).exclude


@solo_windows
def test_file_bloccato_non_fa_fallire_gli_esterni(tmp_path, strumenti_veri):
    """vulture falliva del tutto (PermissionError) per un solo file aperto in esclusiva."""
    _serve("vulture")
    (tmp_path / "aperto.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("import os\n\ndef mai_usata():\n    return os.sep\n", encoding="utf-8")
    with _Bloccato(tmp_path / "aperto.py"):
        r = scan(tmp_path, only=["vulture"], cache=False)
    assert _run(r, "vulture").state is ToolState.OK, _run(r, "vulture").detail


def test_first_line_di_un_errore_python_e_l_ultima_del_traceback():
    testo = ('Traceback (most recent call last):\n  File "x.py", line 1, in <module>\n    open("a")\n'
             "PermissionError: [Errno 13] Permission denied: 'a'\n")
    assert first_line(testo) == "PermissionError: [Errno 13] Permission denied: 'a'"
    assert first_line("errore semplice\naltro\n") == "errore semplice"
    catena = testo + "\nDuring handling of the above exception, another exception occurred:\n\n" + \
        'Traceback (most recent call last):\n  File "y.py", line 2\nRuntimeError: secondo\n'
    assert first_line(catena) == "RuntimeError: secondo"


# ---------------------------------------------------------------- 20: file di dipendenze in UTF-16

REQ = "django==2.0.0\ngit+https://github.com/x/y.git\nrequests==2.19.0\n--index-url http://pypi.example.com/simple\n"


def test_lettore_comune_riconosce_il_bom(tmp_path):
    for codifica in ("utf-16", "utf-8-sig", "utf-32", "utf-8"):
        f = tmp_path / f"r-{codifica}.txt"
        f.write_bytes("riga uno\r\nriga due\n".encode(codifica))  # con il BOM, tranne utf-8
        assert letture.leggi_come_testo(f) == "riga uno\nriga due\n"
    binario = tmp_path / "b.bin"
    binario.write_bytes(b"\x00\x01abc")
    assert letture.leggi_testo(binario) is None


def test_manifest_utf16_letti_dagli_strumenti_interni(tmp_path):
    (tmp_path / "requirements.txt").write_text(REQ, encoding="utf-16")
    r = scan(tmp_path, only=["supplychain", "dependencies"], cache=False)
    regole = sorted((f.rule_id, f.line) for f in r.findings if f.tool == "supplychain")
    assert ("indice-non-ufficiale", 4) in regole
    assert not [x for x in regole if x[0] == "unpinned-requirement"]  # prima: righe di caratteri a caso
    assert _run(r, "dependencies").detail.startswith("2 dipendenze")


def test_osv_scanner_legge_i_manifest_utf16_da_una_copia(tmp_path, strumenti_veri):
    _serve("osv-scanner")
    (tmp_path / "requirements.txt").write_text("django==2.0.0\n", encoding="utf-16")
    r = scan(tmp_path, only=["osv-scanner"], cache=False)
    osv = _run(r, "osv-scanner")
    assert osv.state is ToolState.OK and "requirements.txt" in osv.detail
    assert r.findings and {f.path for f in r.findings} == {"requirements.txt"}


# ---------------------------------------------------------------- 21: mypy e moduli con lo stesso nome

@pytest.mark.parametrize("file", [("app/main.py", "strumenti/main.py"), ("main.py", "src/main.py")])
def test_mypy_con_due_main(tmp_path, file, strumenti_veri):
    _serve("mypy")
    for rel in file:
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("def f(n: int) -> int:\n    return n\n\n\nf('x')\n", encoding="utf-8")
    r = scan(tmp_path, only=["mypy"], cache=False)
    assert _run(r, "mypy").state is ToolState.OK, _run(r, "mypy").detail
    assert sorted(f.path for f in r.findings) == sorted(file)
    assert not [g for g in r.coverage_gaps() if "mypy" in g]


# ---------------------------------------------------------------- 22: strumenti chiesti e saltati

def test_trivy_immagini_senza_docker(tmp_path, monkeypatch):
    from tcv.tools import base, trivy
    monkeypatch.setattr(trivy.TrivyImmagini, "executable", lambda self: "C:/finto/trivy.exe")
    monkeypatch.setattr(trivy, "which", lambda *nomi: None)
    monkeypatch.setattr(base, "which", lambda *nomi: None)
    strumento = trivy.TrivyImmagini()
    assert strumento.availability()[0] is ToolState.MISSING
    assert "Docker" in strumento.install_hint()
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    r = scan(tmp_path, only=["trivy-immagini"], immagini=["alpine:3.10"], cache=False)
    assert _run(r, "trivy-immagini").state is ToolState.SKIPPED
    assert "Docker" in _gap(r, "trivy-immagini: chiesto ma non eseguito")


def test_strumento_chiesto_senza_niente_da_controllare_non_e_una_lacuna(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    r = scan(tmp_path, only=["shellcheck"], cache=False)
    assert _run(r, "shellcheck").state is not ToolState.OK
    assert not [g for g in r.coverage_gaps() if "chiesto ma non eseguito" in g]


# ---------------------------------------------------------------- 23: limiti dello strumento dei segreti

def test_segreti_file_grandi_e_righe_lunghe_contati(tmp_path):
    (tmp_path / "grande.py").write_text(f'TOKEN = "{TOKEN}"\n' + "# riempitivo\n" * 90000, encoding="utf-8",
                                       newline="\n")  # stessa dimensione su ogni sistema
    (tmp_path / "minificato.js").write_text("var a=1;" * 400 + f'var t="{TOKEN}";\n', encoding="utf-8")
    r = scan(tmp_path, only=["secrets"], cache=False)
    dettaglio = _run(r, "secrets").detail
    assert "file oltre 1 MB non letti: 1" in dettaglio and "righe oltre 2000 caratteri: 1" in dettaglio
    assert "grande.py (1.2 MB)" in _gap(r, "secrets", "dimensione")
    assert "minificato.js (righe lunghe: 1)" in _gap(r, "secrets", "2000")


# ---------------------------------------------------------------- 24: actionlint fuori da un repository git

WORKFLOW = ("on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: echo ${{ github.event.issue.title }}\n")


def test_actionlint_riceve_i_file_dei_workflow(tmp_path, monkeypatch):
    from tcv.config import Config
    from tcv.runner import ProcResult
    from tcv.tools import actionlint
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / ".github" / "workflows" / "ci.yml").write_text(WORKFLOW, encoding="utf-8")
    (tmp_path / ".github" / "workflows" / "rilascio.yaml").write_text(WORKFLOW, encoding="utf-8")
    (tmp_path / ".github" / "dependabot.yml").write_text("version: 2\n", encoding="utf-8")
    visti = []

    def finto(cmd, **_):
        visti.append(cmd)
        return ProcResult(0, "[]", "")
    monkeypatch.setattr(actionlint, "run", finto)
    actionlint.Actionlint().scan("actionlint", build_context(tmp_path), Config(), tmp_path)
    assert visti[0][-2:] == [".github/workflows/ci.yml", ".github/workflows/rilascio.yaml"]


def test_actionlint_vero_fuori_da_git(tmp_path, strumenti_veri):
    _serve("actionlint")
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / ".github" / "workflows" / "ci.yml").write_text(WORKFLOW, encoding="utf-8")
    r = scan(tmp_path, only=["actionlint"], cache=False)
    assert _run(r, "actionlint").state is ToolState.OK, _run(r, "actionlint").detail
    assert [(f.path, f.line) for f in r.findings] == [(".github/workflows/ci.yml", 6)]


# ---------------------------------------------------------------- dopo l'unione dei rami della 1.1.2

@solo_windows
def test_le_altre_visite_non_seguono_le_junction(tmp_path):
    """La copia provvisoria delle correzioni AI e la sorveglianza di `tcv watch` saltano le junction come la
    scansione."""
    from tcv import correzioni_ai, osserva
    fuori, progetto = tmp_path / "fuori", tmp_path / "progetto"
    fuori.mkdir()
    progetto.mkdir()
    (fuori / "estraneo.py").write_text("x = 1\n", encoding="utf-8")
    (progetto / "mio.py").write_text("y = 2\n", encoding="utf-8")
    _junction(fuori, progetto / "collegata")
    _junction(progetto, progetto / "ciclo")
    assert set(osserva.impronte(progetto)) == {"mio.py"}
    copia = tmp_path / "copia"
    correzioni_ai.copia_progetto(progetto, copia)
    assert sorted(p.relative_to(copia).as_posix() for p in copia.rglob("*") if p.is_file()) == ["mio.py"]


def test_trivy_immagini_non_fidato_senza_configurazioni_del_progetto(tmp_path, monkeypatch):
    """Con --untrusted anche le immagini ignorano il .trivyignore e il trivy.yaml del progetto."""
    from tcv.config import Config
    from tcv.tools import trivy
    chiamate = []

    class Esito:
        returncode, stderr, timed_out = 1, "no", False

    monkeypatch.setattr(trivy, "run", lambda cmd, **kw: chiamate.append(cmd) or Esito())
    strumento = trivy.TrivyImmagini()
    strumento._immagini = ["alpine:3.10"]
    ctx = build_context(tmp_path)
    for non_fidato in (False, True):
        cfg = Config()
        cfg.untrusted = non_fidato
        with pytest.raises(Exception):
            strumento.scan("trivy", ctx, cfg, tmp_path)
    fidato, non_fidato = chiamate
    assert "--ignorefile" not in fidato and "--config" not in fidato
    assert "--ignorefile" in non_fidato and "--config" in non_fidato


def test_eslint_non_fidato_ignora_i_commenti_del_progetto(tmp_path, monkeypatch):
    """Con --untrusted i commenti /* eslint-disable */ del progetto non spengono le regole di TCV."""
    from tcv.config import Config
    from tcv.tools import extra
    chiamate = []

    class Esito:
        returncode, stdout, stderr, timed_out = 0, "[]", "", False

    monkeypatch.setattr(extra, "run", lambda cmd, **kw: chiamate.append(cmd) or Esito())
    monkeypatch.setattr(extra, "_eslint_ts", lambda: None)
    monkeypatch.setattr(extra, "_eslint_almeno_9", lambda exe: None)
    monkeypatch.setattr(extra, "which", lambda *nomi: "C:/finto/eslint.cmd")
    (tmp_path / "a.js").write_text("/* eslint-disable */\neval(x)\n", encoding="utf-8")
    ctx = build_context(tmp_path)
    for non_fidato in (False, True):
        cfg = Config()
        cfg.untrusted = non_fidato
        extra.ESLint().scan("eslint", ctx, cfg, tmp_path)
    assert "--no-inline-config" not in chiamate[0]
    assert "--no-inline-config" in chiamate[1]


def test_docker_assente_in_inglese(monkeypatch):
    from tcv.tools import trivy
    monkeypatch.setattr(trivy, "which", lambda *nomi: None)
    lingua.imposta("en")
    try:
        motivo = trivy.docker_assente(lingua.tr("la scansione di ZAP"))
    finally:
        lingua.imposta(None)
    assert motivo.startswith("Docker is not on this computer: the ZAP scan cannot be done")
