"""I file JavaScript scritti alla maniera di Windows: Opengrep li rilegge con a capo semplici, perche' una parte delle
sue regole li' non scatta mai."""

import json

from tcv.config import Config
from tcv.context import build_context
from tcv.runner import ProcResult
from tcv.tools import semgrep


def _finto(monkeypatch, chiamate, guasto=False):
    """Un Opengrep che trova `value=${` solo dove l'a capo e' semplice, come la regola vera delle pagine."""
    def run(cmd, cwd=None, **_):
        chiamate.append(cwd)
        if guasto and len(chiamate) > 1:
            return ProcResult(2, "", "rotto")
        letti = sorted(p for p in cwd.rglob("*") if p.is_file() and p.suffix in (".js", ".ts", ".py"))
        trovati = [{"check_id": "pagina", "path": str(p.relative_to(cwd)), "start": {"line": i, "col": 1},
                    "end": {"line": i, "col": 9}, "extra": {"severity": "WARNING", "message": "m", "metadata": {"cwe": ["CWE-79: x"]}}}
                   for p in letti for i, riga in enumerate(p.read_bytes().split(b"\n"), 1)
                   if b"value=${" in riga and not riga.endswith(b"\r")]
        dove = cmd[cmd.index("--output") + 1]
        with open(dove, "w", encoding="utf-8") as fh:
            json.dump({"results": trovati, "errors": [],
                       "paths": {"scanned": [str(p.relative_to(cwd)) for p in letti if p.name != "escluso.js"]}}, fh)
        return ProcResult(0, "", "")
    monkeypatch.setattr(semgrep, "run", run)


def _progetto(tmp_path):
    radice, lavoro = tmp_path / "p", tmp_path / "lavoro"
    (radice / "src").mkdir(parents=True)
    lavoro.mkdir()
    (radice / "src" / "win.js").write_bytes(b"const a = 1;\r\nx = `value=${q}`;\r\n")
    (radice / "src" / "escluso.js").write_bytes(b"x = `value=${q}`;\r\n")
    (radice / "lin.js").write_bytes(b"x = `value=${q}`;\n")
    (radice / "win.py").write_bytes(b"x = 'value=${q}'\r\n")
    return build_context(radice), lavoro


def test_i_file_di_windows_si_leggono_come_gli_altri(tmp_path, monkeypatch):
    ctx, lavoro = _progetto(tmp_path)
    chiamate: list = []
    _finto(monkeypatch, chiamate)
    trovati, _ = semgrep.Opengrep().scan("semgrep", ctx, Config(), lavoro)
    assert sorted((f.path, f.line) for f in trovati) == [("lin.js", 1), ("src/win.js", 2)]
    copia = chiamate[1]
    assert [p.relative_to(copia).as_posix() for p in copia.rglob("*") if p.is_file()] == ["src/win.js"]
    assert (ctx.root / "src" / "win.js").read_bytes().count(b"\r\n") == 2  # il file dell'utente non si tocca


def test_senza_file_di_windows_non_si_rilegge_niente(tmp_path, monkeypatch):
    (tmp_path / "p").mkdir()
    (tmp_path / "w").mkdir()
    (tmp_path / "p" / "a.js").write_bytes(b"x = `value=${q}`;\n")
    chiamate: list = []
    _finto(monkeypatch, chiamate)
    trovati, _ = semgrep.Opengrep().scan("semgrep", build_context(tmp_path / "p"), Config(), tmp_path / "w")
    assert len(trovati) == 1 and len(chiamate) == 1


def test_se_la_seconda_lettura_non_riesce_lo_si_dice(tmp_path, monkeypatch):
    ctx, lavoro = _progetto(tmp_path)
    _finto(monkeypatch, [], guasto=True)
    trovati, detto = semgrep.Opengrep().scan("semgrep", ctx, Config(), lavoro)
    assert [f.path for f in trovati] == ["lin.js"] and "a capo di Windows" in detto
