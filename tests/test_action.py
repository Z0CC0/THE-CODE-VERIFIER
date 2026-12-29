"""action.yml: GitHub evaluates ${{ }} expressions even inside descriptions."""

import json
import re
import subprocess
import sys
import textwrap
from pathlib import Path

ACTION = Path(__file__).resolve().parents[1] / "action.yml"


def test_no_expressions_in_input_descriptions():
    bad = [line.strip() for line in ACTION.read_text(encoding="utf-8").splitlines()
           if re.match(r"\s+description:", line) and "${{" in line]
    assert bad == []


def _uscite(tmp_path, punteggi: dict) -> dict[str, str]:
    """Le uscite che il passo Scansione scrive per questi punteggi: gira il Python scritto dentro action.yml."""
    corpo = re.search(r"<<'EOF'\n(.*?)\n\s*EOF\n", ACTION.read_text(encoding="utf-8"), re.S)
    assert corpo
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"scores": punteggi, "summary": {"active": 2}}), encoding="utf-8")
    r = subprocess.run([sys.executable, "-c", textwrap.dedent(corpo.group(1)), str(report)], capture_output=True, text=True,
                       check=True)
    return dict(riga.split("=", 1) for riga in r.stdout.splitlines())


def test_uscite_del_voto(tmp_path):
    """security e' vuota quando il voto non e' valutabile (mai «None»), e security-state dice quanto vale."""
    assert _uscite(tmp_path, {"security": 85, "security_state": "partial", "quality": 70}) == {
        "security": "85", "security-state": "partial", "quality": "70", "active": "2"}
    assert _uscite(tmp_path, {"security": None, "security_state": "none", "quality": 70})["security"] == ""
    assert _uscite(tmp_path, {"security": 0, "quality": 70})["security"] == "0"


def test_require_auto_spento_di_suo():
    testo = ACTION.read_text(encoding="utf-8")
    ingresso = re.search(r"\n  require:\n(?:    .*\n)+", testo)
    assert ingresso and 'default: ""' in ingresso.group(0) and "auto" in ingresso.group(0)
