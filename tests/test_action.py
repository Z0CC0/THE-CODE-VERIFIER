"""action.yml: GitHub evaluates ${{ }} expressions even inside descriptions."""

import re
from pathlib import Path

ACTION = Path(__file__).resolve().parents[1] / "action.yml"


def test_no_expressions_in_input_descriptions():
    bad = [line.strip() for line in ACTION.read_text(encoding="utf-8").splitlines()
           if re.match(r"\s+description:", line) and "${{" in line]
    assert bad == []
