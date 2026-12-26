"""1.1.5, punto 68: l'estensione di VS Code al salvataggio usa gli strumenti veloci, gli stessi dell'hook dei commit
e dell'hook di Claude Code. L'elenco sta in due lingue (TypeScript e Python): questo collaudo li tiene uguali."""

from __future__ import annotations

import json
import re
from pathlib import Path

from tcv.hooks import FAST_TOOLS

VSCODE = Path(__file__).resolve().parents[1] / "vscode"


def test_strumenti_veloci_uguali_nell_estensione():
    ts = (VSCODE / "src" / "comando.ts").read_text(encoding="utf-8")
    m = re.search(r'export const STRUMENTI_VELOCI =\s*"([^"]+)"', ts)
    assert m and m[1] == FAST_TOOLS
    imp = json.loads((VSCODE / "package.json").read_text(encoding="utf-8"))["contributes"]["configuration"]
    descrizione = imp["properties"]["tcv.strumentiAlSalvataggio"]["markdownDescription"]
    assert f"`{FAST_TOOLS}`" in descrizione


def test_comando_per_la_verifica_completa():
    pkg = json.loads((VSCODE / "package.json").read_text(encoding="utf-8"))
    assert "tcv.verificaProgetto" in {c["command"] for c in pkg["contributes"]["commands"]}
    assert "verificaProgetto" in (VSCODE / "src" / "extension.ts").read_text(encoding="utf-8")
