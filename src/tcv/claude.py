"""`tcv claude installa`: rende THE CODE VERIFIER usabile da Claude Code in ogni sessione.

Copia la skill `the-code-verifier` (src/tcv/skill/SKILL.md) nella cartella delle
skill dell'utente (~/.claude/skills, o $CLAUDE_CONFIG_DIR/skills), scrivendoci
dove sta TCV su questo computer e con che comando si lancia. Da quel momento,
quando l'utente chiede di verificare o correggere un progetto, Claude sa dove
andare a prendere TCV e quali comandi usare.
"""

from __future__ import annotations

import os
import shutil
import sys
from importlib import resources
from pathlib import Path

from tcv.lingua import tr

NOME = "the-code-verifier"
SEGNO = "name: the-code-verifier"


def cartella_skill() -> Path:
    if os.environ.get("TCV_SKILLS_DIR"):
        return Path(os.environ["TCV_SKILLS_DIR"]).expanduser()
    base = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude").expanduser()
    return base / "skills"


def radice() -> Path | None:
    """La cartella del repository di TCV, se TCV gira da li' (con i lanciatori accanto)."""
    root = Path(__file__).resolve().parents[2]
    return root if (root / "tcv.cmd").is_file() and (root / "AGENTS.md").is_file() else None


def comando(root: Path | None) -> str:
    if root is None:
        return tr("`tcv` (installato con pip)")
    if sys.platform.startswith("win"):
        return f'`"{root / "tcv.cmd"}"` (in PowerShell: `& "{root / "tcv.cmd"}"`)'
    return f'`"{root / "tcv.sh"}"`'


def _copia_nel_pacchetto() -> Path:
    return Path(__file__).resolve().parent / "AGENTS.md"


def manuale(root: Path | None = None) -> Path | None:
    """AGENTS.md, il manuale di tutti i comandi: accanto ai lanciatori nel repository, altrimenti la copia che
    l'installazione con pip mette nel pacchetto (`tcv/AGENTS.md`, la scrive setup.py)."""
    root = radice() if root is None else root
    if root is not None:
        return root / "AGENTS.md"
    copia = _copia_nel_pacchetto()
    return copia if copia.is_file() else None


def _modello() -> str:
    return resources.files("tcv").joinpath("skill/SKILL.md").read_text(encoding="utf-8")


def testo(root: Path | None = None) -> str:
    root = radice() if root is None else root
    dove = str(root) if root else "(installato con pip: nessuna cartella)"
    libro = manuale(root)
    return (_modello().replace("{RADICE}", dove).replace("{COMANDO}", comando(root))
            .replace("{MANUALE}", str(libro) if libro else "AGENTS.md"))


def installa(root: Path | None = None) -> Path:
    dest = cartella_skill() / NOME / "SKILL.md"
    if dest.is_file() and SEGNO not in dest.read_text(encoding="utf-8", errors="replace"):
        raise ValueError(tr("{cartella} esiste e non e' la skill di THE CODE VERIFIER: non lo tocco", cartella=dest))
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(testo(root), encoding="utf-8", newline="\n")
    return dest


def togli() -> Path | None:
    cartella = cartella_skill() / NOME
    skill = cartella / "SKILL.md"
    if not skill.is_file() or SEGNO not in skill.read_text(encoding="utf-8", errors="replace"):
        return None
    shutil.rmtree(cartella)
    return cartella
