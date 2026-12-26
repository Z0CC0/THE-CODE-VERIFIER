"""`tcv claude installa`: rende THE CODE VERIFIER usabile da Claude Code in ogni sessione.

Copia la skill `the-code-verifier` (src/tcv/skill/SKILL.md) nella cartella delle
skill dell'utente (~/.claude/skills, o $CLAUDE_CONFIG_DIR/skills), scrivendoci
dove sta TCV su questo computer e con che comando si lancia. Da quel momento,
quando l'utente chiede di verificare o correggere un progetto, Claude sa dove
andare a prendere TCV e quali comandi usare.
"""

from __future__ import annotations

import os
import re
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


SEGNAPOSTO = ("{RADICE}", "{COMANDO}", "{MANUALE}")


def _modello() -> str:
    return resources.files("tcv").joinpath("skill/SKILL.md").read_text(encoding="utf-8")


def testo(root: Path | None = None) -> str:
    root = radice() if root is None else root
    dove = str(root) if root else "(installato con pip: nessuna cartella)"
    libro = manuale(root)
    return (_modello().replace("{RADICE}", dove).replace("{COMANDO}", comando(root))
            .replace("{MANUALE}", str(libro) if libro else "AGENTS.md"))


def stato_installata() -> tuple[str, Path]:
    """La skill installata in Claude Code rispetto a quella di questo TCV: "assente", "aggiornata", "vecchia"
    (il testo e' di un'altra versione: mancano comandi o regole), "spostata" (stesso testo, ma la cartella di TCV
    che indica non c'e' piu') o "altra" (al suo posto c'e' un'altra skill). Il confronto non guarda la cartella e
    il comando scritti dentro, che cambiano da computer a computer."""
    dest = cartella_skill() / NOME / "SKILL.md"
    try:
        installata = dest.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    except OSError:
        return "assente", dest
    if SEGNO not in installata:
        return "altra", dest
    pezzi = re.split("(" + "|".join(re.escape(x) for x in SEGNAPOSTO) + ")", _modello().replace("\r\n", "\n"))
    schema, visti = "", set()
    for pezzo in pezzi:
        if pezzo in SEGNAPOSTO:
            nome = pezzo.strip("{}")
            schema += f"(?P={nome})" if nome in visti else f"(?P<{nome}>[^\n]*)"
            visti.add(nome)
        else:
            schema += re.escape(pezzo)
    m = re.fullmatch(schema, installata)
    if not m:
        return "vecchia", dest
    dove = m.groupdict().get("RADICE") or ""
    if dove and not dove.startswith("(") and not Path(dove).is_dir():
        return "spostata", dest
    return "aggiornata", dest


def avviso_skill() -> str | None:
    """Una riga per la persona se la skill installata in Claude Code va aggiornata, con il comando; None se va bene
    (o se non e' installata: non tutti usano Claude Code)."""
    from tcv.prompt import lanciatore
    stato, dest = stato_installata()
    if stato == "vecchia":
        return tr("La skill di Claude Code ({file}) e' di un'altra versione di TCV: per aggiornarla {comando}",
                  file=dest, comando=f"{lanciatore()} claude installa")
    if stato == "spostata":
        return tr("La skill di Claude Code ({file}) indica una cartella di TCV che non c'e' piu': per aggiornarla "
                  "{comando}", file=dest, comando=f"{lanciatore()} claude installa")
    return None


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
