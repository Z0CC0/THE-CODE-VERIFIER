"""`tcv claude installa`: la skill che rende TCV usabile da Claude Code."""

import re
from pathlib import Path

import pytest

from tcv import claude
from tcv.cli import main

ROOT = Path(__file__).resolve().parents[1]


def test_install_show_remove(capsys):
    assert main(["claude", "installa"]) == 0
    dest = claude.cartella_skill() / "the-code-verifier" / "SKILL.md"
    testo = dest.read_text(encoding="utf-8")
    assert testo.startswith("---\nname: the-code-verifier\ndescription: ")
    assert str(ROOT) in testo and "tcv.cmd" in testo or "tcv.sh" in testo
    assert "{RADICE}" not in testo and "{COMANDO}" not in testo
    assert "Skill installata:" in capsys.readouterr().out
    assert main(["claude", "installa"]) == 0  # di nuovo: aggiorna
    assert main(["claude", "mostra"]) == 0 and "## The actions" in capsys.readouterr().out
    assert main(["claude", "togli"]) == 0 and not dest.parent.exists()


def test_foreign_skill_is_not_overwritten():
    dest = claude.cartella_skill() / "the-code-verifier" / "SKILL.md"
    dest.parent.mkdir(parents=True)
    dest.write_text("---\nname: altra\n---\n", encoding="utf-8")
    with pytest.raises(ValueError, match="non e' la skill di THE CODE VERIFIER"):
        claude.installa()
    assert claude.togli() is None and dest.exists()


def test_skill_commands_exist():
    """Ogni comando citato nella skill esiste davvero."""
    from tcv.cli import build_parser
    from tcv.comandi import REGISTRO
    testo = claude.testo(ROOT)
    for cid in set(re.findall(r"\btcv ([a-z]+\.[a-z_]+)\b", testo)):
        assert cid in REGISTRO, cid
    sotto = set(build_parser()._subparsers._group_actions[0].choices)
    for verbo in set(re.findall(r"^tcv ([a-z]+) ", testo, re.M)) - {"py"}:
        assert verbo in sotto, verbo


def test_package_data_and_frontmatter():
    from importlib import resources
    modello = resources.files("tcv").joinpath("skill/SKILL.md").read_text(encoding="utf-8")
    fm = modello.split("---")[1]
    assert re.search(r"^name: the-code-verifier$", fm, re.M) and len(re.search(r"^description: (.+)$", fm, re.M)[1]) < 1024


def test_la_skill_avvisa_del_tempo():
    """1.1.5, punto 71: la skill non diceva che una verifica completa dura piu' dei 2 minuti del terminale di Claude
    Code (il comando veniva fermato a meta'). Ora lo dice, con i modi giusti."""
    testo = claude.testo(ROOT)
    assert "2 minutes" in testo and "run_in_background" in testo and "600000" in testo
    assert "--changed" in testo and "--files" in testo


def test_la_skill_dice_dell_hook_solo_se_chiesto():
    """1.1.5, punto 67: la skill spiega l'hook di Claude Code, da installare solo se l'utente lo chiede."""
    testo = claude.testo(ROOT)
    assert "tcv claude hook install <project>" in testo and "Only if the user asks for it" in testo
    assert "tcv claude hook uninstall" in testo
