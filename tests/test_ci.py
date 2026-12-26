"""`tcv ci installa`: il workflow di TCV in un progetto, senza rete."""

import pytest

from tcv import __version__, ci, correzioni
from tcv.cli import main
from tcv.comandi import ErroreComando, carica, commit, esegui

SHA = "ab" * 20


class Finti(correzioni.Risolutori):
    def sha_del_tag(self, repo, tag):
        return SHA if (repo, tag) == (ci.REPO, f"v{__version__}") else None


def test_install_update_and_read(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(correzioni, "Risolutori", lambda root: Finti(root))
    assert main(["ci", "leggi", str(tmp_path)]) == 0 and "non c'e'" in capsys.readouterr().out
    assert main(["ci", "installa", str(tmp_path), "--fail-on", "high"]) == 0
    testo = (tmp_path / ci.PERCORSO).read_text(encoding="utf-8")
    assert f"uses: {ci.REPO}@{SHA} # v{__version__}" in testo and "fail-on: high" in testo
    assert "security-events: write" in testo and 'cron: "17 6 * * 1"' in testo and "fetch-depth: 0" in testo
    assert main(["ci", "installa", str(tmp_path)]) == 0  # di nuovo: lo aggiorna (senza soglia)
    assert "fail-on" not in (tmp_path / ci.PERCORSO).read_text(encoding="utf-8")
    capsys.readouterr()
    assert main(["ci", "leggi", str(tmp_path)]) == 0 and f"TCV {__version__}" in capsys.readouterr().out


def test_foreign_workflow_untouched_and_bad_threshold(tmp_path):
    ctx = carica(tmp_path)
    ctx.risolutori = Finti(tmp_path)
    with pytest.raises(ErroreComando, match="fail_on"):
        esegui(ctx, "ci.installa", {"fail_on": "tutto"})
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / ci.PERCORSO).write_text("name: mio\n", encoding="utf-8")
    with pytest.raises(ErroreComando, match="non e' di THE CODE VERIFIER"):
        esegui(carica(tmp_path), "ci.installa", {})
    assert (tmp_path / ci.PERCORSO).read_text(encoding="utf-8") == "name: mio\n"


def test_tag_when_the_sha_cannot_be_asked(tmp_path):
    ctx = carica(tmp_path)
    ctx.risolutori = type("Nessuno", (Finti,), {"sha_del_tag": lambda self, r, t: None})(tmp_path)
    res = esegui(ctx, "ci.installa", {})
    commit(ctx)
    assert "non trovato con git" in res["text"]
    assert f"uses: {ci.REPO}@v{__version__}" in (tmp_path / ci.PERCORSO).read_text(encoding="utf-8")


@pytest.mark.parametrize("nome", ["README.md", "README.en.md"])
def test_esempio_del_readme_bloccato(nome):
    """1.1.5, punto 71: l'esempio del workflow usava actions/checkout@v5 e THE-CODE-VERIFIER@main, cioe' proprio cio'
    che TCV segnala negli altri progetti (unpinned-uses). Ora il checkout e' quello di `tcv ci` (SHA) e TCV un tag."""
    import re
    from pathlib import Path

    testo = (Path(__file__).resolve().parents[1] / nome).read_text(encoding="utf-8")
    blocco = testo.split("# .github/workflows/tcv.yml", 1)[1].split("```", 1)[0]
    usi = re.findall(r"uses:\s*(\S+)", blocco)
    assert usi[0] == ci.CHECKOUT.split(" #")[0] and "persist-credentials: false" in blocco
    assert re.fullmatch(re.escape(ci.REPO) + r"@v\d+\.\d+\.\d+", usi[1]), usi
    assert "@main" not in "".join(usi)
