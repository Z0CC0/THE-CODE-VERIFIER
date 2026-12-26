"""Installazione e aggiornamento degli strumenti esterni (1.1.3): ogni caso costruito in tmp_path, niente rete."""

from __future__ import annotations

import json
from pathlib import Path

from tcv.config import Config
from tcv.context import build_context
from tcv.runner import ProcResult


# ------------------------------------------------------------------ ESLint: configurazione nella cartella di lavoro
def _eslint_di_tcv(cartella: Path) -> None:
    """Una cartella degli strumenti con ESLint e typescript-eslint installati da TCV (programmi finti)."""
    (cartella / "node_modules" / "typescript-eslint").mkdir(parents=True)
    (cartella / "node_modules" / ".bin").mkdir()
    for nome in ("eslint", "eslint.cmd"):
        (cartella / "node_modules" / ".bin" / nome).write_text("x", encoding="utf-8")
        (cartella / "node_modules" / ".bin" / nome).chmod(0o755)
    (cartella / "package.json").write_text('{"name": "tcv-eslint"}', encoding="utf-8")


def test_eslint_non_scrive_nella_cartella_degli_strumenti(tmp_path, monkeypatch):
    """Due copie di TCV usano la stessa cartella degli strumenti: la configurazione per TypeScript va nella cartella
    di lavoro della scansione (e delle correzioni), cosi' nessuna riscrive quella dell'altra e una cartella in sola
    lettura non fa cadere ne' la scansione ne' tcv fix --dry-run."""
    from tcv import correzioni_strumenti, setup
    from tcv.tools import extra

    cartella = tmp_path / "strumenti" / "eslint" / "node"
    _eslint_di_tcv(cartella)
    prima = sorted(p.relative_to(cartella) for p in cartella.rglob("*"))
    monkeypatch.setattr(setup, "node_dir", lambda tool: cartella)
    progetto = tmp_path / "progetto"
    progetto.mkdir()
    (progetto / "a.ts").write_text("const x = 1 === NaN;\n", encoding="utf-8")
    ctx = build_context(progetto)
    comandi = []

    def run(cmd, cwd=None, timeout=900, **kw):
        comandi.append([str(c) for c in cmd])
        return ProcResult(0, "v9.9.0\n" if "--version" in cmd else "[]", "")
    monkeypatch.setattr(extra, "run", run)
    strumento = extra.ESLint()
    assert strumento.applicable(ctx)[0]
    lavoro = tmp_path / "lavoro"
    lavoro.mkdir()
    strumento.scan(strumento.executable(), ctx, Config(), lavoro)
    config = Path(comandi[-1][comandi[-1].index("-c") + 1])
    assert config.parent == lavoro and "createRequire" in config.read_text(encoding="utf-8")
    monkeypatch.setattr("tcv.runner.run", run)
    correzioni_strumenti._eslint_regole_tcv(progetto, ctx, Config(), [])
    usata = Path(comandi[-1][comandi[-1].index("-c") + 1])
    assert usata.name == "eslint-tcv-ts.config.mjs" and cartella not in usata.parents
    assert sorted(p.relative_to(cartella) for p in cartella.rglob("*")) == prima


# ------------------------------------------------------------------ consigli: prima tcv setup
def _windows_con_tutto(monkeypatch, gestori=("winget", "npm")):
    from tcv import download, setup
    monkeypatch.setattr(setup, "current_os", lambda: "windows")
    monkeypatch.setattr("tcv.tools.base.current_os", lambda: "windows")
    monkeypatch.setattr(download, "system", lambda: ("windows", "x64"))
    monkeypatch.setattr(download, "available", lambda t: t in download.CATALOG and ("windows", "x64") in
                        download.CATALOG[t].assets)
    monkeypatch.setattr(setup, "which", lambda n: f"C:/bin/{n}.exe" if n in gestori else None)


def test_il_primo_consiglio_e_tcv_setup_quando_tcv_lo_installa_da_solo(monkeypatch):
    """Per gli strumenti che tcv setup installa da solo (scaricati, pip, npm, winget) il consiglio comincia con
    `tcv setup --only <nome>`; winget, brew e i siti vengono dopo. Gli altri restano come sono."""
    from tcv import setup
    from tcv.tools import all_tools
    _windows_con_tutto(monkeypatch)
    consigli = {t.name: t.install_hint() for t in all_tools()}
    assert consigli["shellcheck"] == "tcv setup --only shellcheck; oppure winget install koalaman.shellcheck"
    assert consigli["gitleaks"].startswith("tcv setup --only gitleaks; oppure winget install Gitleaks.Gitleaks")
    assert consigli["bandit"] == "tcv setup --only bandit; oppure pip install bandit"
    assert consigli["lychee"] == "tcv setup --only lychee (scaricato da GitHub con l'impronta controllata)"
    assert consigli["trivy-immagini"].startswith("tcv setup --only trivy; oppure")
    assert consigli["clippy"].startswith("installa Rust da https://rustup.rs")  # TCV non lo installa
    sbagliati = [n for n, c in consigli.items() if setup.metodo(n) and not c.startswith(f"tcv setup --only {n}")
                 and n not in setup._PROGRAMMA]
    assert not sbagliati, sbagliati
