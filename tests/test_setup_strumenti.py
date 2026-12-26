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


# ------------------------------------------------------------------ versioni lette giuste
def test_la_versione_e_il_numero_senza_nome_ne_estensione(monkeypatch, tmp_path):
    """Nel report va il numero di versione, non «bandit.EXE 1.9.4» o il nome della cartella del modulo; ShellCheck
    scrive la versione alla seconda riga."""
    from tcv.config import Config
    from tcv.context import build_context
    from tcv.runner import ProcResult
    from tcv.tools import base
    from tcv.tools.bandit import Bandit
    from tcv.tools.extra import ShellCheck
    from tcv.tools.powershell import PSScriptAnalyzer

    assert base.numero_versione("bandit.EXE 1.9.4\n  python version = 3.12.4") == "1.9.4"
    assert base.numero_versione("golangci-lint has version 2.16.0 built with go1.27.4 from 4142a21") == "2.16.0"
    assert base.numero_versione("Haskell Dockerfile Linter 2.17.0") == "2.17.0"
    assert base.numero_versione("Version: 0.77.0") == "0.77.0"
    assert base.numero_versione("detekt 2.0.0-alpha.8") == "2.0.0-alpha.8"
    assert base.numero_versione("psscriptanalyzer") is None

    uscite = {"bandit": "bandit.EXE 1.9.4\n  python version = 3.12.4\n",
              "shellcheck": "ShellCheck - shell script analysis tool\nversion: 0.12.0\nlicense: GPLv3\n"}
    monkeypatch.setattr(base, "run", lambda cmd, **k: ProcResult(0, uscite[Path(cmd[0]).stem], ""))
    assert ShellCheck().version("C:/x/shellcheck.exe") == "version: 0.12.0"  # la riga col numero: chiave della cache

    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    ctx = build_context(tmp_path)
    bandit = Bandit()
    monkeypatch.setattr(bandit, "executable", lambda: "C:/x/bandit.EXE")
    monkeypatch.setattr(bandit, "availability", lambda: (base.ToolState.OK, ""))
    monkeypatch.setattr(bandit, "scan", lambda *a: ([], ""))
    assert bandit.execute(ctx, Config(), tmp_path).version == "1.9.4"

    modulo = tmp_path / "psscriptanalyzer" / "PSScriptAnalyzer.psd1"
    modulo.parent.mkdir()
    modulo.write_text("@{\n    RootModule = 'PSScriptAnalyzer.psm1'\n    ModuleVersion = '1.25.0'\n}\n", encoding="utf-8-sig")
    assert PSScriptAnalyzer().version(str(modulo)) == "1.25.0"


# ------------------------------------------------------------------ versioni nuove di pip e npm
_RSS = """<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>PyPI recent updates for {nome}</title>
{voci}</channel></rss>"""


def _strumenti_pip_npm(cartella: Path) -> None:
    """checkov 3.4.15 in un ambiente suo; ESLint 10.16.0 con typescript 6.0.2 e @babel/parser fissato di flow-js."""
    (cartella / "checkov" / "venv" / "Lib" / "site-packages" / "checkov-3.4.15.dist-info").mkdir(parents=True)
    for strumento, nome, versione in (("eslint", "eslint", "10.16.0"), ("eslint", "typescript", "6.0.2"),
                                      ("eslint", "typescript-eslint", "8.77.0"),
                                      ("flow-js", "@babel/parser", "7.29.21")):
        pacchetto = cartella / strumento / "node" / "node_modules" / nome / "package.json"
        pacchetto.parent.mkdir(parents=True)
        pacchetto.write_text(json.dumps({"name": nome, "version": versione}), encoding="utf-8")


def _registri_finti(monkeypatch, chiesti: list[str]):
    from tcv import aggiornamenti
    rss = _RSS.format(nome="checkov", voci="".join(f"<item><title>{v}</title></item>"
                                                   for v in ("3.5.0rc1", "3.4.17", "3.4.16", "3.4.15")))
    npm = {"eslint": "10.17.0", "typescript": "7.1.2", "typescript-eslint": "8.77.0", "@babel/parser": "8.1.9"}

    def scarica(url, accept):
        chiesti.append(url)
        if url == "https://pypi.org/rss/project/checkov/releases.xml":
            return rss.encode()
        nome = url.removeprefix("https://registry.npmjs.org/").removesuffix("/latest")
        return json.dumps({"name": nome, "version": npm[nome]}).encode() if nome in npm else None
    monkeypatch.setattr(aggiornamenti, "_scarica", scarica)
    monkeypatch.setattr(aggiornamenti, "_nel_python_di_tcv", lambda pacchetto: None)


def test_le_versioni_nuove_di_pip_e_npm_si_vedono_e_si_installano(monkeypatch, capsys):
    """checkov 3.4.15 con la 3.4.17 su PyPI e ESLint 10.16.0 con la 10.17.0 su npm: tcv dottore e tcv setup lo dicono
    con il comando; tcv setup --aggiorna li aggiorna. typescript 7 e' fuori da ~6.0.0, @babel/parser e' fissato:
    niente. Le risposte restano un giorno in cache; senza rete e senza cache non si dice niente, mai un errore."""
    from tcv import aggiornamenti, download, setup
    from tcv.cli import main
    _strumenti_pip_npm(download.tools_dir())
    chiesti: list[str] = []
    _registri_finti(monkeypatch, chiesti)
    monkeypatch.setattr(setup, "which", lambda n: f"C:/bin/{n}.cmd" if n == "npm" else None)

    trovati = {(a.strumento, a.pacchetto, a.installata, a.ultima) for a in aggiornamenti.da_aggiornare()}
    assert trovati == {("checkov", "checkov", "3.4.15", "3.4.17"), ("eslint", "eslint", "10.16.0", "10.17.0")}
    assert not any("babel" in u for u in chiesti)  # versione fissata da TCV: niente rete

    monkeypatch.setattr(aggiornamenti, "_scarica", lambda url, accept: None)  # senza rete: la cache di un giorno
    assert setup.righe_versioni_nuove(rete=True) == [
        "checkov          checkov 3.4.15 -> 3.4.17 (tcv setup --aggiorna --only checkov)",
        "eslint           eslint 10.16.0 -> 10.17.0 (tcv setup --aggiorna --only eslint)"]

    fatti = []
    monkeypatch.setattr(setup, "execute", lambda passi, **k: fatti.extend(passi) or {p.tool: "installato" for p in passi})
    monkeypatch.setattr(download, "aggiornamenti", dict)
    assert main(["setup", "--aggiorna", "--yes"]) == 0
    assert [(p.tool, p.manager) for p in fatti] == [("checkov", setup.PIP_APARTE), ("eslint", setup.NPM_APARTE)]
    assert "checkov 3.4.15 -> 3.4.17" in capsys.readouterr().out

    (aggiornamenti._file_cache()).unlink()  # niente cache e niente rete: niente da dire, nessun errore
    assert aggiornamenti.da_aggiornare() == [] and setup.righe_versioni_nuove(rete=False) == []


# ------------------------------------------------------------------ impronte senza riscaricare
def test_le_impronte_mancanti_si_registrano_senza_riscaricare(monkeypatch, capsys):
    """Strumenti scaricati prima che TCV tenesse l'impronta dell'eseguibile, alla versione giusta: tcv setup
    --aggiorna non li riscarica (erano 470 MB). Un eseguibile pubblicato cosi' com'e' (osv-scanner) si confronta
    con l'impronta della release, gia' nel manifesto; uno estratto da un archivio (gitleaks) si registra com'e';
    uno che non e' quello della release (hadolint) si riscarica."""
    import hashlib

    from tcv import download
    from tcv.cli import main
    radice = download.tools_dir()

    def metti(tool, nome, dati, file, impronta=None):
        exe = radice / tool / nome
        exe.parent.mkdir(parents=True)
        exe.write_bytes(dati)
        return {"versione": "v1", "file": file, "url": f"https://github.com/x/{file}",
                "impronta": impronta or hashlib.sha256(dati).hexdigest(), "percorso": str(exe)}
    manifesto = {"osv-scanner": metti("osv-scanner", "osv-scanner_windows_amd64.exe", b"MZ osv",
                                      "osv-scanner_windows_amd64.exe"),
                 "gitleaks": metti("gitleaks", "gitleaks.exe", b"MZ gitleaks", "gitleaks_1_windows_x64.zip", "ab" * 32),
                 "hadolint": metti("hadolint", "hadolint-windows-x86_64.exe", b"MZ cambiato",
                                   "hadolint-windows-x86_64.exe", "cd" * 32)}
    (radice / download.MANIFEST).write_text(json.dumps(manifesto), encoding="utf-8")
    assert set(download.verifica_integrita().values()) == {"senza impronta"}
    monkeypatch.setattr(download, "latest", lambda tool: {"versione": "v1"})  # nessuna versione nuova
    riscaricati: list[str] = []
    monkeypatch.setattr(download, "install", lambda tool: riscaricati.append(tool) or {"versione": "v1"})

    assert main(["setup", "--aggiorna", "--dry-run"]) == 0  # dice cosa farebbe, non scrive
    assert "impronta_eseguibile" not in (radice / download.MANIFEST).read_text(encoding="utf-8") and not riscaricati

    assert main(["setup", "--aggiorna", "--yes"]) == 0
    assert riscaricati == ["hadolint"]
    scritto = json.loads((radice / download.MANIFEST).read_text(encoding="utf-8"))
    assert scritto["osv-scanner"]["impronta_eseguibile_da"] == "release"
    assert scritto["gitleaks"]["impronta_eseguibile_da"] == "file"
    # il manifest riscritto tiene i percorsi relativi alla cartella degli strumenti (1.1.3, cartella dei dati spostabile)
    assert scritto["osv-scanner"]["percorso"] == "osv-scanner/osv-scanner_windows_amd64.exe"
    assert download.verifica_integrita() == {"osv-scanner": "integro", "gitleaks": "integro",
                                             "hadolint": "senza impronta"}  # install() e' finto
    testo = capsys.readouterr().out
    assert "e' l'eseguibile pubblicato nella release" in testo and "strumenti.scarica strumenti=gitleaks" in testo
    assert "non e' l'eseguibile pubblicato: si riscarica" in testo


# ------------------------------------------------------------------ tcv setup: solo cio' che serve
class _StrumentoFinto:
    completa_sempre = False
    runs_project_code = False

    def __init__(self, name, serve, installato=False):
        self.name, self._serve, self._installato = name, serve, installato

    def applicable(self, ctx):
        return self._serve(ctx), ""

    def availability(self):
        from tcv.models import ToolState
        return (ToolState.OK if self._installato else ToolState.MISSING), ""

    def da_completare(self):
        return False

    def install_hint(self):
        return f"a mano: {self.name}"


def _sistema_finto(monkeypatch, chiesto: list[str], fatti: list[str]):
    from tcv import download, setup
    markdown = lambda ctx: any(f.endswith(".md") for f in ctx.files)
    finti = [_StrumentoFinto("bandit", lambda ctx: ctx.has_language("python")),
             _StrumentoFinto("gitleaks", lambda ctx: True, installato=True),
             _StrumentoFinto("lychee", markdown),
             _StrumentoFinto("spotbugs", lambda ctx: ctx.has_language("java")),
             _StrumentoFinto("clippy", lambda ctx: ctx.has_language("python"))]
    monkeypatch.setattr(setup, "all_tools", lambda: finti)
    monkeypatch.setattr(setup, "current_os", lambda: "windows")
    monkeypatch.setattr(download, "available", lambda t: t in ("lychee", "spotbugs"))
    monkeypatch.setattr(setup, "_ask", lambda domanda: chiesto.append(domanda) or True)
    monkeypatch.setattr(setup, "execute", lambda passi, **k: fatti.extend(p.tool for p in passi if p.automatic)
                        or {p.tool: "installato" if p.automatic else "manuale" for p in passi})
    monkeypatch.setattr(setup, "righe_versioni_nuove", lambda rete: [])


def test_tcv_setup_propone_solo_cio_che_serve_con_i_mb_e_una_domanda(monkeypatch, capsys, tmp_path):
    """Un progetto Python con documenti Markdown: tcv setup <cartella> propone bandit e lychee (non SpotBugs, che
    serve a Java), con i MB di ognuno e il totale, e chiede una volta sola; --all propone tutto cio' che manca;
    senza cartella valgono i progetti seguiti."""
    from tcv import progetti
    from tcv.cli import main
    progetto = tmp_path / "prog"
    progetto.mkdir()
    (progetto / "app.py").write_text("print(1)\n", encoding="utf-8")
    (progetto / "LEGGIMI.md").write_text("# Ciao\n[sito](https://example.com)\n", encoding="utf-8")
    chiesto: list[str] = []
    fatti: list[str] = []
    _sistema_finto(monkeypatch, chiesto, fatti)

    assert main(["setup", str(progetto)]) == 0
    testo = capsys.readouterr().out
    assert fatti == ["bandit", "lychee"] and len(chiesto) == 1
    assert chiesto[0] == "Installare questi 2 strumenti (circa 7.9 MB)?"
    assert "1.0 MB  pip: bandit" in testo and "6.9 MB  scarica: github.com/lycheeverse/lychee" in testo
    assert "clippy" in testo and "a mano: clippy" in testo and "spotbugs" not in testo  # clippy: a mano, non chiesto

    chiesto.clear(), fatti.clear()
    assert main(["setup", "--all", "--dry-run"]) == 0
    assert fatti == ["bandit", "lychee", "spotbugs"] and not chiesto  # --dry-run: niente domande

    fatti.clear()
    progetti.scrivi_elenco([{"id": "abc123def456", "nome": "prog", "sorgente": str(progetto),
                             "percorso": str(progetto), "non_fidato": False}])
    assert main(["setup", "--yes"]) == 0
    assert fatti == ["bandit", "lychee"] and not chiesto and "ai 1 progetti" not in capsys.readouterr().out


# ------------------------------------------------------------------ progetti: gli strumenti arrivati dopo
def test_progetti_list_e_cruscotto_dicono_cosa_installare(monkeypatch, tmp_path):
    """lychee e' arrivato dopo e manca a tutti i progetti: progetti.list lo dice nel JSON (installabili e il comando
    tcv setup --progetti), come progetti.verifica e il cruscotto."""
    from tcv import download, progetti, setup
    from tcv.comandi import _installabili_verificati, carica, commit, esegui
    from tcv.models import ToolRun, ToolState
    monkeypatch.setattr(setup, "current_os", lambda: "windows")
    monkeypatch.setattr("tcv.tools.base.current_os", lambda: "windows")
    monkeypatch.setattr(download, "system", lambda: ("windows", "x64"))
    monkeypatch.setattr(download, "available", lambda t: t == "lychee")
    cartella = tmp_path / "prog"
    cartella.mkdir()
    (cartella / "LEGGIMI.md").write_text("# Ciao\n", encoding="utf-8")
    pr = progetti.nuovo(str(cartella))
    progetti.scrivi_elenco([pr])
    report = progetti.dati(pr) / "tcv-report" / "report.json"
    report.parent.mkdir(parents=True)
    report.write_text(json.dumps({"started": "2026-12-25T10:00:00+00:00", "version": "1.1.2", "findings": [],
                                  "project": {"languages": {"markdown": 1}}, "scores": {"security": 100},
                                  "tools": [{"name": "lychee", "state": "missing"},
                                            {"name": "gitleaks", "state": "ok"}]}), encoding="utf-8")

    ctx = carica(tmp_path)
    voce = esegui(ctx, "progetti.list", {})["data"][0]
    assert voce["installabili"] == ["lychee"] and voce["installa"] == "tcv setup --progetti"

    corse = [type("Risultato", (), {"runs": [ToolRun("lychee", ToolState.MISSING), ToolRun("gitleaks", ToolState.OK)]})]
    assert _installabili_verificati(corse) == ["lychee"]

    esegui(ctx, "progetti.cruscotto", {})
    commit(ctx)
    html = (progetti.cartella() / "cruscotto.html").read_text(encoding="utf-8")
    assert "Mancano strumenti che servono ai progetti: lychee." in html and "<code>tcv setup --progetti</code>" in html
