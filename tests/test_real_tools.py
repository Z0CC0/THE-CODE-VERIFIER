"""Every external scanner, for real, on a tiny project with a known defect.

Skipped when the tool is not installed. The tools are looked for on PATH and, read-only, in TCV's own tools folder
(fixture strumenti_veri: TCV_TOOLS_DIR if set, otherwise the person's): nothing a test writes ends up there. The
"Strumenti reali" workflow installs them all on GitHub's machines and sets TCV_REAL_TOOLS to the list that must be
present: there, a missing tool is a failure. test_every_external_tool_has_a_real_case keeps the list complete: an
external tool has its case here or is in SENZA_CASO with the reason.
"""

import os
import sys
import shutil
import subprocess
from pathlib import Path

import pytest

from tcv.config import Config
from tcv.context import build_context
from tcv.engine import scan
from tcv.models import ToolState
from tcv.tools import all_tools

pytestmark = pytest.mark.usefixtures("strumenti_veri")
REQUIRED = {t for t in os.environ.get("TCV_REAL_TOOLS", "").split(",") if t}
TOOLS = {t.name: t for t in all_tools()}
# Built at run time so that no scanner (or GitHub) sees a token in this file.
FAKE_TOKEN = "ghp_" + "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY3zA5"  # tcv: ignore[B105] valore finto per il test

ESLINT_CONFIG = "module.exports = [{ files: ['**/*.js'], rules: { 'no-undef': 'error' } }];\n"
RUST = "pub fn area(r: f64) -> f64 {\n    3.14 * r * r\n}\n"
GO = 'package main\n\nimport "os"\n\nfunc main() {\n\tos.Remove("x")\n}\n'
PY_FLOW = ("import os\n\n\ndef run(cmd):\n    os.system(cmd)\n\n\ndef main():\n    run(input())\n")

JAVA_PMD = ("public class A {\n    public void f() {\n        try {\n            Integer.parseInt(\"1\");\n"
            "        } catch (NumberFormatException e) {\n        }\n    }\n}\n")
JAVA_NPE = "package x;\n\npublic class B {\n    public int f() {\n        String s = null;\n        return s.length();\n    }\n}\n"
PSALM_XML = ('<?xml version="1.0"?>\n<psalm errorLevel="1" findUnusedCode="false">\n'
             '    <projectFiles><directory name="src"/></projectFiles>\n</psalm>\n')
RAILS = {
    "Gemfile": 'source "https://rubygems.org"\ngem "rails"\n',
    "config/routes.rb": 'Rails.application.routes.draw do\n  get "users" => "users#index"\nend\n',
    "app/models/user.rb": "class User < ApplicationRecord\nend\n",
    "app/controllers/application_controller.rb": "class ApplicationController < ActionController::Base\nend\n",
    "app/controllers/users_controller.rb": ("class UsersController < ApplicationController\n  def index\n"
                                            "    @users = User.where(\"name = '#{params[:name]}'\")\n  end\nend\n"),
}
CSPROJ = ('<Project Sdk="Microsoft.NET.Sdk">\n  <PropertyGroup>\n    <OutputType>Library</OutputType>\n'
          "    <TargetFramework>{TFM}</TargetFramework>\n  </PropertyGroup>\n</Project>\n")
CSHARP = ("using System.Security.Cryptography;\n\npublic static class A\n{\n"
          "    public static byte[] H(byte[] d) => SHA1.HashData(d);\n}\n")

KUBE_DEPLOY = ("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  selector:\n"
               "    matchLabels: {app: web}\n  template:\n    metadata:\n      labels: {app: web}\n    spec:\n"
               "      containers:\n        - name: web\n          image: nginx:1.27\n"
               "          securityContext: {privileged: true}\n")

ZIZMOR_WF = ("on: issues\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
             "      - run: echo \"${{ github.event.issue.title }}\"\n")
ACTIONLINT_WF = ("on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
                 "      - run: echo \"${{ github.evnt_name }}\"\n")
PS1 = '$p = ConvertTo-SecureString "Segreta123" -AsPlainText -Force\nInvoke-Expression $args[0]\n'
# jscpd vuole almeno 100 token uguali (MIN_TOKEN): una funzione vera, copiata in due file
DUP_JS = """function calcolaTotale(righe) {
  let totale = 0;
  for (const riga of righe) {
    if (riga.quantita > 0 && riga.prezzo > 0) {
      const sconto = riga.sconto ? riga.prezzo * riga.sconto / 100 : 0;
      totale += (riga.prezzo - sconto) * riga.quantita;
    } else if (riga.omaggio) {
      totale += 0;
    } else {
      throw new Error("riga non valida: " + JSON.stringify(riga));
    }
  }
  const iva = totale * 0.22;
  const spedizione = totale > 100 ? 0 : 7.5;
  return { totale, iva, spedizione, complessivo: totale + iva + spedizione };
}
"""
JS_ACROSS_FUNCTIONS = ("const { exec } = require('child_process');\n"
                       "function runIt(cmd) {\n"
                       "  exec('ls ' + cmd);\n"
                       "}\n"
                       "app.get('/a', (req, res) => { runIt(req.query.name); });\n")

# tool -> (files, expected rule or None, expected path or None, expected line or None)
CASES = {
    "bandit": ({"a.py": "import pickle\npickle.loads(b'')\n"}, "B301", "a.py", 2),
    "ruff": ({"a.py": "print(missing_name)\n"}, "F821", "a.py", 1),
    "mypy": ({"a.py": "from b import f\nf('x')\n", "b.py": "def f(n: int) -> int:\n    return n\n"},
             "arg-type", "a.py", 2),
    "vulture": ({"a.py": "def f():\n    return 1\n    print('mai')\n\n\nf()\n"}, "unreachable-code", "a.py", 3),
    "clippy": ({"Cargo.toml": '[package]\nname = "x"\nversion = "0.1.0"\nedition = "2021"\n', "src/lib.rs": RUST},
               "clippy::approx_constant", "src/lib.rs", 2),
    "eslint": ({"eslint.config.js": ESLINT_CONFIG, "a.js": "nonDefinita();\n"}, "no-undef", "a.js", 1),
    "cppcheck": ({"a.c": "int main(void) {\n    int a[2];\n    a[5] = 1;\n    return a[5];\n}\n"},
                 "arrayIndexOutOfBounds", "a.c", 3),
    "flawfinder": ({"a.c": "#include <string.h>\nvoid f(char *s) {\n    char b[4];\n    strcpy(b, s);\n}\n"},
                   "FF1001", "a.c", 4),
    "golangci-lint": ({"go.mod": "module x\n\ngo 1.21\n", "main.go": GO}, "errcheck", "main.go", 6),
    "shellcheck": ({"a.sh": "#!/bin/sh\nrm $1\n"}, "SC2086", "a.sh", 2),
    "gitleaks": ({"conf.py": f'github_token = "{FAKE_TOKEN}"\n'}, "github-pat", "conf.py", 1),
    "checkov": ({"Dockerfile": "FROM debian:12\nRUN echo ciao\n"}, "CKV_DOCKER_3", "Dockerfile", None),
    "hadolint": ({"Dockerfile": "FROM debian:latest\nRUN echo ciao\n"}, "DL3007", "Dockerfile", 1),
    "opengrep": ({"a.py": PY_FLOW}, "tcv-python-external-to-shell", "a.py", 5),
    "trivy": ({"requirements.txt": "jinja2==2.10\n"}, "CVE-2019-10906", "requirements.txt", None),
    "osv-scanner": ({"requirements.txt": "jinja2==2.10\n"}, None, "requirements.txt", None),
    "pmd": ({"src/main/java/A.java": JAVA_PMD}, "EmptyCatchBlock", "src/main/java/A.java", None),
    "spotbugs": ({"src/main/java/x/B.java": JAVA_NPE}, None, "src/main/java/x/B.java", 6),
    "phpstan": ({"src/a.php": "<?php\nfunction f(int $n): int { return $n; }\necho f(\"x\");\n"},
                "argument.type", "src/a.php", 3),
    "psalm": ({"psalm.xml": PSALM_XML, "composer.json": '{"name": "t/t", "require": {}}\n',
               "vendor/autoload.php": "<?php\n",
               "src/a.php": "<?php\nfunction f(): int { return \"x\"; }\n"}, "InvalidReturnStatement", "src/a.php", 2),
    "rubocop": ({"a.rb": "def f(x)\n  eval(x)\nend\n"}, "Security/Eval", "a.rb", 2),
    "brakeman": (RAILS, "SQL", "app/controllers/users_controller.rb", 3),
    "dotnet": ({"App.csproj": CSPROJ, "A.cs": CSHARP}, "CA5350", "A.cs", 5),
    "pip-audit": ({"requirements.txt": "jinja2==2.10\n"}, None, "requirements.txt", None),
    "zizmor": ({".github/workflows/a.yml": ZIZMOR_WF}, "template-injection", ".github/workflows/a.yml", 6),
    "kube-linter": ({"deploy/app.yaml": KUBE_DEPLOY}, "privileged-container", "deploy/app.yaml", None),
    "swiftlint": ({"a.swift": "let a: Any = 1\nlet b = a as! Int\n"}, "force_cast", "a.swift", 2),
    # senza classpath detekt salta le regole che vogliono i tipi (UnsafeCallOnNullableType): una che non li vuole
    "detekt": ({"src/a.kt": "fun f() {\n    System.gc()\n}\n"}, "ExplicitGarbageCollectionCall", "src/a.kt", 2),
    # lychee senza rete (--offline): un link a un file che non c'e'
    "lychee": ({"README.md": "# Prova\n\nVedi la [guida](docs/manca.md).\n"}, "file-mancante", "README.md", 3),
    "squawk": ({"migrations/001_indice.sql": "CREATE INDEX idx_utenti_email ON utenti (email);\n"},
               "require-concurrent-index-creation", "migrations/001_indice.sql", 1),
    "actionlint": ({".github/workflows/ci.yml": ACTIONLINT_WF}, "expression", ".github/workflows/ci.yml", 6),
    "psscriptanalyzer": ({"script.ps1": PS1}, "PSAvoidUsingConvertToSecureStringWithPlainText", "script.ps1", 1),
    # tsc parte solo con le dipendenze del progetto (node_modules): qui non ne servono
    "tsc": ({"tsconfig.json": '{"compilerOptions": {"strict": true, "noEmit": true}, "include": ["src"]}\n',
             "src/a.ts": 'const n: number = "x";\nexport { n };\n', "node_modules/.keep": ""},
            "TS2322", "src/a.ts", 1),
    # quale dei due file jscpd nomina dipende dall'ordine in cui li legge
    "jscpd": ({"src/dup1.js": DUP_JS, "src/dup2.js": DUP_JS}, "codice-duplicato", None, 1),
    "pyright": ({"b.py": "def f(n: int) -> int:\n    return n\n\n\nf('x')\n"}, "reportArgumentType", "b.py", 5),
    "flow-js": ({"app.js": JS_ACROSS_FUNCTIONS}, "external-to-shell", "app.js", 3),
}
# Strumenti esterni senza un caso qui, ciascuno con il perche'
SENZA_CASO = {
    "capa": "test_real_capa_reads_a_program: legge un programma vero del sistema",
    "trufflehog": ("test_real_trufflehog_runs_and_skips_unverified: un segreto che funziona davvero non puo' stare "
                   "in un collaudo; si prova che gira e che uno finto non viene riportato"),
    "pysa": ("sperimentale: parte solo con la .pyre_configuration e i modelli di taint del progetto; pyre non gira "
             "su Windows"),
    "trivy-immagini": "serve Docker e un'immagine scaricata (test_real_tools prova trivy sulle dipendenze)",
}
# Configurazione per strumento: pyright parte da solo solo se il progetto lo configura
CONFIG = {"pyright": {"types_pyright": True}, "trufflehog": {"trufflehog_enabled": True}}


def _project(root: Path, files: dict) -> Path:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return root


# Commands run in the project before the scan (their output is part of the project).
PREPARE = {"spotbugs": [["javac", "-g", "-d", "target/classes", "src/main/java/x/B.java"]]}


def _prepare(name: str, root: Path) -> None:
    for cmd in PREPARE.get(name, []):
        if not shutil.which(cmd[0]):
            pytest.fail(f"{cmd[0]} serve per preparare il caso {name}") if name in REQUIRED else \
                pytest.skip(f"{cmd[0]} non installato")
        subprocess.run([shutil.which(cmd[0]), *cmd[1:]], cwd=root, check=True, capture_output=True)


def _files(name: str) -> dict:
    files = dict(CASES[name][0])
    if name == "dotnet":  # the newest SDK installed decides the target framework
        major = subprocess.run(["dotnet", "--version"], capture_output=True, text=True).stdout.split(".")[0]
        files["App.csproj"] = files["App.csproj"].replace("{TFM}", f"net{major}.0")
    return files


def _need(name: str):
    if TOOLS[name].availability()[0] is not ToolState.OK:
        if name in REQUIRED:
            pytest.fail(f"{name} doveva essere installato")
        pytest.skip(f"{name} non installato")


def _config(name: str = "") -> Config:
    # Only the bundled rules: no registry download, same result everywhere.
    from tcv.tools.semgrep import BUNDLED_RULES
    return Config(semgrep_config=[str(BUNDLED_RULES)], bundled_rules=False, **CONFIG.get(name, {}))


def test_every_external_tool_has_a_real_case():
    """Ogni strumento esterno ha il suo caso con un difetto noto, o e' in SENZA_CASO con il perche'."""
    esterni = {t.name for t in all_tools() if not t.builtin}
    assert sorted(esterni - set(CASES) - set(SENZA_CASO)) == []
    assert not set(SENZA_CASO) & set(CASES) and set(SENZA_CASO) <= esterni and set(CASES) <= esterni


@pytest.mark.parametrize("name", sorted(CASES))
def test_real_tool_finds_known_defect(name, tmp_path):
    _need(name)
    if name == "opengrep" and "opengrep" not in Path(TOOLS[name].executable()).name:
        pytest.skip("semgrep non segue i dati tra funzioni")
    _files_, rule, path, line = CASES[name]
    root, work = _project(tmp_path / "p", _files(name)), tmp_path / "w"
    work.mkdir()
    _prepare(name, root)
    before = sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if "__pycache__" not in p.parts)
    run = TOOLS[name].execute(build_context(root), _config(name), work)
    assert run.state is ToolState.OK, run.detail
    found = [(f.rule_id, f.path, f.line) for f in run.findings]
    assert any((rule is None or r == rule) and (path is None or p == path) and (line is None or n == line)
               for r, p, n in found), found
    assert run.version, "versione non riconosciuta"
    after = sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if "__pycache__" not in p.parts)
    assert after == before, "la scansione ha lasciato file nel progetto"
    if name == "gitleaks":
        assert all(FAKE_TOKEN not in str(f.to_dict()) for f in run.findings)


def test_real_gitleaks_reads_git_history(tmp_path):
    _need("gitleaks")
    root = _project(tmp_path / "p", CASES["gitleaks"][0])

    def git(*args):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
                       cwd=root, check=True, capture_output=True)

    git("init", "-q")
    git("add", ".")
    git("commit", "-qm", "a")
    (root / "conf.py").write_text("github_token = None\n", encoding="utf-8")
    git("commit", "-qam", "b")
    work = tmp_path / "w"
    work.mkdir()
    run = TOOLS["gitleaks"].execute(build_context(root), Config(), work)
    assert run.state is ToolState.OK, run.detail
    assert [f.rule_id for f in run.findings] == ["github-pat"] and "commit" in run.findings[0].message


def test_real_dependency_scanners_are_merged(tmp_path):
    names = ["trivy", "osv-scanner", "pip-audit"]
    for n in names:
        _need(n)
    result = scan(_project(tmp_path / "p", CASES["trivy"][0]), only=names)
    hits = [f for f in result.active if {"CVE-2019-10906", "GHSA-462W-V97R-4M45"}
            & {x.upper() for x in [f.rule_id, *f.aliases]}]
    assert len(hits) == 1, [(f.tool, f.rule_id, f.aliases) for f in hits]
    assert {hits[0].tool, *hits[0].also_reported_by} == set(names)


def test_real_trufflehog_runs_and_skips_unverified(tmp_path):
    """trufflehog vero: gira, la versione si riconosce, e il token finto (che GitHub rifiuta) non viene riportato:
    TCV tiene solo i segreti che funzionano ancora."""
    _need("trufflehog")
    root, work = _project(tmp_path / "p", CASES["gitleaks"][0]), tmp_path / "w"
    work.mkdir()
    run = TOOLS["trufflehog"].execute(build_context(root), _config("trufflehog"), work)
    assert run.state is ToolState.OK, run.detail
    assert run.findings == [] and run.version
    assert sorted(p.name for p in root.iterdir()) == ["conf.py"]


def test_real_opengrep_follows_javascript_across_functions(tmp_path):
    """Opengrep with --taint-intrafile follows the data from the route to the helper."""
    _need("opengrep")
    if "opengrep" not in Path(TOOLS["opengrep"].executable()).name:
        pytest.skip("semgrep segue i dati solo dentro una funzione")
    root, work = _project(tmp_path / "p", {"app.js": JS_ACROSS_FUNCTIONS}), tmp_path / "w"
    work.mkdir()
    run = TOOLS["opengrep"].execute(build_context(root), _config(), work)
    assert run.state is ToolState.OK, run.detail
    hits = [f for f in run.findings if f.rule_id == "tcv-js-external-to-shell"]
    assert [f.line for f in hits] == [3], [(f.rule_id, f.line) for f in run.findings]
    print("percorso dei dati:", hits[0].trace)  # nel log della CI: mostra se Opengrep lo fornisce


def test_real_capa_reads_a_program(tmp_path):
    """capa vero su un programma piccolo del sistema: parte, risponde in JSON, la versione si riconosce."""
    _need("capa")
    sorgente = shutil.which("true") or os.path.realpath(getattr(sys, "_base_executable", sys.executable))
    if open(sorgente, "rb").read(4)[:2] != b"MZ" and open(sorgente, "rb").read(4) != b"\x7fELF":
        pytest.skip("nessun programma PE o ELF piccolo su questo sistema (macOS usa Mach-O)")
    root, work = tmp_path / "p", tmp_path / "w"
    root.mkdir()
    work.mkdir()
    shutil.copy(sorgente, root / ("prog.exe" if sorgente.lower().endswith(".exe") else "prog.so"))
    run = TOOLS["capa"].execute(build_context(root), _config(), work)
    assert run.state is ToolState.OK, run.detail
    assert run.detail.startswith("1 programmi letti") and run.version


def test_real_eslint_with_tcv_rules(tmp_path):
    """ESLint vero senza la configurazione del progetto: le regole di difetti di TCV trovano una chiave doppia."""
    _need("eslint")
    root, work = _project(tmp_path / "p", {"a.mjs": "export const o = { a: 1, a: 2 };\n"}), tmp_path / "w"
    work.mkdir()
    run = TOOLS["eslint"].execute(build_context(root), _config(), work)
    assert run.state is ToolState.OK, run.detail
    assert [(f.rule_id, f.path, f.line) for f in run.findings] == [("no-dupe-keys", "a.mjs", 1)]
