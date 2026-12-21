"""Every external scanner, for real, on a tiny project with a known defect.

Skipped when the tool is not installed. The "Strumenti reali" workflow installs
them all on GitHub's machines and sets TCV_REAL_TOOLS to the list that must be
present: there, a missing tool is a failure.
"""

import os
import subprocess
from pathlib import Path

import pytest

from tcv.config import Config
from tcv.context import build_context
from tcv.engine import scan
from tcv.models import ToolState
from tcv.tools import all_tools

REQUIRED = {t for t in os.environ.get("TCV_REAL_TOOLS", "").split(",") if t}
TOOLS = {t.name: t for t in all_tools()}
# Built at run time so that no scanner (or GitHub) sees a token in this file.
FAKE_TOKEN = "ghp_" + "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY3zA5"  # tcv: ignore[B105] valore finto per il test

ESLINT_CONFIG = "module.exports = [{ files: ['**/*.js'], rules: { 'no-undef': 'error' } }];\n"
RUST = "pub fn area(r: f64) -> f64 {\n    3.14 * r * r\n}\n"
GO = 'package main\n\nimport "os"\n\nfunc main() {\n\tos.Remove("x")\n}\n'
PY_FLOW = ("import os\n\n\ndef run(cmd):\n    os.system(cmd)\n\n\ndef main():\n    run(input())\n")

# tool -> (files, expected rule, expected path, expected line or None)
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
    "pip-audit": ({"requirements.txt": "jinja2==2.10\n"}, None, "requirements.txt", None),
}


def _project(root: Path, files: dict) -> Path:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return root


def _need(name: str):
    if TOOLS[name].availability()[0] is not ToolState.OK:
        if name in REQUIRED:
            pytest.fail(f"{name} doveva essere installato")
        pytest.skip(f"{name} non installato")


def _config() -> Config:
    # Only the bundled rules: no registry download, same result everywhere.
    from tcv.tools.semgrep import BUNDLED_RULES
    return Config(semgrep_config=[str(BUNDLED_RULES)], bundled_rules=False)


@pytest.mark.parametrize("name", sorted(CASES))
def test_real_tool_finds_known_defect(name, tmp_path):
    _need(name)
    if name == "opengrep" and "opengrep" not in Path(TOOLS[name].executable()).name:
        pytest.skip("semgrep non segue i dati tra funzioni")
    files, rule, path, line = CASES[name]
    root, work = _project(tmp_path / "p", files), tmp_path / "w"
    work.mkdir()
    before = sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if "__pycache__" not in p.parts)
    run = TOOLS[name].execute(build_context(root), _config(), work)
    assert run.state is ToolState.OK, run.detail
    found = [(f.rule_id, f.path, f.line) for f in run.findings]
    assert any((rule is None or r == rule) and p == path and (line is None or n == line)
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
