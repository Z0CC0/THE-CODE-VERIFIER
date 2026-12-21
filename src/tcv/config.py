"""Optional per-project configuration, read from `.tcv.toml` in the scanned folder.

Example:

    [scan]
    exclude = ["vendor/", "legacy/"]
    disable = ["ruff"]

    [semgrep]
    config = ["p/python", "rules/our-rules.yml"]
    bundled_rules = true   # also run the rules shipped with THE CODE VERIFIER

    [gate]
    fail_on = "high"     # severity that makes `tcv scan` exit with code 1
    only_new = true      # with --baseline, consider only findings not in the baseline

    [complexity]
    threshold = 15       # cyclomatic complexity above which a function is reported

    [[suppress]]
    rule = "B608"
    path = "src/db.py"
    reason = "column names come from a fixed allow-list; values use ? placeholders"
"""

from __future__ import annotations

import fnmatch
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

CONFIG_FILENAME = ".tcv.toml"
SEVERITIES = ("critical", "high", "medium", "low", "info")


TEMPLATE = """# Configurazione di THE CODE VERIFIER per questo progetto.
# Tutte le sezioni sono facoltative.

[scan]
# Cartelle (con / finale) o glob da non analizzare.
exclude = []
# Strumenti da non eseguire, es. ["ruff", "checkov"]. Elenco completo: tcv tools
disable = []

[semgrep]
# Regole Opengrep/Semgrep aggiuntive (registry o file locali). Default: ["p/default"]
# config = ["p/python", "regole/nostre.yml"]
# Regole incluse in THE CODE VERIFIER (taint su Python).
bundled_rules = true

[gate]
# Gravita' che fa terminare `tcv scan` con codice 1 (utile in CI): critical, high, medium, low, info
# fail_on = "high"
# Con --baseline, considera solo i problemi nuovi.
only_new = false

[complexity]
# Funzioni Python con complessita' ciclomatica superiore vengono segnalate.
threshold = 15

[types]
# mypy controlla anche le funzioni senza annotazioni di tipo (piu' errori trovati).
check_untyped = true

[dependencies]
# Interroga PyPI e npm per trovare pacchetti abbandonati, ritirati o deprecati (richiede rete).
online = false

[tests]
# Esegue i test del progetto (pytest) con la copertura: test falliti e funzioni
# complesse mai eseguite dai test diventano risultati. ATTENZIONE: i test eseguono
# il codice del progetto (es. chiamate a broker o API): abilitare solo se sono sicuri.
enabled = false
# command = ["pytest", "-q", "tests/unit"]   # default: pytest -q
# timeout = 1800

# Esempio di soppressione: il motivo e' obbligatorio e compare nel report.
# [[suppress]]
# rule = "B608"
# path = "src/db.py"
# reason = "i nomi di colonna vengono da un elenco fisso; i valori passano come ?"
"""


@dataclass
class Suppression:
    rule: str
    reason: str
    path: str | None = None  # glob, relative to project root

    def matches(self, rule_id: str, path: str | None) -> bool:
        if not (rule_id == self.rule or rule_id.endswith("." + self.rule)):
            return False
        if self.path is None:
            return True
        return path is not None and fnmatch.fnmatch(path, self.path)


@dataclass
class Config:
    exclude: list[str] = field(default_factory=list)
    disable: list[str] = field(default_factory=list)
    semgrep_config: list[str] = field(default_factory=list)
    suppressions: list[Suppression] = field(default_factory=list)
    gate_fail_on: str | None = None
    gate_only_new: bool = False
    complexity_threshold: int = 15
    types_check_untyped: bool = True
    deps_online: bool = False
    tests_enabled: bool = False
    tests_command: list[str] = field(default_factory=list)
    tests_timeout: int = 1800
    bundled_rules: bool = True
    source: Path | None = None


def load_config(root: Path) -> Config:
    path = root / CONFIG_FILENAME
    if not path.is_file():
        return Config()
    with path.open("rb") as fh:
        data = tomllib.load(fh)
    scan = data.get("scan", {})
    semgrep = data.get("semgrep", {})
    gate = data.get("gate", {})
    complexity = data.get("complexity", {})
    tests = data.get("tests", {})
    types = data.get("types", {})
    deps = data.get("dependencies", {})
    tests_cmd = tests.get("command", [])
    if isinstance(tests_cmd, str):
        tests_cmd = tests_cmd.split()
    fail_on = gate.get("fail_on")
    if fail_on is not None and fail_on not in SEVERITIES:
        raise ValueError(f"{CONFIG_FILENAME}: [gate].fail_on deve essere uno tra {', '.join(SEVERITIES)}")
    sups = []
    for item in data.get("suppress", []):
        if "rule" not in item or "reason" not in item:
            raise ValueError(
                f"{CONFIG_FILENAME}: each [[suppress]] needs 'rule' and 'reason'"
            )
        sups.append(
            Suppression(rule=item["rule"], reason=item["reason"], path=item.get("path"))
        )
    return Config(
        exclude=list(scan.get("exclude", [])),
        disable=[d.lower() for d in scan.get("disable", [])],
        semgrep_config=list(semgrep.get("config", [])),
        bundled_rules=bool(semgrep.get("bundled_rules", True)),
        suppressions=sups,
        gate_fail_on=fail_on,
        gate_only_new=bool(gate.get("only_new", False)),
        complexity_threshold=int(complexity.get("threshold", 15)),
        types_check_untyped=bool(types.get("check_untyped", True)),
        deps_online=bool(deps.get("online", False)),
        tests_enabled=bool(tests.get("enabled", False)),
        tests_command=list(tests_cmd),
        tests_timeout=int(tests.get("timeout", 1800)),
        source=path,
    )
