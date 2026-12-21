"""Optional per-project configuration, read from `.tcv.toml` in the scanned folder.

Example:

    [scan]
    exclude = ["vendor/", "legacy/"]
    disable = ["ruff"]

    [semgrep]
    config = ["p/python", "rules/our-rules.yml"]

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
    source: Path | None = None


def load_config(root: Path) -> Config:
    path = root / CONFIG_FILENAME
    if not path.is_file():
        return Config()
    with path.open("rb") as fh:
        data = tomllib.load(fh)
    scan = data.get("scan", {})
    semgrep = data.get("semgrep", {})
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
        suppressions=sups,
        source=path,
    )
