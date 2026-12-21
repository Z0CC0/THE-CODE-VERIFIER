"""Git pre-commit hook: block a commit when new security problems appear.

`tcv hook install` writes `.git/hooks/pre-commit`. The hook runs only the
fast tools and compares with the last saved report, so it blocks only on
problems introduced by the commit.
"""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

MARKER = "# installed by the-code-verifier"
FAST_TOOLS = "opengrep,bandit,ruff,gitleaks,secrets,flow,supplychain,logic"


def hook_script(fail_on: str, tools: str) -> str:
    python = Path(sys.executable).as_posix()
    return f"""#!/bin/sh
{MARKER}
# Blocca il commit se compaiono nuovi problemi di sicurezza >= {fail_on}.
# Saltare una volta: git commit --no-verify
BASE="tcv-report/report.json"
if [ -f "$BASE" ]; then
  "{python}" -m tcv scan . --only {tools} --format json --out .git/tcv-hook --quiet --no-history \\
    --baseline "$BASE" --fail-on {fail_on} --only-new
else
  "{python}" -m tcv scan . --only {tools} --format json --out .git/tcv-hook --quiet --no-history \\
    --fail-on {fail_on}
fi
status=$?
if [ $status -eq 1 ]; then
  echo "THE CODE VERIFIER: commit bloccato. Dettagli in .git/tcv-hook/report.json"
fi
exit $status
"""


def install(root: Path, fail_on: str = "high", tools: str = FAST_TOOLS, force: bool = False) -> Path:
    git = root / ".git"
    if not git.is_dir():
        raise ValueError(f"{root} non e' un repository Git")
    path = git / "hooks" / "pre-commit"
    if path.exists() and MARKER not in path.read_text(encoding="utf-8", errors="replace") and not force:
        raise ValueError(f"esiste gia' un hook pre-commit non creato da THE CODE VERIFIER: {path} "
                         "(usare --force per sostituirlo)")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(hook_script(fail_on, tools), encoding="utf-8", newline="\n")
    if os.name != "nt":
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def uninstall(root: Path) -> bool:
    path = root / ".git" / "hooks" / "pre-commit"
    if path.exists() and MARKER in path.read_text(encoding="utf-8", errors="replace"):
        path.unlink()
        return True
    return False
