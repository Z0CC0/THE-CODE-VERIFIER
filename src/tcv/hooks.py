"""Git pre-commit hook: block a commit when new security problems appear.

`tcv hook install` (command `settings.installa_hook`) writes
`.git/hooks/pre-commit`. The hook runs only the
fast tools on the files of the commit (--staged) and compares with the last
saved report, so it blocks only on problems introduced by the commit.
"""

from __future__ import annotations

import sys
from pathlib import Path

MARKER = "# installed by the-code-verifier"
FAST_TOOLS = "opengrep,bandit,ruff,gitleaks,secrets,flow,supplychain,logic,supabase,web,crittografia,tauri,discord"


def hook_script(fail_on: str, tools: str) -> str:
    python = Path(sys.executable).as_posix()
    return f"""#!/bin/sh
{MARKER}
# Blocca il commit se compaiono nuovi problemi di sicurezza >= {fail_on}.
# Saltare una volta: git commit --no-verify
BASE="tcv-report/report.json"
# solo le regole di Opengrep incluse in TCV: niente download a ogni commit
export TCV_REGOLE_INCLUSE=1
if [ -f "$BASE" ]; then
  "{python}" -m tcv scan . --only {tools} --format json --out .git/tcv-hook --quiet --no-history --staged \\
    --baseline "$BASE" --fail-on {fail_on} --only-new
else
  "{python}" -m tcv scan . --only {tools} --format json --out .git/tcv-hook --quiet --no-history --staged \\
    --fail-on {fail_on}
fi
status=$?
if [ $status -eq 1 ]; then
  echo "THE CODE VERIFIER: commit bloccato. Dettagli in .git/tcv-hook/report.json"
fi
exit $status
"""
