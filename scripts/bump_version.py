"""Bump the project version following the project's numbering scheme.

    python scripts/bump_version.py          # show current and next version
    python scripts/bump_version.py --write  # update pyproject.toml and src/tcv/__init__.py
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from tcv.versioning import next_version  # noqa: E402

PYPROJECT = ROOT / "pyproject.toml"
RIUTILIZZABILE = ROOT / ".github" / "workflows" / "tcv-riutilizzabile.yml"
INIT = ROOT / "src" / "tcv" / "__init__.py"


def current() -> str:
    m = re.search(r'^version = "([^"]+)"', PYPROJECT.read_text(encoding="utf-8"), re.M)
    if not m:
        raise SystemExit("versione non trovata in pyproject.toml")
    return m.group(1)


def main() -> int:
    cur = current()
    nxt = next_version(cur)
    print(f"attuale: {cur}\nsuccessiva: {nxt}")
    if "--write" in sys.argv:
        for path, pattern, repl in (
            (PYPROJECT, r'^version = "[^"]+"', f'version = "{nxt}"'),
            (INIT, r'^__version__ = "[^"]+"', f'__version__ = "{nxt}"'),
            # il workflow riutilizzabile usa l'azione della sua stessa versione
            (RIUTILIZZABILE, r'(uses: Z0CC0/THE-CODE-VERIFIER@)v[0-9.]+', rf'\g<1>v{nxt}'),
        ):
            text = path.read_text(encoding="utf-8")
            path.write_text(re.sub(pattern, repl, text, count=1, flags=re.M), encoding="utf-8")
        print("aggiornati pyproject.toml, src/tcv/__init__.py e il workflow riutilizzabile; aggiungere la voce in "
              "CHANGELOG.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
