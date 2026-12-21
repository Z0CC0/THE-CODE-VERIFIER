"""Read CHANGELOG.md and print the releases as JSON.

Used by .github/workflows/release.yml:
    python scripts/release_notes.py  ->  [{"version", "commit", "notes"}, ...]
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

HEADING = re.compile(r"^## \[(\d+\.\d+\.\d+)\][^\n]*$", re.M)
COMMIT = re.compile(r"^Commit:\s*([0-9a-f]{7,40})\s*$", re.M)


def parse_changelog(text: str) -> list[dict]:
    matches = list(HEADING.finditer(text))
    out = []
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        body = text[m.end():end].strip()
        commit = COMMIT.search(body)
        if commit:
            body = COMMIT.sub("", body).strip()
        out.append({"version": m.group(1), "commit": commit.group(1) if commit else None,
                    "notes": body})
    return out


def main() -> int:
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "CHANGELOG.md"
    print(json.dumps(parse_changelog(path.read_text(encoding="utf-8")), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
