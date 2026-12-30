"""GitHub Releases generated from CHANGELOG.md.

    python scripts/release_notes.py            print the releases as JSON
    python scripts/release_notes.py 0.2.1      print the notes of one version
    python scripts/release_notes.py --publish  create missing releases, update changed ones (needs gh)

Every version starts with an "### In short" section ("### In breve" up to
1.2.1, when the changelog was in Italian): one sentence and 3-5 bullets, 8 at
most. That section is the release text; the rest of the
entry is the detail, linked from the release. CHANGELOG.md is the only source:
a release edited by hand on GitHub is overwritten at the next run.
"""

from __future__ import annotations

import json
import os
import re
import subprocess  # tcv: ignore[B404] lancia git e gh con argomenti fissi, senza shell
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO = os.environ.get("GITHUB_REPOSITORY", "Z0CC0/THE-CODE-VERIFIER")

HEADING = re.compile(r"^## \[(\d+\.\d+\.\d+)\][^\n]*$", re.M)
COMMIT = re.compile(r"^Commit:\s*([0-9a-f]{7,40})\s*$", re.M)
BRIEF = re.compile(r"^### In (breve|short)\n(.+?)(?=^#{2,3} |\Z)", re.M | re.S)
BULLET = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+")


def unwrap(text: str) -> str:
    """One line per paragraph or bullet: GitHub Releases show every newline."""
    out: list[str] = []
    for line in text.splitlines():
        line = line.rstrip()
        if not line or not out or not out[-1] or BULLET.match(line):
            out.append(line)
        else:
            out[-1] += " " + line.lstrip()
    return "\n".join(out).strip()


def parse_changelog(text: str) -> list[dict]:
    """Versions from the newest: version, commit (or None), notes."""
    matches = list(HEADING.finditer(text))
    out = []
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        body = text[m.end():end].strip() + "\n"
        commit = COMMIT.search(body)
        brief = BRIEF.search(body)
        out.append({"version": m.group(1), "commit": commit.group(1) if commit else None,
                    "notes": unwrap(brief.group(2)) if brief else "",
                    "italian": bool(brief and brief.group(1) == "breve")})
    return out


def release_body(release: dict, previous: str | None) -> str:
    base = f"https://github.com/{REPO}"
    detail, changes = ("Dettaglio nel", "modifiche al codice") if release.get("italian") else ("Details in the",
                                                                                             "code changes")
    foot = f"{detail} [CHANGELOG]({base}/blob/main/CHANGELOG.md)"
    if previous:
        foot += f" · [{changes}]({base}/compare/v{previous}...v{release['version']})"
    return f"{release['notes']}\n\n{foot}.\n"


def _run(*cmd: str) -> subprocess.CompletedProcess:
    # tcv: ignore[B603] argomenti fissi, senza shell
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", check=False)


def publish(releases: list[dict], tags: set[str]) -> int:
    """Bring GitHub in line with the changelog. Only versions with a tag."""
    listed = _run("gh", "api", "--paginate", f"repos/{REPO}/releases", "--jq",
                  ".[] | {tag: .tag_name, name: .name, body: .body}")
    if listed.returncode:
        print(f"::error::{listed.stderr.strip()}")
        return 1
    online = {r["tag"]: r for r in map(json.loads, listed.stdout.splitlines())}
    tagged = [r for r in releases if f"v{r['version']}" in tags]
    errors = 0
    for i in range(len(tagged) - 1, -1, -1):  # oldest first
        rel = tagged[i]
        tag, title = f"v{rel['version']}", rel["version"]
        if not rel["notes"]:
            errors += 1
            print(f"::error::{tag}: the In short section is missing from CHANGELOG.md")
            continue
        body = release_body(rel, tagged[i + 1]["version"] if i + 1 < len(tagged) else None)
        old = online.get(tag)
        if old and old["name"] == title and (old["body"] or "").replace("\r\n", "\n").strip() == body.strip():
            continue
        with tempfile.TemporaryDirectory() as tmp:
            notes = Path(tmp) / "notes.md"
            notes.write_text(body, encoding="utf-8", newline="\n")
            res = _run("gh", "release", "edit" if old else "create", tag, "--repo", REPO, "--title", title,
                       "--notes-file", str(notes), "--verify-tag",
                       *([] if old else [f"--latest={'true' if i == 0 else 'false'}"]))
        if res.returncode:
            errors += 1
            print(f"::error::{tag}: {res.stderr.strip()}")
        else:
            print(f"{tag}: {'updated' if old else 'created'}")
    return 1 if errors else 0


def main(argv: list[str]) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    releases = parse_changelog((ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))
    if argv == ["--publish"]:
        return publish(releases, set(_run("git", "tag", "--list", "v*").stdout.split()))
    if argv:
        for i, r in enumerate(releases):
            if r["version"] == argv[0]:
                print(release_body(r, releases[i + 1]["version"] if i + 1 < len(releases) else None))
                return 0
        print(f"version {argv[0]} is not in CHANGELOG.md", file=sys.stderr)
        return 1
    print(json.dumps(releases, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
