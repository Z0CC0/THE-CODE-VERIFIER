"""Project version numbering.

Scheme: 1.1.8 -> 1.1.9 -> 1.2.0 -> 1.2.1 ... 1.9.9 -> 2.1.0
- the last number goes up by one, up to 9;
- after .9 the middle number goes up and the last restarts from 0 (until 1.1.9 it restarted from 1: 0.7.9 -> 0.8.1);
- after x.9.9 the first number goes up and the release is (x+1).1.0.
"""

from __future__ import annotations

import re

from tcv.lingua import tr

_VERSION_RE = re.compile(r"^(\d+)\.(\d)\.(\d)$")


def parse(version: str) -> tuple[int, int, int]:
    m = _VERSION_RE.match(version.strip())
    if not m:
        raise ValueError(tr("versione non valida: {versione!r} (formato atteso X.Y.Z, Y e Z da 0 a 9)", versione=version))
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def next_version(version: str) -> str:
    major, minor, patch = parse(version)
    if patch < 9:
        return f"{major}.{minor}.{patch + 1}"
    if minor < 9:
        return f"{major}.{minor + 1}.0"
    return f"{major + 1}.1.0"


def is_valid(version: str) -> bool:
    try:
        _major, minor, _patch = parse(version)
    except ValueError:
        return False
    return minor != 0
