"""Small line-based editor for `.tcv.toml`.

Changes one key, appends or removes one `[[suppress]]` block, and keeps every
other line as it is: the comments written by a person stay where they are.
The result is always parsed again with tomllib before it is used.
"""

from __future__ import annotations

import json
import re
import tomllib

_HEADER = re.compile(r"^\s*\[(\[)?\s*([A-Za-z0-9_.-]+)\s*\]?\]\s*(#.*)?$")


def to_toml(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)  # a JSON string is a valid TOML basic string
    if isinstance(value, list):
        return "[" + ", ".join(to_toml(v) for v in value) + "]"
    raise TypeError(f"valore non rappresentabile in TOML: {value!r}")


def _headers(lines: list[str]) -> list[tuple[int, str, bool]]:
    """(line index, name, is array of tables) for every table header."""
    out = []
    for i, line in enumerate(lines):
        m = _HEADER.match(line)
        if m:
            out.append((i, m.group(2), bool(m.group(1))))
    return out


def _section_span(lines: list[str], section: str) -> tuple[int, int] | None:
    heads = _headers(lines)
    for k, (i, name, array) in enumerate(heads):
        if name == section and not array:
            end = heads[k + 1][0] if k + 1 < len(heads) else len(lines)
            return i, end
    return None


def set_value(text: str, section: str, key: str, value) -> str:
    lines = text.splitlines()
    new_line = f"{key} = {to_toml(value)}"
    span = _section_span(lines, section)
    if span is None:
        if lines and lines[-1].strip():
            lines.append("")
        lines += [f"[{section}]", new_line]
        return "\n".join(lines) + "\n"
    start, end = span
    key_re = re.compile(rf"^\s*{re.escape(key)}\s*=")
    commented_re = re.compile(rf"^\s*#\s*{re.escape(key)}\s*=")
    for i in range(start + 1, end):
        if key_re.match(lines[i]):
            lines[i] = new_line
            return "\n".join(lines) + "\n"
    for i in range(start + 1, end):
        if commented_re.match(lines[i]):  # put it next to the commented example
            lines.insert(i + 1, new_line)
            return "\n".join(lines) + "\n"
    last = start
    for i in range(start + 1, end):
        if lines[i].strip():
            last = i
    lines.insert(last + 1, new_line)
    return "\n".join(lines) + "\n"


def unset_value(text: str, section: str, key: str) -> str:
    """Comment out the key (the default applies again)."""
    lines = text.splitlines()
    span = _section_span(lines, section)
    if span is None:
        return text
    key_re = re.compile(rf"^(\s*)({re.escape(key)}\s*=.*)$")
    for i in range(span[0] + 1, span[1]):
        m = key_re.match(lines[i])
        if m:
            lines[i] = f"{m.group(1)}# {m.group(2)}"
    return "\n".join(lines) + "\n"


def append_table(text: str, name: str, values: dict) -> str:
    lines = text.splitlines()
    if lines and lines[-1].strip():
        lines.append("")
    lines.append(f"[[{name}]]")
    lines += [f"{k} = {to_toml(v)}" for k, v in values.items() if v is not None]
    return "\n".join(lines) + "\n"


def remove_table(text: str, name: str, index: int) -> str:
    """Remove the index-th (from 0) `[[name]]` block."""
    lines = text.splitlines()
    heads = _headers(lines)
    blocks = [k for k, (_, n, array) in enumerate(heads) if n == name and array]
    if not 0 <= index < len(blocks):
        raise IndexError(index)
    k = blocks[index]
    start = heads[k][0]
    end = heads[k + 1][0] if k + 1 < len(heads) else len(lines)
    while end > start + 1 and not lines[end - 1].strip():
        end -= 1
    del lines[start:end]
    while start < len(lines) and start > 0 and not lines[start].strip() and not lines[start - 1].strip():
        del lines[start]
    return "\n".join(lines).rstrip("\n") + "\n" if lines else ""


def parse(text: str) -> dict:
    return tomllib.loads(text)
