"""Da dove arriva una dipendenza: pnpm, npm e Cargo."""

import json

from tcv.catene import catena, spiega_catena

PNPM = """---
lockfileVersion: '9.0'

importers:

  .:
    packageManagerDependencies:
      pnpm:
        specifier: 12.0.0
        version: 12.0.0

---
lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      zip-local:
        specifier: ^0.3.5
        version: 0.3.5
    devDependencies:
      '@scope/tool':
        specifier: 1.0.0
        version: 1.0.0(peer@2.0.0)

packages:

  jszip@2.7.0:
    resolution: {integrity: x}

snapshots:

  '@scope/tool@1.0.0(peer@2.0.0)':
    dependencies:
      jszip: 2.7.0

  jszip@2.7.0:
    dependencies:
      pako: 1.0.11

  pako@1.0.11: {}

  zip-local@0.3.5:
    dependencies:
      jszip: 2.7.0
"""


def test_pnpm(tmp_path):
    lock = tmp_path / "pnpm-lock.yaml"
    lock.write_text(PNPM, encoding="utf-8")
    assert catena(lock, "pako", "1.0.11") in (["@scope/tool@1.0.0", "jszip@2.7.0", "pako@1.0.11"],
                                               ["zip-local@0.3.5", "jszip@2.7.0", "pako@1.0.11"])
    assert catena(lock, "zip-local", "0.3.5") == ["zip-local@0.3.5"]
    assert catena(lock, "assente", "1.0.0") is None
    assert spiega_catena(["zip-local@0.3.5", "jszip@2.7.0"]).endswith("si sistema aggiornando zip-local")


def test_npm_package_lock(tmp_path):
    lock = tmp_path / "package-lock.json"
    lock.write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"a": "^1"}},
        "node_modules/a": {"version": "1.0.0", "dependencies": {"b": "^2"}},
        "node_modules/a/node_modules/b": {"version": "2.0.0", "dependencies": {"c": "*"}},
        "node_modules/b": {"version": "3.0.0"},
        "node_modules/c": {"version": "4.0.0"}}}), encoding="utf-8")
    assert catena(lock, "c", "4.0.0") == ["a@1.0.0", "b@2.0.0", "c@4.0.0"]
    assert catena(lock, "b", "3.0.0") is None  # installato ma non richiesto da nessuno


def test_cargo_lock(tmp_path):
    lock = tmp_path / "Cargo.lock"
    lock.write_text('version = 4\n\n[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = [\n "slint",\n]\n\n'
                    '[[package]]\nname = "slint"\nversion = "1.19.1"\nsource = "registry+x"\n'
                    'dependencies = [\n "zbus 5.19.0",\n]\n\n'
                    '[[package]]\nname = "zbus"\nversion = "5.19.0"\nsource = "registry+x"\n', encoding="utf-8")
    assert catena(lock, "zbus", "5.19.0") == ["slint@1.19.1", "zbus@5.19.0"]


def test_broken_lockfiles_give_none(tmp_path):
    for nome, testo in (("package-lock.json", "{non json"), ("pnpm-lock.yaml", "::"), ("Cargo.lock", "")):
        p = tmp_path / nome
        p.write_text(testo, encoding="utf-8")
        assert catena(p, "x", "1") is None
