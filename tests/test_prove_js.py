"""Le prove in JavaScript e TypeScript (tcv.prove): quando un controllo rende davvero sicura un'operazione, e quando
sembra soltanto. I casi stanno in casi_prove_js.py.

Gli alberi li scrive @babel/parser. Per non scaricarlo nei collaudi sono salvati in prove_js_alberi.json; quando il
lettore e' installato, un collaudo controlla che siano ancora quelli. Per rifarli dopo aver cambiato un caso:

    TCV_TOOLS_DIR=<cartella che contiene flow-js/node> python tests/test_prove_js.py
"""

import hashlib
import json
import lzma
import sys
import textwrap
from base64 import b85decode, b85encode
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from casi_prove_js import (
    ALTRI_FILE_BASTA,
    ALTRI_FILE_NON_BASTA,
    BASTA,
    NON_BASTA,
    PREMESSA,
)

from tcv.prove.javascript import ProveJavascript
from tcv.prove.risultati import leggi_alberi
from tcv.runner import which
from tcv.tools import flow_js

ALBERI = Path(__file__).with_name("prove_js_alberi.json")


def sorgenti(caso) -> dict[str, str]:
    file = {k: v for k, v in caso.items() if k != "package.json"} if isinstance(caso, dict) else {"app.js": caso}
    return {rel: (PREMESSA if rel == "app.js" else "") + textwrap.dedent(t).lstrip("\n") for rel, t in file.items()}


def chiave(rel: str, testo: str) -> str:
    return hashlib.sha256(testo.encode()).hexdigest()[:12] + Path(rel).suffix


def tutti() -> dict[str, str]:
    """impronta e tipo di file -> sorgente, per ogni file di ogni caso."""
    casi = [c[-1] for gruppo in (NON_BASTA, ALTRI_FILE_NON_BASTA, BASTA, ALTRI_FILE_BASTA) for c in gruppo.values()]
    return {chiave(rel, t): t for c in casi for rel, t in sorgenti(c).items()}


def leggi(testi: dict[str, str], cartella: Path) -> dict[str, list]:
    for k, t in testi.items():
        (cartella / k).write_text(t, encoding="utf-8")
    return leggi_alberi(which("node"), {k: cartella / k for k in testi})


@pytest.fixture(scope="module")
def alberi():
    return json.loads(lzma.decompress(b85decode("".join(json.loads(ALBERI.read_text(encoding="utf-8"))))))


def motivo(alberi, tipo: str, caso):
    file = sorgenti(caso)
    manca = [rel for rel, t in file.items() if chiave(rel, t) not in alberi]
    assert not manca, f"albero da rifare (vedi in cima al file): {manca}"
    dove, riga = next((rel, i) for rel, t in file.items() for i, r in enumerate(t.splitlines(), 1) if "// QUI" in r)
    pacchetti = {"package.json": json.loads(caso["package.json"])} if "package.json" in caso and isinstance(caso, dict) else {}
    prove = ProveJavascript(file, {rel: alberi[chiave(rel, t)] for rel, t in file.items()}, pacchetti=pacchetti)
    assert not prove.an.unreadable
    trovato = prove.motivo(dove, tipo, (riga, None, riga, None))
    return None if trovato is None else str(trovato)


@pytest.mark.parametrize("nome", [*NON_BASTA, *ALTRI_FILE_NON_BASTA])
def test_un_controllo_che_non_basta_non_prova_niente(alberi, nome):
    tipo, codice = {**NON_BASTA, **ALTRI_FILE_NON_BASTA}[nome]
    assert motivo(alberi, tipo, codice) is None


@pytest.mark.parametrize("nome", [*BASTA, *ALTRI_FILE_BASTA])
def test_un_controllo_che_basta_si_dice_quale(alberi, nome):
    tipo, atteso, codice = {**BASTA, **ALTRI_FILE_BASTA}[nome]
    trovato = motivo(alberi, tipo, codice)
    assert trovato is not None and atteso in trovato


def test_gli_alberi_salvati_sono_quelli_di_oggi(alberi, tmp_path, strumenti_veri):
    if flow_js.parser_version() is None or which("node") is None:
        pytest.skip("@babel/parser non installato")
    assert leggi(tutti(), tmp_path) == alberi


if __name__ == "__main__":
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        nuovi = leggi(tutti(), Path(d))
    # tutti insieme: si somigliano, e cosi' il file resta piccolo
    testo = b85encode(lzma.compress(json.dumps(dict(sorted(nuovi.items())), separators=(",", ":")).encode(), preset=9)).decode()
    ALBERI.write_text(json.dumps(textwrap.wrap(testo, 160), indent=0) + "\n", encoding="utf-8", newline="\n")
    print(len(nuovi), "alberi,", ALBERI.stat().st_size, "byte")
