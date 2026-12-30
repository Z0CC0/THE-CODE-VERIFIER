"""1.1.5, punto 68: l'estensione di VS Code al salvataggio usa gli strumenti veloci, gli stessi dell'hook dei commit
e dell'hook di Claude Code. L'elenco sta in due lingue (TypeScript e Python): questo collaudo li tiene uguali.

1.2.2: l'estensione parla inglese, e italiano a chi usa VS Code in italiano. Qui si controlla che i due elenchi di
testi (package.nls*.json e l10n/) siano completi e che nel codice non resti un messaggio scritto fuori da li'."""

from __future__ import annotations

import json
import re
from fnmatch import fnmatch
from pathlib import Path

import pytest

from tcv.hooks import FAST_TOOLS
from tcv.tools.sorgente import (
    _apre_regex,
    _fine_regex,
    _fine_stringa,
    argomenti,
    js_senza_commenti,
)

VSCODE = Path(__file__).resolve().parents[1] / "vscode"
SORGENTI = sorted((VSCODE / "src").glob("*.ts"))  # senza src/test
NLS = ("package.nls.json", "package.nls.it.json")
BUNDLE = "l10n/bundle.l10n.it.json"


def _json(nome: str) -> dict:
    def senza_doppioni(coppie):
        chiavi = [k for k, _ in coppie]
        assert len(chiavi) == len(set(chiavi)), f"{nome}: chiavi ripetute"
        return dict(coppie)
    return json.loads((VSCODE / nome).read_text(encoding="utf-8"), object_pairs_hook=senza_doppioni)


def test_strumenti_veloci_uguali_nell_estensione():
    ts = (VSCODE / "src" / "comando.ts").read_text(encoding="utf-8")
    m = re.search(r'export const STRUMENTI_VELOCI =\s*"([^"]+)"', ts)
    assert m and m[1] == FAST_TOOLS
    imp = _json("package.json")["contributes"]["configuration"]
    chiave = imp["properties"]["tcv.strumentiAlSalvataggio"]["markdownDescription"].strip("%")
    for nome in NLS:
        assert f"`{FAST_TOOLS}`" in _json(nome)[chiave], nome


def test_comando_per_la_verifica_completa():
    pkg = _json("package.json")
    assert "tcv.verificaProgetto" in {c["command"] for c in pkg["contributes"]["commands"]}
    assert "verificaProgetto" in (VSCODE / "src" / "extension.ts").read_text(encoding="utf-8")


# ------------------------------------------------------------------ le due lingue
# Parole che in inglese non esistono: basta una per dire che il testo e' rimasto in italiano.
_ITALIANE = re.compile(
    r"\b(?:il|lo|gli|le|un|uno|una|di|del|dello|della|dei|degli|delle|nel|nello|nella|nei|nelle|al|allo|alla|ai|"
    r"alle|dal|dalla|dai|sul|sulla|sui|sulle|con|che|non|sono|questo|questa|ha|ho|si|se|anche|solo|tutti|"
    r"tutto|avviso|avvisi|strumento|strumenti|cartella|progetto|verifica|errore|codice|passo|confermato|"
    r"incerto|falso|positivo|annullata|mostra|apri|metti|trovo|riesco|parte|nessuno|nessun)\b")


def _in_italiano(testo: str) -> bool:
    prosa = re.sub(r"`[^`]*`|\btcv\.\w+", " ", testo)  # comandi e nomi delle impostazioni restano come sono
    return bool(re.search(r"[àèéìòù]|\b\w*[aeiou]'(?!\w)", prosa.lower()) or _ITALIANE.search(prosa.lower()))


def _segnaposto(testo: str) -> set[str]:
    return set(re.findall(r"\{(\w+)\}", testo))


def _testi_fissi(codice: str) -> list[tuple[int, str]]:
    """I testi fra virgolette di un sorgente TypeScript, con la posizione: di un `...` le parti fisse, e anche i testi
    dentro ${...}. Commenti ed espressioni regolari non contano."""
    out: list[tuple[int, str]] = []
    aperti: list[int] = []  # per ogni ${ aperto, le graffe aperte al suo interno
    i, n = 0, len(codice)
    while i < n:
        c = codice[i]
        if codice.startswith("//", i):
            i = codice.find("\n", i) % (n + 1)
        elif codice.startswith("/*", i):
            i = codice.index("*/", i) + 2
        elif c == "/" and _apre_regex(codice, i):
            i = _fine_regex(codice, i)
        elif c in "'\"":
            fine = _fine_stringa(codice, i)
            out.append((i, codice[i + 1:fine - 1]))
            i = fine
        elif c == "`" or (c == "}" and aperti and aperti[-1] == 0):
            if c == "}":
                aperti.pop()
            j = i + 1
            while codice[j] != "`" and not codice.startswith("${", j):
                j += 2 if codice[j] == "\\" else 1
            out.append((i, codice[i + 1:j]))
            if codice[j] == "$":
                aperti.append(0)
                j += 1
            i = j + 1
        else:
            if aperti and c in "{}":
                aperti[-1] += 1 if c == "{" else -1
            i += 1
    return out


def _tradotti() -> dict[str, list[tuple[str, int]]]:
    """Ogni testo inglese passato a vscode.l10n.t (o alla `t` che i moduli puri ricevono): dove, e con quanti valori."""
    out: dict[str, list[tuple[str, int]]] = {}
    for f in SORGENTI:
        codice = js_senza_commenti(f.read_text(encoding="utf-8"))
        for m in re.finditer(r"(?<![\w$])t\(", codice):
            args = [a for a in argomenti(codice, m.end() - 1)[0] if a]
            dove = f"{f.name}:{codice.count(chr(10), 0, m.start()) + 1}"
            assert args and re.fullmatch(r'"(?:[^"\\\n]|\\.)*"', args[0]), \
                f"{dove}: il testo da tradurre va scritto per intero fra virgolette doppie, i valori come {{0}}"
            out.setdefault(json.loads(args[0]), []).append((dove, len(args) - 1))
    return out


def test_testi_di_package_json_nelle_due_lingue():
    pkg = _json("package.json")
    imp = pkg["contributes"]["configuration"]["properties"]
    per_la_persona = [pkg["description"], pkg["capabilities"]["untrustedWorkspaces"]["description"],
                      *(c["title"] for c in pkg["contributes"]["commands"]),
                      *(p["markdownDescription"] for p in imp.values()),
                      *(d for p in imp.values() for d in p.get("enumDescriptions", []))]
    scritti = [t for t in per_la_persona if not re.fullmatch(r"%[^%]+%", t)]
    assert not scritti, f"testi scritti in package.json invece che in package.nls.json: {scritti}"
    usate = set(re.findall(r'"%([^%"]+)%"', (VSCODE / "package.json").read_text(encoding="utf-8")))
    en, it = (_json(nome) for nome in NLS)
    for nome, testi in zip(NLS, (en, it)):
        assert usate == set(testi), f"{nome}: mancano {sorted(usate - set(testi))}, di troppo {sorted(set(testi) - usate)}"
        assert all(t.strip() for t in testi.values()), nome
    assert not [k for k, t in en.items() if _in_italiano(t)]
    assert not [k for k, t in it.items() if t == en[k]], "testi rimasti in inglese"


def test_messaggi_del_codice_nel_file_italiano():
    tradotti, it = _tradotti(), _json(BUNDLE)
    assert len(tradotti) > 40
    mancanti = {t: d[0][0] for t, d in tradotti.items() if t not in it}
    assert not mancanti, f"testi senza italiano in {BUNDLE}: {mancanti}"
    vecchi = sorted(set(it) - set(tradotti))
    assert not vecchi, f"testi di {BUNDLE} che il codice non usa piu': {vecchi}"
    assert not [t for t, v in it.items() if not v.strip() or v == t]


def test_segnaposto_uguali_e_con_il_loro_valore():
    it = _json(BUNDLE)
    diversi = {t: v for t, v in it.items() if _segnaposto(t) != _segnaposto(v)}
    assert not diversi
    for testo, usi in _tradotti().items():
        attesi = {str(n) for n in range(len(_segnaposto(testo)))}
        assert _segnaposto(testo) == attesi, testo
        assert all(valori == len(attesi) for _, valori in usi), (testo, usi)


def test_nessun_messaggio_scritto_fuori_dalle_traduzioni():
    tradotti, italiani = _tradotti(), set(_json(BUNDLE).values())
    assert not [t for t in tradotti if _in_italiano(t)], "nel codice i testi si scrivono in inglese"
    nomi = {"THE CODE VERIFIER"}
    fuori = []
    for f in SORGENTI:
        codice = f.read_text(encoding="utf-8")
        for pos, testo in _testi_fissi(codice):
            if re.search(r"(?<![\w$])t\(\s*$", codice[:pos]) or testo in nomi:
                continue
            una_frase = re.search(r"[^\W\d_]{2,}'?,? +[^\W\d_]{2,}", testo)
            if una_frase or testo in italiani or (" " in testo and _in_italiano(testo)):
                fuori.append(f"{f.name}:{codice.count(chr(10), 0, pos) + 1}: {testo}")
    assert not fuori, f"testi per la persona che non passano da l10n.t: {fuori}"


def test_i_moduli_puri_non_importano_vscode():
    chi = [f.name for f in SORGENTI if re.search(r'from "vscode"|require\("vscode"\)', f.read_text(encoding="utf-8"))]
    assert chi == ["extension.ts"]


@pytest.mark.parametrize("nome", [*NLS, BUNDLE])
def test_le_traduzioni_entrano_nel_pacchetto(nome):
    pkg = _json("package.json")
    assert (VSCODE / pkg["l10n"]).resolve() == (VSCODE / BUNDLE).resolve().parent
    assert "files" not in pkg  # con "files" vsce ignora .vscodeignore: andrebbero elencate anche li'
    righe = (VSCODE / ".vscodeignore").read_text(encoding="utf-8").splitlines()
    escluse = [r.strip() for r in righe if r.strip() and not r.startswith("#")]
    assert escluse and not [r for r in escluse if fnmatch(nome, r.replace("**/", "*"))]
