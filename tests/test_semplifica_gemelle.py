"""Le funzioni gemelle: quali si riconoscono, quali no anche se si somigliano, e quale copia si consiglia di tenere."""

from __future__ import annotations

import textwrap

import pytest

from tcv.letture import albero_python, righe
from tcv.lingua import catalogo
from tcv.semplificazioni.base import IDEA
from tcv.semplificazioni.gemelle import Funzione, Progetto, funzioni_python, proposta_gemelle, raggruppa
from tcv.semplificazioni.importazioni import Importazioni

LEGGI = '''
def {nome}({p}, limite):
    """{doc}"""
    righe = {p}.split("\\n")
    # {doc}
    tenute = [r.strip() for r in righe if r.strip()]
    if len(tenute) > limite:
        tenute = tenute[:limite]
        tenute.append("{fine}")
    corpo = "\\n".join(tenute)
    return corpo.replace("\\t", " ")
'''


def leggi(nome="pulisci", p="testo", doc="Pulisce.", fine="...") -> str:
    return LEGGI.format(nome=nome, p=p, doc=doc, fine=fine)


def _trovate(file: dict[str, str], minimo: int = 3) -> list:
    """Le proposte sulle funzioni Python di `file`, come le fa lo strumento."""
    alberi = {}
    for rel, testo in file.items():
        alberi[rel], errore = albero_python(textwrap.dedent(testo))
        assert alberi[rel] is not None, errore
    imp = Importazioni(set(file))
    for rel, albero in alberi.items():
        imp.leggi_python(rel, albero)
    progetto = Progetto(imp.importa, lambda rel: righe(textwrap.dedent(file[rel])), imp.file, imp.nomi)
    gruppi = raggruppa(funzioni_python(alberi), imp.programmi().get)
    return [p for g in gruppi if (p := proposta_gemelle(g, progetto, minimo))]


def test_uguali_a_meno_di_nomi_docstring_e_commenti():
    p, = _trovate({"app/a.py": leggi(), "app/b.py": leggi("ripulisci", "t", "Toglie le righe vuote e taglia.")})
    assert (p.regola, p.livello) == ("twin-functions", IDEA)
    assert p.posti == [("app/b.py", 2, 11), ("app/a.py", 2, 11)]
    assert p.risparmio == 9  # 10 righe della copia, meno la riga di import
    assert p.messaggio == "`pulisci` e' scritta uguale in 2 posti: tenere quella in app/a.py:2 e importarla negli altri"
    assert p.messaggio.en.startswith("`pulisci` is written the same in 2 places: keep the one in app/a.py:2")
    assert p.dopo == "from a import pulisci as ripulisci"


def test_uguali_tranne_i_valori_diventano_parametri():
    p, = _trovate({"a.py": leggi() + leggi("altra", fine="[taglio]") + leggi("terza", fine="(fine)")})
    assert p.messaggio == "3 funzioni uguali tranne un valore (pulisci, altra, terza): ne basta una con quel valore come parametro"
    assert p.dopo.splitlines() == [
        "def pulisci(testo, limite, value): ...",
        "# pulisci(testo, limite)  ->  pulisci(testo, limite, '...')",
        "# altra(testo, limite)  ->  pulisci(testo, limite, '[taglio]')",
        "# terza(testo, limite)  ->  pulisci(testo, limite, '(fine)')"]
    assert p.risparmio == 18


def test_un_gruppo_solo_con_tutti_i_posti():
    p, = _trovate({f"m{i}.py": leggi() for i in range(5)})
    assert len(p.posti) == 5 and p.risparmio == 36


@pytest.mark.parametrize("file", [
    # troppo corte: quattro istruzioni
    {"a.py": "def f(x):\n    a = x + 1\n    b = a * 2\n    c = b - x\n    return c\n",
     "b.py": "def g(x):\n    a = x + 1\n    b = a * 2\n    c = b - x\n    return c\n"},
    # chiamano funzioni diverse
    {"a.py": leggi(), "b.py": leggi().replace(".strip()", ".rstrip()")},
    # leggono due variabili di modulo diverse con lo stesso nome
    {"a.py": "VISTE = []\n" + leggi().replace("tenute.append(", "VISTE.append("),
     "b.py": "VISTE = []\n" + leggi().replace("tenute.append(", "VISTE.append(")},
    # lo stesso nome viene da due moduli diversi
    {"a.py": "from x import taglia\n" + leggi().replace("tenute[:limite]", "taglia(tenute, limite)"),
     "b.py": "from y import taglia\n" + leggi().replace("tenute[:limite]", "taglia(tenute, limite)")},
    # quattro valori diversi: troppi parametri
    {"a.py": leggi(), "b.py": leggi(fine="x").replace('"\\t"', '"\\r"').replace('" ")', '"")').replace('"\\n".join', '"|".join')},
    # due programmi che non si vedono: nessuno puo' importare dall'altro
    {"uno/a.py": leggi(), "due/a.py": leggi()},
])
def test_quelle_che_non_sono_gemelle(file):
    assert _trovate(file) == []


def test_metodi_della_stessa_interfaccia():
    """Lo stesso metodo in classi diverse, con valori diversi, cambia apposta. Uguale in tutto resta una copia."""
    def classe(nome, fine):
        corpo = textwrap.indent(leggi("mostra", fine=fine).replace("(testo, ", "(self, testo, "), "    ")
        return f"class {nome}:\n{corpo}\n"
    assert _trovate({"a.py": classe("Rosso", "rosso") + classe("Verde", "verde")}) == []
    p, = _trovate({"a.py": classe("Rosso", "x") + classe("Verde", "x")})
    assert "nella classe da cui le altre ereditano" in p.messaggio


def test_quale_tenere_senza_girare_in_tondo():
    """b importa a: si tiene quella in a. Se si importano a vicenda serve un modulo a parte, e si dice."""
    p, = _trovate({"pacco/__init__.py": "", "pacco/a.py": leggi(), "pacco/b.py": "from pacco import a\n" + leggi()})
    assert p.posti[0][0] == "pacco/b.py" and p.dopo == "from pacco.a import pulisci"
    p, = _trovate({"pacco/__init__.py": "", "pacco/a.py": "from pacco import b\n" + leggi(),
                   "pacco/b.py": "from pacco import a\n" + leggi()})
    assert "in un modulo che gli altri possono importare" in p.messaggio and "giro di import" in p.rischio


def test_una_funzione_dentro_una_copia_si_dice_una_volta():
    dentro = textwrap.indent(leggi("interna"), "    ")
    fuori = "def fuori(a, limite):\n" + dentro + "    b = interna(a, limite)\n    c = b.upper()\n    d = c + b\n    return d\n"
    p, = _trovate({"a.py": fuori, "b.py": fuori})
    assert p.posti[0][1] == 1


def test_javascript_come_si_importa():
    def f(file, moduli, nome="durata"):
        return Funzione(file, nome, 1, 8, "x", ["1"], ["s"], linguaggio="js", moduli=moduli)
    file = {"src/a.ts": "\n" * 9, "src/viste/b.ts": "\n" * 9}
    p = Progetto({}, lambda rel: file[rel].split("\n"), set(file))
    g, = raggruppa([f("src/a.ts", "esm"), f("src/viste/b.ts", "esm", "quanto")])
    assert proposta_gemelle(g, p).dopo == 'import { durata as quanto } from "../a";'
    g, = raggruppa([f("src/a.ts", "cjs"), f("src/viste/b.ts", "cjs")])
    assert proposta_gemelle(g, p).dopo == 'const { durata } = require("../a");'
    g, = raggruppa([f("src/a.ts", "script"), f("src/viste/b.ts", "script")])
    assert "caricare quel file" in proposta_gemelle(g, p).messaggio


def test_ogni_messaggio_ha_l_inglese():
    en = catalogo("en")
    assert sum("scritta uguale in {n} posti" in k for k in en) == 5
