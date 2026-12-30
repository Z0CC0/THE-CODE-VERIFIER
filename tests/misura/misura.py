"""Quanti pericoli veri trova THE CODE VERIFIER e quanti falsi allarmi da', su casi di cui si sa gia' la risposta.

    python tests/misura/misura.py                      solo i controlli interni (niente da installare)
    python tests/misura/misura.py --con opengrep       anche Opengrep, bandit e il lettore di JavaScript
    python tests/misura/misura.py --con tutti          tutti gli strumenti installati
    python tests/misura/misura.py --confronta          finisce con codice 1 se un caso va peggio di attesi.json
    python tests/misura/misura.py --scrivi             i numeri di oggi diventano quelli attesi
    python tests/misura/misura.py --tabelle it         le tabelle di PRECISIONE.md, da attesi.json (en: PRECISIONE.en.md)

`verita.json` dice per ogni caso (un file, o una cartella con piu' file) se c'e' davvero un pericolo e di che tipo.
Un caso risulta segnalato se ha almeno un risultato di sicurezza attivo di gravita' media o piu'. I casi si copiano
in una cartella provvisoria e si analizzano tutti insieme, come un progetto non fidato. I casi in `ciechi/` li ha
scritti qualcuno che non conosceva i controlli di TCV.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterable
from pathlib import Path

from tcv import luoghi

QUI = Path(__file__).resolve().parent
ATTESI = QUI / "attesi.json"
CONTANO = {"critical", "high", "medium"}
GRUPPI = {"primi": "i primi 40 casi", "aggiunti": "i casi aggiunti", "ciechi": "i casi alla cieca",
          "altri": "altri linguaggi"}
PARLANO_D_ALTRO = {"server-aperti": "accessi"}   # app.listen() senza indirizzo non c'entra con la query di quel caso
INTERNI = ("flow", "secrets", "logic", "redos", "server-aperti", "web", "crittografia")
ESTERNI = ("opengrep", "bandit", "flow-js")
MODI = {"interni": INTERNI, "opengrep": (*INTERNI, *ESTERNI), "tutti": ()}


def leggi(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def ambiente(cartella: Path, strumenti: Iterable[str]) -> dict[str, str]:
    """Niente preferenze ne' verdetti di chi lancia la misura; coi soli controlli interni nemmeno i suoi strumenti,
    cosi' i numeri sono gli stessi su ogni computer."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("TCV_")}
    env["TCV_HOME"] = str(cartella / "tcv")
    if tuple(strumenti) == INTERNI:
        env["TCV_TOOLS_DIR"] = str(cartella / "strumenti")
    else:
        env["TCV_TOOLS_DIR"] = str(luoghi.strumenti())
        if altra := luoghi.strumenti_in_lettura():
            env["TCV_TOOLS_READONLY_DIR"] = str(altra)
    return env


def analizza(casi: Path, strumenti: Iterable[str], cartella: Path) -> dict:
    """Il report di TCV su una copia dei casi: nella cartella dei collaudi varrebbero come codice di prova."""
    copia = cartella / "casi"
    shutil.copytree(casi, copia)
    comando = [sys.executable, "-m", "tcv", "scan", str(copia), "--untrusted", "--no-history", "--no-cache", "--quiet",
               "--format", "json", "--out", str(cartella / "esito")]
    if strumenti:
        comando += ["--only", ",".join(strumenti)]
    r = subprocess.run(comando, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
                       env=ambiente(cartella, strumenti))
    report = cartella / "esito" / "report.json"
    if not report.is_file():
        sys.exit("TCV non ha scritto il report:\n" + r.stderr[-2000:])
    return leggi(report)


def caso_di(path: str, verita: dict) -> str | None:
    """Il caso a cui appartiene un file: il file stesso, o la cartella che lo contiene."""
    parti = path.replace("\\", "/").split("/")
    return next((c for n in range(len(parti), 0, -1) if (c := "/".join(parti[:n])) in verita), None)


def segnalati(report: dict, verita: dict) -> dict[str, set[str]]:
    """caso -> gli strumenti che lo segnalano."""
    out: dict[str, set[str]] = {}
    for f in report["findings"]:
        if f["status"] == "active" and f["category"] == "security" and f["severity"] in CONTANO and f["path"]:
            caso = caso_di(f["path"], verita)
            if caso is not None and verita[caso]["tipo"] == PARLANO_D_ALTRO.get(f["tool"], verita[caso]["tipo"]):
                out.setdefault(caso, set()).update([f["tool"], *f.get("also_reported_by", [])])
    return out


def mancanti(report: dict, voluti: Iterable[str]) -> list[str]:
    """Gli strumenti che dovevano girare e non hanno girato."""
    stati = {t["name"]: t["state"] for t in report["tools"]}
    return sorted(n for n in voluti or stati if stati.get(n) not in ("ok", "skipped" if not voluti else "ok"))


def conta(verita: dict, trovati: dict[str, set[str]], casi: Iterable[str]) -> dict[str, int]:
    casi = list(casi)
    veri = [c for c in casi if verita[c]["pericolo"]]
    sicuri = [c for c in casi if not verita[c]["pericolo"]]
    return {"pericoli": len(veri), "trovati": sum(c in trovati for c in veri),
            "sicuri": len(sicuri), "falsi": sum(c in trovati for c in sicuri)}


def punteggio(n: dict[str, int]) -> int:
    """Da -100 a 100: quanti pericoli su cento trova meno quanti falsi allarmi su cento da'. Segnalare tutto da' 0."""
    return round(100 * n["trovati"] / max(n["pericoli"], 1) - 100 * n["falsi"] / max(n["sicuri"], 1))


def per_strumento(verita: dict, trovati: dict[str, set[str]]) -> dict[str, dict[str, int]]:
    """strumento -> pericoli trovati, quelli che trova solo lui, falsi allarmi (un caso puo' avere piu' strumenti)."""
    out = {}
    for s in sorted({s for quali in trovati.values() for s in quali}):
        suoi = {c for c, quali in trovati.items() if s in quali}
        n = conta(verita, {c: {s} for c in suoi}, verita)
        out[s] = {"trovati": n["trovati"], "da_solo": sum(verita[c]["pericolo"] and trovati[c] == {s} for c in suoi), "falsi": n["falsi"]}
    return out


def tabelle(verita: dict, trovati: dict[str, set[str]]) -> str:
    righe = []

    def riga(nome: str, n: dict[str, int], fine: str = "") -> None:
        righe.append(f"  {nome:<20} trovati {n['trovati']:>3} su {n['pericoli']:<3}  falsi allarmi {n['falsi']:>3} su {n['sicuri']:<3}{fine}")

    for gruppo, nome in GRUPPI.items():
        n = conta(verita, trovati, [c for c in verita if c.startswith(gruppo + "/")])
        riga(nome, n, f"  punteggio {punteggio(n)}")
    n = conta(verita, trovati, verita)
    riga("in tutto", n, f"  punteggio {punteggio(n)}")
    righe.append("\nPer tipo di pericolo")
    for tipo in sorted({v["tipo"] for v in verita.values()}):
        riga(tipo, conta(verita, trovati, [c for c, v in verita.items() if v["tipo"] == tipo]))
    righe.append("\nPer strumento (un caso puo' averne piu' di uno)")
    for s, n in per_strumento(verita, trovati).items():
        righe.append(f"  {s:<20} trovati {n['trovati']:>3} (da solo {n['da_solo']:>2})  falsi allarmi {n['falsi']:>3}")
    return "\n".join(righe)


PAROLE = {
    "it": {"casi": "Casi", "tipo": "Tipo di pericolo", "trovati": "Pericoli trovati", "falsi": "Falsi allarmi", "punti": "Punteggio",
           "strumento": "Strumento", "solo": "Trovati solo da lui", "su": "su", "tutto": "**in tutto**"},
    "en": {"casi": "Cases", "tipo": "Kind of danger", "trovati": "Dangers found", "falsi": "False alarms", "punti": "Score",
           "strumento": "Tool", "solo": "Found only by it", "su": "of", "tutto": "**all together**",
           "i primi 40 casi": "the first 40 cases", "i casi aggiunti": "the added cases", "i casi alla cieca": "the blind cases",
           "altri linguaggi": "other languages", "accessi": "access", "cifratura": "encryption", "codice": "code", "comandi": "commands",
           "indirizzi": "addresses", "oggetti": "objects", "pagine": "pages", "percorsi": "paths", "reindirizzamenti": "redirects", "sql": "sql",
           "espressioni": "regular expressions", "modelli": "templates", "ricostruzione": "deserialization"},
}


def tabelle_md(verita: dict, attesi: dict, lingua: str) -> str:
    """Le tabelle di PRECISIONE.md: dai numeri attesi, cosi' il documento non puo' dire altro."""
    p = PAROLE[lingua]
    trovati = {c: {"?"} for c, v in verita.items() if (c not in attesi["mancati"] if v["pericolo"] else c in attesi["falsi"])}

    def riga(nome: str, casi: list[str], punti: bool) -> str:
        n = conta(verita, trovati, casi)
        voci = [f"{n['trovati']} {p['su']} {n['pericoli']}", f"{n['falsi']} {p['su']} {n['sicuri']}" if n["sicuri"] else "-"]
        return "| " + " | ".join([nome, *voci, *([str(punteggio(n)) if n["sicuri"] else "-"] if punti else [])]) + " |"

    righe = [f"| {p['casi']} | {p['trovati']} | {p['falsi']} | {p['punti']} |", "|---|---|---|---|"]
    righe += [riga(p.get(nome, nome), [c for c in verita if c.startswith(g + "/")], True) for g, nome in GRUPPI.items()]
    righe += [riga(p["tutto"], list(verita), True), "", f"| {p['tipo']} | {p['trovati']} | {p['falsi']} |", "|---|---|---|"]
    righe += [riga(p.get(t, t), [c for c, v in verita.items() if v["tipo"] == t], False) for t in sorted({v["tipo"] for v in verita.values()})]
    righe += ["", f"| {p['strumento']} | {p['trovati']} | {p['solo']} | {p['falsi']} |", "|---|---|---|---|"]
    righe += [f"| `{s}` | {n['trovati']} | {n['da_solo']} | {n['falsi']} |" for s, n in attesi["strumenti"].items()]
    return "\n".join(righe)


def esiti(verita: dict, trovati: dict[str, set[str]]) -> dict[str, list[str]]:
    return {"mancati": sorted(c for c, v in verita.items() if v["pericolo"] and c not in trovati),
            "falsi": sorted(c for c, v in verita.items() if not v["pericolo"] and c in trovati)}


def peggiorati(oggi: dict[str, list[str]], attesi: dict[str, list[str]]) -> list[str]:
    """I casi che prima andavano bene e ora no."""
    return [f"non lo trova piu': {c}" for c in oggi["mancati"] if c not in attesi["mancati"]] + \
        [f"nuovo falso allarme: {c}" for c in oggi["falsi"] if c not in attesi["falsi"]]


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=(__doc__ or "").split("\n", maxsplit=1)[0])
    p.add_argument("--con", choices=sorted(MODI), default="interni", help="quali strumenti usare (predefinito: interni)")
    p.add_argument("--confronta", action="store_true", help="codice 1 se un caso va peggio di attesi.json")
    p.add_argument("--scrivi", action="store_true", help="scrive in attesi.json i numeri di oggi")
    p.add_argument("--tabelle", choices=sorted(PAROLE), help="stampa le tabelle per PRECISIONE.md dai numeri attesi")
    p.add_argument("--report", type=Path, help="usa un report.json gia' fatto sulla cartella casi/, senza analizzare")
    a = p.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    verita = leggi(QUI / "verita.json")
    if a.tabelle:
        print(tabelle_md(verita, leggi(ATTESI)[a.con], a.tabelle))
        return 0
    if a.report:
        report = leggi(a.report)
    else:
        with tempfile.TemporaryDirectory(prefix="tcv-misura-", ignore_cleanup_errors=True) as d:
            report = analizza(QUI / "casi", MODI[a.con], Path(d))
    trovati = segnalati(report, verita)
    oggi, senza = esiti(verita, trovati), mancanti(report, MODI[a.con])
    print(f"THE CODE VERIFIER {report['version']}, strumenti: {a.con}")
    print("non hanno girato: " + (", ".join(senza) or "nessuno") + "\n")
    print(tabelle(verita, trovati))
    for nome, titolo in (("mancati", "Pericoli non trovati"), ("falsi", "Falsi allarmi")):
        print(f"\n{titolo}")
        for c in oggi[nome]:
            print(f"  {c}" + (f"  ({', '.join(sorted(trovati[c]))})" if c in trovati else ""))
    if senza and a.con != "tutti" and (a.confronta or a.scrivi):
        print(f"\nMancano strumenti ({', '.join(senza)}): i numeri non si possono confrontare.")
        return 2
    attesi = leggi(ATTESI) if ATTESI.is_file() else {}
    if a.scrivi:
        attesi[a.con] = {"versione": report["version"], **oggi, "strumenti": per_strumento(verita, trovati)}
        ATTESI.write_text(json.dumps(attesi, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    elif a.confronta:
        peggio = peggiorati(oggi, attesi[a.con])
        print("\n" + ("\n".join(peggio) if peggio else "Nessun caso va peggio di prima."))
        return int(bool(peggio))
    return 0


if __name__ == "__main__":
    sys.exit(main())
