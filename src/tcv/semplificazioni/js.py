"""JavaScript e TypeScript: il lavoro lo fa uno script Node (rules/semplifica-js.mjs) con lo stesso @babel/parser di
flow-js; qui si lancia, si contano le righe e si mettono le parole."""

from __future__ import annotations

import json
import posixpath
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from tcv.lingua import M_, Testo, tr
from tcv.runner import first_line, run
from tcv.semplificazioni.base import CHECK, SAFE, Proposta, numero_righe, senza_sovrapposte, tutti_insieme
from tcv.semplificazioni.gemelle import Funzione

SCRIPT = Path(__file__).resolve().parents[1] / "rules" / "semplifica-js.mjs"
ESTENSIONI = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts")


@dataclass
class Letto:
    """Cio' che lo script ha capito dei file."""

    proposte: dict[str, list[Proposta]] = field(default_factory=dict)
    funzioni: list[Funzione] = field(default_factory=list)
    importa: dict[str, set[str]] = field(default_factory=dict)
    non_letti: list[str] = field(default_factory=list)


class NodeNonRiesce(Exception):
    """Lo script non e' arrivato in fondo: la parte JavaScript manca, il resto dello strumento no."""


def leggi(node: str, parser: Path, radice: Path, file: list[str], limite: int, minimo: int, workdir: Path,
          timeout: int) -> Letto:
    """Legge i file e ne riporta proposte, funzioni e import."""
    elenco, uscita = workdir / "semplifica-file.json", workdir / "semplifica-js.jsonl"
    elenco.write_text(json.dumps({"limite": limite, "file": [[r, str(radice / r)] for r in file]}), encoding="utf-8")
    res = run([node, str(SCRIPT), str(parser), str(elenco), str(uscita)], timeout=timeout)
    if res.timed_out:
        raise NodeNonRiesce(tr("la lettura dei file con @babel/parser non e' finita entro {secondi} s", secondi=timeout))
    if res.returncode != 0 or not uscita.is_file():
        raise NodeNonRiesce(first_line(res.stderr) or first_line(res.stdout) or f"exit code {res.returncode}")
    letto, tutti = Letto(), set(file)
    with uscita.open(encoding="utf-8") as fh:
        for riga in fh:
            dati = json.loads(riga)
            rel = dati["p"]
            if dati.get("e"):
                letto.non_letti.append(rel)
                continue
            letto.importa[rel] = {f for s in dati["i"] if (f := risolvi(rel, s, tutti))}
            letto.funzioni += [_funzione(rel, f, dati["t"], tutti) for f in dati["f"]]
            if dati["c"]:
                righe = _righe(radice / rel)
                trovate = [p for c in dati["c"] if (p := _proposta(c, righe, minimo))]
                letto.proposte[rel] = senza_sovrapposte(trovate)
    return letto


def _righe(percorso: Path) -> list[str]:
    testo = percorso.read_text(encoding="utf-8-sig", errors="replace")
    return testo.replace("\r\n", "\n").replace("\r", "\n").split("\n")


def _funzione(rel: str, f: dict, tipo: str, file: set[str]) -> Funzione:
    liberi = []
    for origine in f["l"]:
        if origine.startswith("import ."):  # lo stesso file importato da due cartelle ha due percorsi diversi
            _parola, specie, nome = origine.split(" ", 2)
            origine = f"import {risolvi(rel, specie, file) or specie} {nome}"
        liberi.append(origine)
    return Funzione(rel, f["n"], f["a"], f["b"], f["k"], f["v"], f["p"], f["c"], tuple(liberi), "js", tipo)


def risolvi(da: str, specie: str, file: set[str]) -> str | None:
    """Il file del progetto che `import ... from "./x"` legge, scritto in `da`."""
    base = posixpath.normpath((PurePosixPath(da).parent / specie).as_posix())
    senza = base[:-3] if base.endswith(".js") else base  # in TypeScript si scrive .js e il file e' .ts
    candidati = [base, *(base + e for e in ESTENSIONI), *(senza + e for e in (".ts", ".tsx")),
                 *(f"{base}/index{e}" for e in ESTENSIONI)]
    return next((c for c in candidati if c in file), None)


def _proposta(c: dict, righe: list[str], minimo: int) -> Proposta | None:
    risparmio = c["b"] - c["a"] + 1 - numero_righe(c["d"])
    if risparmio - c["u"] < minimo:
        return None
    rischio = tutti_insieme([_rischio(chiave, dati) for chiave, dati in c["k"]])
    return Proposta(c["r"], c["a"], c["b"], "\n".join(righe[c["a"] - 1:c["b"]]), c["d"], risparmio, _messaggio(*c["m"]),
                    CHECK if rischio else SAFE, rischio)


# ---------------------------------------------------------------- le parole
def _messaggio(chiave: str, dati: dict) -> Testo:
    if chiave == "raccolta":
        return {"push": M_("il ciclo serve solo a riempire una lista: `filter` e `map` la scrivono in un'espressione"),
                "add": M_("il ciclo serve solo a riempire un `Set`: si puo' creare gia' pieno"),
                "set": M_("il ciclo serve solo a riempire una `Map`: si puo' creare gia' piena"),
                "[]": M_("il ciclo serve solo a riempire un oggetto: `Object.fromEntries` lo crea in un'espressione"),
                }[dati["cosa"]]
    if chiave == "conto":
        return (M_("il ciclo conta gli elementi che vanno bene: `filter(...).length` lo dice in un'espressione")
                if dati["cosa"] == "conta" else
                M_("il ciclo attacca un pezzo di testo alla volta: `map(...).join(\"\")` li unisce in un'espressione"))
    return {
        "vero-falso": lambda: M_("il ciclo chiede solo se un elemento va bene: `{funzione}` lo dice in un'espressione",
                                 funzione=dati["funzione"]),
        "primo": lambda: M_("il ciclo cerca il primo elemento che va bene: `find` lo prende in un'espressione"),
        "aggiunge": lambda: M_("il ciclo aggiunge a `{nome}` un elemento alla volta: `push(...)` li aggiunge tutti "
                               "insieme", nome=dati["nome"]),
        "doppioni": lambda: M_("il ciclo toglie i doppioni a mano: `new Set` li toglie e tiene l'ordine"),
        "tabella": lambda: M_("{n} confronti di fila sullo stesso valore, ognuno con la sua risposta fissa: una tabella "
                              "li dice tutti insieme", n=dati["n"]),
        "ripetute": lambda: M_("{n} istruzioni di fila uguali tranne i valori: un ciclo su una tabella le scrive una "
                               "volta sola", n=dati["n"]),
        "promessa": lambda: M_("`new Promise` attorno a una promessa che c'e' gia': basta restituire quella"),
    }[chiave]()


def _rischio(chiave: str, dati: dict) -> Testo:
    return {
        "array": lambda: M_("vale se `{nome}` e' un array: un Set, una Map o un elenco del browser si scorrono con "
                            "`for...of` ma non hanno questi metodi (allora `[...{nome}]`)", nome=dati["nome"]),
        "ferma": lambda: M_("`{funzione}` si ferma al primo elemento che decide, il ciclo di oggi legge `{sorgente}` "
                            "fino in fondo: e' uguale se finire di leggerlo non serve ad altro (un generatore usato "
                            "anche dopo, una condizione che cambia qualcosa)", funzione=dati["funzione"],
                            sorgente=dati["sorgente"]),
        "meta": lambda: M_("se il ciclo si interrompe per un errore, il `try` intorno oggi trova in `{nome}` cio' che "
                           "c'era gia'; dopo ci trova il valore di prima del ciclo", nome=dati["nome"]),
        "altri": lambda: M_("vale se nessun'altra funzione legge `{nome}` mentre il ciclo gira: oggi la trova riempita "
                            "fino a li', dopo trova il valore di prima del ciclo", nome=dati["nome"]),
        "altri-nuovo": lambda: M_("vale se nessun'altra funzione legge `{nome}` mentre il ciclo gira: oggi la trova "
                                  "riempita fino a li', dopo in quel momento non esiste ancora ed e' un errore",
                                  nome=dati["nome"]),
        "nullo": lambda: M_("vale se nessun elemento e' `null` o `undefined`: `find` non li distingue dal non aver "
                            "trovato niente (`{nome}`)", nome=dati["nome"]),
        "tipi": lambda: M_("in TypeScript cio' che `filter` ha controllato non vale per il passo dopo: se il "
                           "compilatore si lamenta del tipo, va detto a mano"),
        "ordine": lambda: M_("ogni passaggio (`map`, `filter`) guarda tutti gli elementi prima del successivo, il ciclo di "
                             "oggi li fa uno per uno: e' uguale se le chiamate non si influenzano"),
        "molti": lambda: M_("con piu' di qualche decina di migliaia di elementi `push(...)` supera il numero massimo di "
                            "argomenti: allora serve `concat`"),
        "chiavi": lambda: M_("vale se `{nome}` non puo' essere un nome che ogni oggetto ha gia' (`constructor`, "
                             "`toString`); in TypeScript, se e' un `string` qualunque, la tabella va dichiarata "
                             "`Record<string, ...>`", nome=dati["nome"]),
        "promessa": lambda: M_("un errore sollevato subito, prima che la promessa nasca, oggi diventa una promessa "
                               "rifiutata; dopo, fuori da una funzione `async`, e' un'eccezione"),
    }[chiave]()
