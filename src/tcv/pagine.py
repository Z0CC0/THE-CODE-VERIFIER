"""Le pagine delle regole: cosa significa un risultato, perche' e' un problema, come correggerlo, con un esempio
sbagliato e uno corretto.

Stanno in `src/tcv/regole/<strumento>.pagine.toml`, una tabella per regola: la chiave e' l'id della regola come lo scrive
lo strumento (`B608`, `unpinned-action`), `"*"` vale per tutte le regole dello strumento che non hanno una pagina
propria (gli avvisi di osv-scanner, uno per vulnerabilita'). Il report HTML le mostra accanto ai risultati,
`tcv spiega` le usa, `tcv regola <id>` le stampa.

I testi in inglese stanno accanto agli italiani (`titolo_en`...); le righe in italiano degli esempi (i commenti, il
testo per le persone) hanno la loro resa in `regole/esempi.en.toml`, che vale per tutte le pagine.
"""

from __future__ import annotations

import tomllib
from functools import lru_cache
from html import escape
from importlib import resources

from tcv.lingua import N_, tr

OBBLIGATORI = ("titolo", "significa", "perche", "correggi")
# i testi in inglese stanno accanto agli italiani: titolo_en, significa_en, perche_en, correggi_en
INGLESI = tuple(f"{c}_en" for c in OBBLIGATORI)
CAMPI = ("titolo", "significa", "perche", "correggi", "linguaggio", "sbagliato", "corretto", "anche") + INGLESI
LINGUAGGI = ("python", "javascript", "typescript", "yaml", "toml", "json", "shell", "powershell", "csharp",
             "rust", "mql", "sql", "dockerfile", "html", "ini", "go", "java", "c", "php", "ruby", "testo")


SUFFISSO = ".pagine.toml"  # mai <strumento>.toml: ruff.toml, clippy.toml, osv-scanner.toml sono configurazioni
ESEMPI_EN = "esempi.en.toml"  # le righe degli esempi in inglese (non finisce con SUFFISSO: non e' uno strumento)
# dove comincia un commento negli esempi, per linguaggio; un commento a blocco finisce alla sua chiusura
SEGNI = {"python": ("#",), "yaml": ("#",), "toml": ("#",), "shell": ("#",), "powershell": ("#",),
         "dockerfile": ("#",), "ruby": ("#",), "ini": (";", "#"), "php": ("//", "#"), "sql": ("--",),
         "html": ("<!--",), "javascript": ("//", "/*"), "typescript": ("//", "/*"), "csharp": ("//", "/*"),
         "rust": ("//", "/*"), "mql": ("//", "/*"), "go": ("//", "/*"), "java": ("//", "/*"), "c": ("//", "/*"),
         "json": ("//",), "testo": ("#", "<!--")}
CHIUSURE = {"/*": "*/", "<!--": "-->"}


def _file():
    cartella = resources.files("tcv") / "regole"
    if not cartella.is_dir():
        return []
    return sorted((f for f in cartella.iterdir() if f.name.endswith(SUFFISSO)), key=lambda f: f.name)


def _controlla(nome: str, regola: str, voce: dict) -> list[str]:
    """Cosa non va in una pagina: campi sconosciuti o mancanti, `anche` o `linguaggio` sbagliati."""
    ignoti = [k for k in voce if k not in CAMPI]
    mancano = [k for k in OBBLIGATORI if not str(voce.get(k) or "").strip()]
    difetti = [f"campi sconosciuti {', '.join(ignoti)}"] * bool(ignoti) + [f"mancano {', '.join(mancano)}"] * bool(mancano)
    if not _anche_valido(voce.get("anche")):
        difetti.append("anche deve essere una lista di \"strumento/regola\"")
    if (voce.get("linguaggio") or "testo") not in LINGUAGGI:
        difetti.append(f"linguaggio {voce.get('linguaggio')!r} sconosciuto ({', '.join(LINGUAGGI)})")
    return [f"{nome}: {regola}: {d}" for d in difetti]


def _anche_valido(anche) -> bool:
    return anche is None or (isinstance(anche, list) and all(isinstance(a, str) and "/" in a for a in anche))


def _pagina(strumento: str, regola: str, voce: dict) -> dict:
    anche = voce.get("anche") if _anche_valido(voce.get("anche")) else None
    lingua = voce.get("linguaggio") or "testo"
    return {"id": f"{strumento}/{regola}", "nome": regola, "strumento": strumento,
            "titolo": str(voce.get("titolo") or "").strip(),
            "significa": _pulito(voce.get("significa")), "perche": _pulito(voce.get("perche")),
            "correggi": _pulito(voce.get("correggi")), "linguaggio": lingua if lingua in LINGUAGGI else "testo",
            "sbagliato": _codice(voce.get("sbagliato")), "corretto": _codice(voce.get("corretto")),
            "anche": list(anche or []),
            "_en": {"titolo": str(voce.get("titolo_en") or "").strip(), "significa": _pulito(voce.get("significa_en")),
                    "perche": _pulito(voce.get("perche_en")), "correggi": _pulito(voce.get("correggi_en"))}}


def _in_lingua(pagina: dict, inglese: bool) -> dict:
    """La pagina senza il campo interno `_en`; in inglese con i testi inglesi dove ci sono, anche negli esempi."""
    out = {k: v for k, v in pagina.items() if k != "_en"}
    if inglese:
        out.update({k: v for k, v in pagina["_en"].items() if v})
        out.update({k: _esempio_in_inglese(out[k], out["linguaggio"]) for k in ("sbagliato", "corretto") if out[k]})
    return out


def commenti(riga: str, linguaggio: str) -> list[tuple[int, int]]:
    """Dove sono, in una riga di un esempio, i pezzi scritti per le persone: (inizio, fine) di ogni commento, dopo
    il segno che lo apre (per un commento a blocco fino alla chiusura) e, negli esempi di testo, la riga intera;
    senza gli spazi ai lati."""
    pezzi: list[tuple[int, int]] = []

    def aggiungi(inizio: int, fine: int) -> None:
        while inizio < fine and riga[inizio].isspace():
            inizio += 1
        while fine > inizio and riga[fine - 1].isspace():
            fine -= 1
        if inizio < fine:
            pezzi.append((inizio, fine))

    if linguaggio == "testo":
        aggiungi(0, len(riga))
    for segno in SEGNI.get(linguaggio, ("#", "//")):
        i = riga.find(segno)
        while i >= 0:
            chiusura = riga.find(CHIUSURE[segno], i + len(segno)) if segno in CHIUSURE else -1
            aggiungi(i + len(segno), chiusura if chiusura >= 0 else len(riga))
            i = riga.find(segno, i + 1)
    return pezzi


@lru_cache(maxsize=1)
def esempi_en() -> dict[str, str]:
    """Le righe in italiano degli esempi e la loro resa inglese (regole/esempi.en.toml)."""
    f = resources.files("tcv") / "regole" / ESEMPI_EN
    try:
        dati = tomllib.loads(f.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return {}
    return {k: v for k, v in dati.items() if isinstance(v, str)}


def _esempio_in_inglese(codice: str, linguaggio: str) -> str:
    """Un esempio con i commenti (e negli esempi di testo le righe) in inglese; il codice resta com'e'."""
    rese = esempi_en()
    righe = []
    for riga in codice.split("\n"):
        for inizio, fine in commenti(riga, linguaggio):
            resa = rese.get(riga[inizio:fine])
            if resa is not None:
                riga = riga[:inizio] + resa + riga[fine:]
                break
        righe.append(riga)
    return "\n".join(righe)


@lru_cache(maxsize=2)
def _tutte(inglese: bool) -> dict[str, dict]:
    return {pid: _in_lingua(p, inglese) for pid, p in _caricate()[0].items()}


@lru_cache(maxsize=1)
def _caricate() -> tuple[dict[str, dict], tuple[str, ...]]:
    pagine: dict[str, dict] = {}
    problemi: list[str] = []
    for f in _file():
        strumento = f.name.removesuffix(SUFFISSO)
        try:
            dati = tomllib.loads(f.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
            problemi.append(f"{f.name}: non si legge ({exc})")
            continue
        for regola, voce in dati.items():
            if not isinstance(voce, dict):
                problemi.append(f"{f.name}: {regola}: non e' una tabella")
                continue
            problemi += _controlla(f.name, regola, voce)
            pagine[f"{strumento}/{regola}"] = _pagina(strumento, regola, voce)
    return pagine, tuple(problemi)


def _pulito(v) -> str:
    """Un testo su piu' righe del file diventa un paragrafo (le righe vuote restano come a capo)."""
    paragrafi = [" ".join(p.split()) for p in str(v or "").strip().split("\n\n")]
    return "\n\n".join(p for p in paragrafi if p)


def _codice(v) -> str:
    return str(v or "").strip("\n").rstrip()


def tutte() -> dict[str, dict]:
    """Tutte le pagine, per id `strumento/regola`, nell'ordine dei file, nella lingua in uso."""
    from tcv.lingua import inglese
    return _tutte(inglese())


def problemi() -> list[str]:
    """Cosa non va nei file delle pagine (per i collaudi): file che non si leggono, campi mancanti o sconosciuti."""
    errori = _caricate()[1]
    pagine = tutte()
    out = list(errori)
    for pid, p in pagine.items():
        for altro in p["anche"]:
            if altro in pagine:
                out.append(f"{pid}: anche {altro} ha una pagina propria: una delle due e' di troppo")
    return out


@lru_cache(maxsize=1)
def _alias() -> dict[str, str]:
    out: dict[str, str] = {}
    for pid, p in tutte().items():
        for altro in p["anche"]:
            out.setdefault(altro.lower(), pid)
    return out


def trova(strumento: str | None, regola: str | None) -> dict | None:
    """La pagina di una regola: quella propria, quella di cui e' un sinonimo (`anche`), o quella generica dello
    strumento (`*`). None se non c'e'."""
    pagine = tutte()
    chiave = f"{strumento}/{regola}"
    if chiave in pagine:
        return pagine[chiave]
    minuscole = chiave.lower()
    for pid, p in pagine.items():
        if pid.lower() == minuscole:
            return p
    if minuscole in _alias():
        return pagine[_alias()[minuscole]]
    generica = pagine.get(f"{strumento}/*")
    if generica is None and strumento and strumento in _nomi_dei_plugin():
        return pagine.get("plugin/*")
    return generica


def _nomi_dei_plugin() -> set[str]:
    """I nomi degli strumenti aggiunti come plugin (cartella dei plugin e [[plugin]] del progetto in corso)."""
    from tcv import plugin
    try:
        nomi = {d.nome for d in plugin.dalla_cartella() if isinstance(d, plugin.Dichiarazione)}
        return nomi | {d.nome for d in plugin.del_progetto()[1]}
    except (OSError, ValueError):
        return set()


def cerca(valore: str) -> list[dict]:
    """Le pagine che corrispondono a cio' che una persona scrive: `strumento/regola` (anche un sinonimo), oppure
    solo la regola (`B608`, `S608`, `unpinned-uses`), senza badare a maiuscole e minuscole."""
    v = str(valore).strip()
    if "/" in v:
        strumento, regola = v.split("/", 1)
        p = trova(strumento, regola)
        return [p] if p and (p["nome"] != "*" or regola == "*") else []
    minuscola = v.lower()
    trovate = [p for p in tutte().values() if p["nome"].lower() == minuscola]
    if not trovate:
        trovate = [tutte()[pid] for alias, pid in _alias().items() if alias.split("/", 1)[-1] == minuscola]
    return list({p["id"]: p for p in trovate}.values())


def ancora(pagina: dict) -> str:
    """L'id dell'elemento HTML della pagina nel report (solo lettere, cifre e trattini)."""
    import re
    return "regola-" + re.sub(r"[^A-Za-z0-9-]+", "-", pagina["id"]).strip("-")


def testo(pagina: dict) -> str:
    """La pagina come testo per il terminale."""
    righe = [f"{pagina['id']}: {pagina['titolo']}", "", tr("Cosa significa"), pagina["significa"], "",
             tr("Perche' e' un problema"), pagina["perche"], "", tr("Come correggerlo"), pagina["correggi"]]
    for titolo, chiave in ((N_("Esempio sbagliato"), "sbagliato"), (N_("Esempio corretto"), "corretto")):
        if pagina.get(chiave):
            righe += ["", tr(titolo)] + ["    " + r for r in pagina[chiave].splitlines()]
    if pagina.get("anche"):
        righe += ["", tr("Vale anche per: ") + ", ".join(pagina["anche"])]
    return "\n".join(righe)


def html(pagina: dict) -> str:
    """La pagina come blocco HTML (per il report), con gli esempi colorati."""
    from tcv.evidenzia import blocco

    def par(t: str) -> str:
        return "".join(f"<p>{escape(p)}</p>" for p in t.split("\n\n"))

    esempi = ""
    for titolo, chiave, classe in ((N_("Sbagliato"), "sbagliato", "no"), (N_("Corretto"), "corretto", "si")):
        if pagina.get(chiave):
            esempi += (f"<div class='esempio {classe}'><b>{tr(titolo)}</b>"
                       f"{blocco(pagina[chiave].splitlines(), pagina['linguaggio'])}</div>")
    anche = (f"<p class='muted'>{tr('Vale anche per: ')}{escape(', '.join(pagina['anche']))}</p>"
             if pagina.get("anche") else "")
    return (f"<section class='pagina' id='{ancora(pagina)}'><h3>{escape(pagina['titolo'])} "
            f"<span class='mono muted'>{escape(pagina['id'])}</span></h3>"
            f"<h4>{tr('Cosa significa')}</h4>{par(pagina['significa'])}"
            f"<h4>{tr('Perch&eacute; &egrave; un problema')}</h4>{par(pagina['perche'])}"
            f"<h4>{tr('Come correggerlo')}</h4>{par(pagina['correggi'])}"
            f"<div class='esempi'>{esempi}</div>{anche}</section>")
