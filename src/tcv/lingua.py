"""La lingua dei testi per le persone: italiano (predefinito) o inglese.

Si sceglie, in quest'ordine:
1. l'opzione `--lang it|en` sulla riga di comando (vale per ogni comando, anche quelli del registro);
2. la variabile d'ambiente `TCV_LANG`;
3. la chiave `lingua` della sezione `[generale]` del `.tcv.toml` (`lingua = "en"`);
4. la preferenza della persona, `preferences.json` nella cartella di TCV (`preferences.change language=en`);
5. "auto" (nessuna scelta): la lingua dell'interfaccia del sistema, italiano se comincia con "it", altrimenti
   inglese. `TCV_SYSTEM_LANG` finge la lingua del sistema (i collaudi la fissano a `it`).

I testi nel codice restano in italiano: `tr("testo italiano {x}", x=...)` restituisce la traduzione inglese
presa dal catalogo (`lingue/en/*.json`, chiave = il testo italiano esatto) quando la lingua e' l'inglese,
altrimenti il testo italiano cosi' com'e'. Con l'italiano il risultato e' identico byte per byte a prima.

Cosa NON si traduce: nomi dei comandi, verbi, opzioni, chiavi dei JSON, identificativi delle regole: sono la
parte che leggono i programmi.

Regole per chi scrive codice:
- `tr()` si chiama quando il testo serve, mai all'import di un modulo (la lingua si sceglie dopo).
- Un testo in una costante si segna con `N_("...")` (non fa nulla, serve al collaudo che cerca le chiavi) e si
  traduce dove si usa: `tr(COSTANTE)`.
- Dove la frase inglese ha un'altra forma (plurali, ordine delle parole) si usa `inglese()` e si scrive il ramo.
"""

from __future__ import annotations

import json
import os
from functools import lru_cache
from importlib import resources

LINGUE = ("it", "en")
PREDEFINITA = "it"
AMBIENTE = "TCV_LANG"

_scelta: dict[str, str | None] = {"opzione": None, "config": None}


def _valida(valore) -> str | None:
    v = str(valore or "").strip().lower()
    return v if v in LINGUE else None


def imposta(valore: str | None) -> None:
    """La lingua chiesta con `--lang` (None la toglie). Vince su tutto il resto."""
    _scelta["opzione"] = _valida(valore)


def imposta_da_config(valore) -> None:
    """La lingua scritta in `[generale] lingua` del `.tcv.toml` (vale solo se mancano `--lang` e `TCV_LANG`)."""
    _scelta["config"] = _valida(valore)


def lingua() -> str:
    """La lingua in uso: `it` o `en`."""
    return (_scelta["opzione"] or _valida(os.environ.get(AMBIENTE)) or _scelta["config"]
            or _valida(preferenza()) or lingua_di_sistema())


def fonte() -> str:
    """Da dove viene la lingua in uso: `option`, `env`, `config`, `preference` o `default` (auto: il sistema)."""
    if _scelta["opzione"]:
        return "option"
    if _valida(os.environ.get(AMBIENTE)):
        return "env"
    if _scelta["config"]:
        return "config"
    return "preference" if _valida(preferenza()) else "default"


# ------------------------------------------------------------------ preferenza della persona e sistema
PREFERENZE = "preferences.json"
SCHEMA_PREFERENZE = 1
SCELTE = ("auto", *LINGUE)
SISTEMA = "TCV_SYSTEM_LANG"
_memoria: dict = {}  # "preferenza" e "sistema", letti una volta per processo (tr() chiede la lingua spesso)


def file_preferenze():
    """`preferences.json` nella cartella di TCV (TCV_HOME o quella del sistema), mai in un progetto."""
    from tcv import luoghi
    return luoghi.base() / PREFERENZE


def leggi_preferenze() -> tuple[dict, bool]:
    """(preferenze, piu_nuovo): il contenuto di `preferences.json` ({} se manca o non si legge) e se e' stato
    scritto da una versione piu' nuova (allora non si usa e non si tocca)."""
    try:
        dati = json.loads(file_preferenze().read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}, False
    if not isinstance(dati, dict):
        return {}, False
    s = dati.get("schema", 1)
    if isinstance(s, bool) or not isinstance(s, (int, float)) or s > SCHEMA_PREFERENZE:
        return {}, True
    return dati, False


def preferenza() -> str:
    """La lingua scelta dalla persona: `it`, `en` o `auto` (nessuna scelta)."""
    if "preferenza" not in _memoria:
        v = str(leggi_preferenze()[0].get("language") or "").strip().lower()
        _memoria["preferenza"] = v if v in LINGUE else "auto"
    return _memoria["preferenza"]


def imposta_preferenza(valore: str) -> None:
    """La preferenza appena salvata vale subito anche in questo processo."""
    v = str(valore or "").strip().lower()
    _memoria["preferenza"] = v if v in LINGUE else "auto"


def lingua_di_sistema() -> str:
    """`it` se la lingua dell'interfaccia del sistema comincia con "it", altrimenti `en`."""
    finta = _valida(os.environ.get(SISTEMA))
    if finta:
        return finta
    if "sistema" not in _memoria:
        codice = _codice_di_sistema().lower()
        _memoria["sistema"] = "it" if codice.startswith("it") else "en"
    return _memoria["sistema"]


def _codice_di_sistema() -> str:
    """Il codice della lingua dell'interfaccia (es. `it_IT`), "" se non si sa."""
    import sys
    if sys.platform.startswith("win"):
        try:  # la lingua dell'interfaccia di Windows, non il formato dei numeri; LANG di Git Bash non conta
            import ctypes
            import locale
            ui = ctypes.windll.kernel32.GetUserDefaultUILanguage()
            return locale.windows_locale.get(ui) or ("it" if ui & 0x3FF == 0x10 else "en")
        except (AttributeError, OSError, ValueError):
            return ""
    for nome in ("LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"):
        v = os.environ.get(nome, "").strip()
        if v and v.split(".")[0] not in ("C", "POSIX"):
            return v
    try:
        import locale
        return locale.getlocale()[0] or ""
    except (ValueError, TypeError):
        return ""


def azzera() -> None:
    """Dimentica ogni scelta e cio' che e' stato letto (per i collaudi e per chi cambia TCV_HOME)."""
    _scelta["opzione"] = _scelta["config"] = None
    _memoria.clear()


def inglese() -> bool:
    return lingua() == "en"


@lru_cache(maxsize=None)
def catalogo(codice: str = "en") -> dict[str, str]:
    """Il catalogo di una lingua: tutti i `lingue/<codice>/*.json` uniti (italiano -> traduzione)."""
    out: dict[str, str] = {}
    cartella = resources.files("tcv") / "lingue" / codice
    if not cartella.is_dir():
        return out
    for f in sorted((f for f in cartella.iterdir() if f.name.endswith(".json")), key=lambda f: f.name):
        dati = json.loads(f.read_text(encoding="utf-8"))
        for chiave, valore in dati.items():
            if isinstance(valore, str) and valore:
                out.setdefault(chiave, valore)
    return out


def tr(testo: str, /, **fmt) -> str:
    """Il testo nella lingua in uso. Con `fmt` riempie i segnaposto `{nome}` (come str.format)."""
    if lingua() == "en":
        testo = catalogo("en").get(testo, testo)
    return testo.format(**fmt) if fmt else testo


t = tr


def N_(testo: str) -> str:
    """Segna un testo da tradurre che sta in una costante: non lo cambia (lo traduce `tr()` dove si usa)."""
    return testo


def da_argv(argv: list[str]) -> list[str]:
    """Toglie `--lang X` / `--lang=X` dagli argomenti e imposta la lingua. Un valore sbagliato e' ValueError."""
    out: list[str] = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--lang" or a.startswith("--lang="):
            if a == "--lang":
                if i + 1 >= len(argv):
                    raise ValueError(tr("--lang vuole un valore: it o en"))
                valore, i = argv[i + 1], i + 2
            else:
                valore, i = a.split("=", 1)[1], i + 1
            if not _valida(valore):
                raise ValueError(tr("--lang {valore}: lingua sconosciuta (disponibili: {lingue})",
                                    valore=valore, lingue=", ".join(LINGUE)))
            imposta(valore)
            continue
        if a == "--":
            out += argv[i:]
            break
        out.append(a)
        i += 1
    return out


def da_cartella(cartella) -> None:
    """Legge `[generale] lingua` dal `.tcv.toml` di una cartella (se c'e' ed e' leggibile)."""
    import tomllib
    from pathlib import Path

    percorso = Path(cartella) / ".tcv.toml"
    try:
        if not percorso.is_file() or percorso.stat().st_size > 1_000_000:
            return
        dati = tomllib.loads(percorso.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return
    generale = dati.get("generale")
    if isinstance(generale, dict) and "lingua" in generale:
        imposta_da_config(generale.get("lingua"))


def chiavi_del_sorgente() -> dict[str, list[str]]:
    """I testi da tradurre scritti nel codice: il primo argomento (un testo fisso) di ogni `tr(...)` e
    `N_(...)`, con i file dove compaiono. Per i collaudi (chiavi mancanti o vecchie nel catalogo)."""
    import ast
    from pathlib import Path

    radice = Path(__file__).resolve().parent
    out: dict[str, list[str]] = {}
    for f in sorted(radice.rglob("*.py")):
        try:
            albero = ast.parse(f.read_text(encoding="utf-8"))
        except (OSError, SyntaxError, UnicodeDecodeError):
            continue
        for nodo in ast.walk(albero):
            if not isinstance(nodo, ast.Call) or not nodo.args:
                continue
            nome = nodo.func.id if isinstance(nodo.func, ast.Name) else (
                nodo.func.attr if isinstance(nodo.func, ast.Attribute) else None)
            if nome not in ("tr", "N_"):
                continue
            primo = nodo.args[0]
            if isinstance(primo, ast.Constant) and isinstance(primo.value, str):
                out.setdefault(primo.value, []).append(f.relative_to(radice).as_posix())
    return out
