"""Strumenti esterni dichiarati, senza toccare il codice di TCV (vedi PLUGIN.md).

Un programma qualunque che scrive i suoi risultati in SARIF o in un JSON semplice diventa uno strumento di TCV
con una dichiarazione TOML:
- nella cartella dei plugin di TCV (`<cartella di TCV>/plugin/*.toml`, o `TCV_PLUGIN_DIR`): vale per tutti i
  progetti; e' come installare un programma, quindi si mette solo cio' di cui ci si fida;
- in `.tcv.toml` del progetto, come `[[plugin]]`: vale solo per quel progetto e solo se e' fidato (con
  `--untrusted` la dichiarazione si ignora, perche' farebbe eseguire un comando scelto dal progetto).

Qui si leggono e si controllano le dichiarazioni; lo strumento vero e' in `tcv.tools.esterni`.
"""

from __future__ import annotations

import os
import re
import tomllib
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path

from tcv.lingua import tr

CHIAVI = {"nome", "descrizione", "comando", "formato", "uscita", "quando", "categoria", "gravita", "timeout",
          "codici_ok", "esegue_codice_del_progetto", "cache", "installa"}
FORMATI = ("sarif", "json")
CATEGORIE = ("security", "secret", "dependency", "supply-chain", "bug", "quality")
GRAVITA = ("critical", "high", "medium", "low", "info")
SEGNAPOSTO = ("{cartella}", "{uscita}", "{elenco}", "{plugin}", "{python}")
_NOME = re.compile(r"[a-z][a-z0-9-]{0,39}")
MAX_BYTES = 256 * 1024


@dataclass
class Dichiarazione:
    nome: str
    comando: list[str]
    formato: str = "sarif"
    descrizione: str = ""
    uscita: str = "stdout"              # "stdout" o "file" (il comando scrive in {uscita})
    quando: list[str] = field(default_factory=list)  # glob dei file che lo riguardano; vuoto = sempre
    categoria: str = "bug"
    gravita: str = "medium"
    timeout: int = 600
    codici_ok: list[int] = field(default_factory=lambda: [0, 1])
    esegue_codice_del_progetto: bool = False
    cache: bool = False
    installa: str = ""
    origine: str = ""                   # da dove viene: un file della cartella dei plugin o .tcv.toml
    cartella: Path | None = None        # la cartella del file di dichiarazione ({plugin})
    del_progetto: bool = False          # dichiarata in .tcv.toml del progetto


def _testo(dati: dict, chiave: str, dove: str, default: str = "") -> str:
    v = dati.get(chiave, default)
    if not isinstance(v, str):
        raise ValueError(tr("{dove}: {chiave} deve essere un testo", dove=dove, chiave=chiave))
    return v.strip()


def _lista_testi(dati: dict, chiave: str, dove: str) -> list[str]:
    v = dati.get(chiave, [])
    if isinstance(v, str):
        v = [v]
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        raise ValueError(tr("{dove}: {chiave} deve essere una lista di testi", dove=dove, chiave=chiave))
    return [x for x in v if x.strip()]


def dichiarazione(dati: dict, origine: str, cartella: Path | None = None, del_progetto: bool = False) -> Dichiarazione:
    """Una dichiarazione controllata; ValueError con un messaggio che dice cosa correggere."""
    if not isinstance(dati, dict):
        raise ValueError(tr("{origine}: la dichiarazione deve essere una tabella TOML", origine=origine))
    nome = _testo(dati, "nome", origine)
    dove = f"{origine} (plugin {nome or '?'})"
    sconosciute = sorted(set(dati) - CHIAVI)
    if sconosciute:
        raise ValueError(tr("{dove}: chiavi sconosciute {chiavi} (valide: {valide})", dove=dove,
                              chiavi=", ".join(sconosciute), valide=", ".join(sorted(CHIAVI))))
    if not _NOME.fullmatch(nome):
        raise ValueError(tr("{dove}: nome deve essere di minuscole, cifre e trattini (al massimo 40), es. todo-check",
                            dove=dove))
    comando = _lista_testi(dati, "comando", dove)
    if not comando:
        raise ValueError(tr("{dove}: comando deve essere una lista con il programma e i suoi argomenti, "
                            "es. [\"{{python}}\", \"{{plugin}}/controllo.py\", \"{{cartella}}\"]", dove=dove))
    formato, uscita = _formato_e_uscita(dati, comando, dove)
    categoria, gravita = _categoria_e_gravita(dati, dove)
    timeout, codici = _timeout_e_codici(dati, dove)
    for chiave in ("esegue_codice_del_progetto", "cache"):
        if not isinstance(dati.get(chiave, False), bool):
            raise ValueError(tr("{dove}: {chiave} deve essere true o false", dove=dove, chiave=chiave))
    if del_progetto and any("{plugin}" in a for a in comando):
        raise ValueError(tr("{dove}: {{plugin}} vale solo nella cartella dei plugin di TCV", dove=dove))
    return Dichiarazione(
        nome=nome, comando=comando, formato=formato, descrizione=_testo(dati, "descrizione", dove),
        uscita=uscita, quando=_lista_testi(dati, "quando", dove), categoria=categoria, gravita=gravita,
        timeout=timeout, codici_ok=list(codici),
        # quello dichiarato nel progetto esegue sempre un comando scelto dal progetto: saltato con --untrusted
        esegue_codice_del_progetto=bool(dati.get("esegue_codice_del_progetto", False)) or del_progetto,
        cache=bool(dati.get("cache", False)), installa=_testo(dati, "installa", dove), origine=origine,
        cartella=cartella, del_progetto=del_progetto)


def _formato_e_uscita(dati: dict, comando: list[str], dove: str) -> tuple[str, str]:
    """sarif o json, su stdout o in un file (allora il comando deve dire dove, con {uscita})."""
    formato = _testo(dati, "formato", dove, "sarif").lower()
    if formato not in FORMATI:
        raise ValueError(tr("{dove}: formato deve essere sarif o json", dove=dove))
    uscita = _testo(dati, "uscita", dove, "stdout").lower()
    if uscita not in ("stdout", "file"):
        raise ValueError(tr("{dove}: uscita deve essere stdout o file", dove=dove))
    if uscita == "file" and not any("{uscita}" in a for a in comando):
        raise ValueError(tr("{dove}: con uscita = \"file\" il comando deve contenere {{uscita}}", dove=dove))
    return formato, uscita


def _categoria_e_gravita(dati: dict, dove: str) -> tuple[str, str]:
    categoria = _testo(dati, "categoria", dove, "bug")
    if categoria not in CATEGORIE:
        raise ValueError(tr("{dove}: categoria deve essere una di {valori}", dove=dove, valori=", ".join(CATEGORIE)))
    gravita = _testo(dati, "gravita", dove, "medium")
    if gravita not in GRAVITA:
        raise ValueError(tr("{dove}: gravita deve essere una di {valori}", dove=dove, valori=", ".join(GRAVITA)))
    return categoria, gravita


def _timeout_e_codici(dati: dict, dove: str) -> tuple[int, list]:
    """I secondi concessi (1-86400) e i codici di uscita che vogliono dire «ha finito» (interi, almeno uno)."""
    timeout = dati.get("timeout", 600)
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 86400:
        raise ValueError(tr("{dove}: timeout deve essere un numero di secondi tra 1 e 86400", dove=dove))
    codici = dati.get("codici_ok", [0, 1])
    if not isinstance(codici, list) or not codici or not all(isinstance(c, int) and not isinstance(c, bool)
                                                            for c in codici):
        raise ValueError(tr("{dove}: codici_ok deve essere una lista di numeri interi, es. [0, 1]", dove=dove))
    return timeout, codici


def cartella() -> Path:
    """La cartella dei plugin di TCV: TCV_PLUGIN_DIR, altrimenti `plugin` nella cartella di TCV."""
    from tcv import luoghi

    if os.environ.get("TCV_PLUGIN_DIR"):
        return Path(os.environ["TCV_PLUGIN_DIR"]).expanduser()
    return luoghi.base() / "plugin"


def dalla_cartella() -> list[Dichiarazione | tuple[str, str]]:
    """Le dichiarazioni della cartella dei plugin; per un file sbagliato (nome del file, errore)."""
    base = cartella()
    if not base.is_dir():
        return []
    out: list[Dichiarazione | tuple[str, str]] = []
    for path in sorted(base.glob("*.toml")):
        try:
            if path.stat().st_size > MAX_BYTES:
                raise ValueError(tr("{nome}: file troppo grande", nome=path.name))
            with path.open("rb") as fh:
                dati = tomllib.load(fh)
            out.append(dichiarazione(dati, path.name, path.parent))
        except (OSError, ValueError) as exc:  # tomllib.TOMLDecodeError e' un ValueError
            out.append((path.stem, str(exc)))
    return out


def dal_toml(voci, origine: str = ".tcv.toml") -> list[Dichiarazione]:
    """Le dichiarazioni `[[plugin]]` di .tcv.toml (ValueError se una e' sbagliata)."""
    if voci in (None, []):
        return []
    if not isinstance(voci, list):
        raise ValueError(tr("{origine}: i plugin si dichiarano come [[plugin]] (una tabella per plugin)", origine=origine))
    out = [dichiarazione(v, f"{origine} [[plugin]] n. {n}", None, del_progetto=True) for n, v in enumerate(voci, 1)]
    nomi = [d.nome for d in out]
    doppi = sorted({n for n in nomi if nomi.count(n) > 1})
    if doppi:
        raise ValueError(tr("{origine}: plugin dichiarati due volte: {nomi}", origine=origine, nomi=", ".join(doppi)))
    return out


# I plugin del progetto di cui si e' letta per ultima la configurazione (in questo thread): `load_config` li
# imposta, `tcv.tools.all_tools` li aggiunge. Lo strumento controlla comunque, prima di girare, di essere nella
# configurazione della scansione in corso.
_PROGETTO: ContextVar[tuple[Path, tuple[Dichiarazione, ...]] | None] = ContextVar("tcv_plugin_progetto", default=None)


def imposta_progetto(root: Path, dichiarazioni: list[Dichiarazione]) -> None:
    _PROGETTO.set((Path(root).resolve(), tuple(dichiarazioni)))


def del_progetto() -> tuple[Path | None, list[Dichiarazione]]:
    v = _PROGETTO.get()
    return (v[0], list(v[1])) if v else (None, [])
