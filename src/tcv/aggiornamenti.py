"""Versioni nuove degli strumenti che `tcv setup` installa con pip e npm (quelli scaricati li segue tcv.download).

Si guardano solo i pacchetti dove li mette TCV: l'ambiente in cui gira TCV (pip), l'ambiente virtuale di uno
strumento (pip a parte, `strumenti/<nome>/venv`) e la cartella npm di uno strumento (npm a parte,
`strumenti/<nome>/node`); uno strumento installato altrove non e' di TCV e non si tocca.

L'ultima versione si chiede a PyPI (il feed RSS delle versioni: una decina di KB, mentre il JSON del progetto di
ruff o checkov pesa 6 MB) e al registro di npm (`/<pacchetto>/latest`). Le risposte restano un giorno nella cache
di TCV: senza rete si usa quella, e se manca lo strumento semplicemente non si controlla (mai un errore). Per un
pacchetto npm che TCV fissa a un intervallo (typescript@~6.0.0) conta l'ultima versione dentro l'intervallo.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

ORE_CACHE = 24
FILE_CACHE = "versioni-pacchetti.json"
PYPI_RSS = "https://pypi.org/rss/project/{nome}/releases.xml"
NPM_ULTIMA = "https://registry.npmjs.org/{nome}/latest"


@dataclass(frozen=True)
class Aggiornamento:
    strumento: str
    gestore: str       # pip, pip a parte, npm a parte (setup.PIP...)
    pacchetto: str
    installata: str
    ultima: str        # la versione da installare (per npm: l'ultima dentro l'intervallo fissato da TCV)

    @property
    def comando(self) -> str:
        return f"tcv setup --aggiorna --only {self.strumento}"


# ------------------------------------------------------------------ installate
def _norma(nome: str) -> str:
    return re.sub(r"[-_.]+", "_", nome).lower()


def _da_dist_info(cartella: Path, pacchetto: str) -> str | None:
    """La versione di un pacchetto Python in un ambiente virtuale, dal nome della sua cartella .dist-info."""
    voluto = _norma(pacchetto)
    for info in sorted(cartella.glob("**/site-packages/*.dist-info")) if cartella.is_dir() else []:
        nome, _, versione = info.name.removesuffix(".dist-info").rpartition("-")
        if _norma(nome) == voluto:
            return versione
    return None


def _nel_python_di_tcv(pacchetto: str) -> str | None:
    from importlib import metadata
    try:
        return metadata.version(pacchetto)
    except metadata.PackageNotFoundError:
        return None


def specifica_npm(spec: str) -> tuple[str, str]:
    """`typescript@~6.0.0` -> (typescript, ~6.0.0); `@babel/parser@7.29.21` -> (@babel/parser, 7.29.21);
    `eslint` -> (eslint, "")."""
    nome, chiocciola, intervallo = spec[1:].partition("@") if spec.startswith("@") else spec.partition("@")
    if spec.startswith("@"):
        return "@" + nome, intervallo
    return nome, intervallo if chiocciola else ""


def _da_node_modules(cartella: Path, nome: str) -> str | None:
    try:
        dati = json.loads((cartella / "node_modules" / nome / "package.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(dati, dict) or not dati.get("version"):
        return None
    return str(dati["version"])


# ------------------------------------------------------------------ rete e cache
def _scarica(url: str, accept: str) -> bytes | None:
    """Una risposta piccola da un indirizzo fisso, o None (rete assente, errore, risposta strana)."""
    from tcv import download
    try:
        return download._get(url, accept, timeout=15)
    except Exception:  # la rete puo' mancare: il controllo degli aggiornamenti non deve mai fermare niente
        return None


def _file_cache() -> Path:
    from tcv import luoghi
    return luoghi.cache() / FILE_CACHE


def _leggi_cache() -> dict:
    try:
        dati = json.loads(_file_cache().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return dati if isinstance(dati, dict) else {}


def _scrivi_cache(dati: dict) -> None:
    try:
        _file_cache().parent.mkdir(parents=True, exist_ok=True)
        _file_cache().write_text(json.dumps(dati, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    except OSError:
        pass  # senza cache si richiede la prossima volta


def _ricordata(chiave: str, chiedi, rete: bool, adesso: datetime | None = None) -> str | None:
    """La versione in cache se ha meno di ORE_CACHE ore; altrimenti la si chiede (con `rete`) e la si ricorda.
    Senza risposta resta buona quella vecchia."""
    adesso = adesso or datetime.now(timezone.utc)
    cache = _leggi_cache()
    voce = cache.get(chiave) if isinstance(cache.get(chiave), dict) else {}
    try:
        fresca = adesso - datetime.fromisoformat(str(voce.get("quando"))) < timedelta(hours=ORE_CACHE)
    except (TypeError, ValueError):
        fresca = False
    if voce.get("versione") and (fresca or not rete):
        return str(voce["versione"])
    nuova = chiedi() if rete else None
    if nuova:
        cache[chiave] = {"versione": nuova, "quando": adesso.isoformat(timespec="seconds")}
        _scrivi_cache(cache)
        return nuova
    return str(voce["versione"]) if voce.get("versione") else None


def _numeri(versione: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", versione.split("+")[0])[:4])


def _stabile_pypi(testo: str) -> bool:
    """Una versione finale di PyPI (1.9.4, 2.0.post1), non una di prova (2.0rc1, 3.0.0b2, 1.0.dev3)."""
    return bool(re.fullmatch(r"\d+(?:\.\d+)*(?:\.post\d+)?", testo))


def ultima_pypi(pacchetto: str, rete: bool = True) -> str | None:
    def chiedi():
        import xml.etree.ElementTree as ET  # tcv: ignore[B405] feed di pypi.org (https, indirizzo fisso)
        dati = _scarica(PYPI_RSS.format(nome=pacchetto), "application/rss+xml")
        try:
            radice = ET.fromstring(dati) if dati else None  # tcv: ignore[B314] XML del feed ufficiale, senza entita' esterne
        except ET.ParseError:
            return None
        titoli = [(t.text or "").strip() for t in radice.iter("title")] if radice is not None else []
        stabili = [t for t in titoli if _stabile_pypi(t)]
        return max(stabili, key=_numeri) if stabili else None
    return _ricordata(f"pypi:{_norma(pacchetto)}", chiedi, rete)


def ultima_npm(nome: str, rete: bool = True) -> str | None:
    def chiedi():
        from urllib.parse import quote
        dati = _scarica(NPM_ULTIMA.format(nome=quote(nome, safe="@")), "application/json")
        try:
            versione = json.loads(dati).get("version") if dati else None
        except (ValueError, AttributeError):
            return None
        return str(versione) if versione else None
    return _ricordata(f"npm:{nome}", chiedi, rete)


# ------------------------------------------------------------------ cosa aggiornare
def _pip(strumento: str, gestore: str, pacchetto: str, rete: bool) -> list[Aggiornamento]:
    from tcv import setup
    installata = (_nel_python_di_tcv(pacchetto) if gestore == setup.PIP
                  else _da_dist_info(setup.venv_dir(strumento), pacchetto))
    ultima = ultima_pypi(pacchetto, rete) if installata else None
    if installata and ultima and _numeri(ultima) > _numeri(installata):
        return [Aggiornamento(strumento, gestore, pacchetto, installata, ultima)]
    return []


def _npm(strumento: str, pacchetti: str, rete: bool) -> list[Aggiornamento]:
    from tcv import semver, setup
    out = []
    for spec in pacchetti.split():
        nome, intervallo = specifica_npm(spec)
        installata = _da_node_modules(setup.node_dir(strumento), nome)
        if not installata:
            continue
        voluta = None
        if re.fullmatch(r"\d+\.\d+\.\d+(?:-[\w.]+)?", intervallo):  # versione fissata da TCV: niente rete
            voluta = intervallo if semver.confronta(installata, intervallo) != 0 else None
        else:
            ultima = ultima_npm(nome, rete)
            if ultima and (not intervallo or semver.soddisfa(ultima, intervallo)):
                voluta = ultima if semver.confronta(installata, ultima) < 0 else None
            elif intervallo and not semver.soddisfa(installata, intervallo):
                voluta = intervallo  # l'ultima e' fuori (typescript 7 con ~6.0.0) ma l'installata non ci sta
        if voluta:
            out.append(Aggiornamento(strumento, setup.NPM_APARTE, nome, installata, voluta))
    return out


def da_aggiornare(rete: bool = True, solo: list[str] | None = None) -> list[Aggiornamento]:
    """I pacchetti pip e npm installati da TCV che hanno una versione piu' nuova (o che non stanno piu' nella
    versione fissata da TCV). `rete=False`: solo cio' che e' gia' in cache."""
    from tcv import setup
    out: list[Aggiornamento] = []
    for strumento, gestori in setup.PACKAGES.items():
        if solo and strumento not in solo:
            continue
        for gestore in (setup.PIP, setup.PIP_APARTE):
            if gestore in gestori:
                out += _pip(strumento, gestore, gestori[gestore], rete)
        if setup.NPM_APARTE in gestori:
            out += _npm(strumento, gestori[setup.NPM_APARTE], rete)
    return out


def per_strumento(voci: list[Aggiornamento]) -> dict[str, list[Aggiornamento]]:
    out: dict[str, list[Aggiornamento]] = {}
    for v in voci:
        out.setdefault(v.strumento, []).append(v)
    return out

