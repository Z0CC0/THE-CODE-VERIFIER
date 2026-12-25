"""Lettura degli archivi (zip, jar, war, apk, ipa, tar, tar.gz...) in memoria, senza mai estrarre su disco.

L'archivio e' dati non fidati: puo' essere costruito per scrivere fuori dalla cartella in cui lo si estrae
(nomi con `../` o percorsi assoluti, collegamenti simbolici che escono), o per riempire la memoria (una
«bomba»: pochi kilobyte che diventano gigabyte). Per questo:

- nessun file si scrive: le voci si leggono in memoria, e solo fino a `MAX_VOCE` byte ciascuna;
- si leggono al massimo `MAX_VOCI` voci e `MAX_TOTALE` byte in tutto (contando le dimensioni dichiarate:
  per saltare una voce di un tar compresso bisogna comunque decomprimerla);
- un archivio dentro un archivio si apre fino a `PROFONDITA` livelli, con gli stessi limiti in comune;
- un archivio rovinato o cifrato non da' mai un'eccezione: `Lettura.errore` dice cosa non va;
- le voci si danno una alla volta: in memoria c'e' solo quella che si sta guardando.
"""

from __future__ import annotations

import io
import tarfile
import zipfile
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Iterator

from tcv.lingua import tr

MAX_ARCHIVIO = 200 * 1024 * 1024     # un archivio piu' grande non si apre
MAX_VOCE = 20 * 1024 * 1024          # byte letti di ogni voce
MAX_VOCI = 10_000                    # voci lette, in tutto
MAX_TOTALE = 500 * 1024 * 1024       # byte (dichiarati) attraversati, in tutto
PROFONDITA = 2                       # archivi dentro archivi

ZIP = (".zip", ".jar", ".war", ".ear", ".aar", ".apk", ".ipa", ".whl", ".nupkg", ".vsix", ".xpi")
TAR = (".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")
ESTENSIONI = ZIP + TAR


def e_archivio(nome: str) -> bool:
    return nome.lower().endswith(ESTENSIONI)


@dataclass
class Voce:
    nome: str                 # come scritto nell'archivio (per gli annidati: "esterno.zip!interno/file")
    dimensione: int           # dichiarata
    dati: bytes = b""         # i primi MAX_VOCE byte (vuoto per cartelle e collegamenti)
    collegamento: str | None = None   # destinazione di un collegamento simbolico o fisico
    troncata: bool = False


@dataclass
class Lettura:
    errore: str = ""          # l'archivio (o uno dentro) non si legge
    limite: str = ""          # quale limite ha fermato la lettura (archivio letto solo in parte)
    voci: int = 0
    byte: int = 0


def voci(dati: bytes, nome: str, stato: Lettura | None = None, profondita: int = PROFONDITA) -> Iterator[Voce]:
    """Le voci dell'archivio una alla volta (e quelle degli archivi dentro, fino a `profondita` livelli):
    chi le scorre tiene in memoria solo quella che sta guardando. Errori e limiti finiscono in `stato`."""
    stato = stato if stato is not None else Lettura()
    yield from _voci(dati, nome, "", profondita, stato)


def _voci(dati: bytes, nome: str, prefisso: str, profondita: int, stato: Lettura) -> Iterator[Voce]:
    if len(dati) > MAX_ARCHIVIO:
        stato.limite = stato.limite or tr("{nome}: archivio oltre {mb} MB", nome=prefisso or nome, mb=MAX_ARCHIVIO // 2**20)
        return
    basso = nome.lower()
    leggi = _zip if basso.endswith(ZIP) or (not basso.endswith(TAR) and dati[:4] == b"PK\x03\x04") else _tar
    try:
        for v in leggi(dati, prefisso, stato):
            yield v
            if profondita > 1 and e_archivio(v.nome) and v.dati and not v.troncata:
                yield from _voci(v.dati, v.nome, v.nome + "!", profondita - 1, stato)
    except (zipfile.BadZipFile, tarfile.TarError, EOFError, OSError, ValueError, RuntimeError,
            NotImplementedError, KeyError, IndexError) as exc:
        stato.errore = stato.errore or (
            tr("{nome}: archivio non leggibile ({tipo}: {errore})", nome=prefisso or nome, tipo=exc.__class__.__name__,
               errore=exc))[:300]


def _conta(stato: Lettura, dimensione: int) -> bool:
    """False se la voce sfora i limiti comuni (e da li' in poi non si legge altro)."""
    stato.voci += 1
    stato.byte += max(dimensione, 0)
    if stato.voci > MAX_VOCI:
        stato.limite = stato.limite or f"oltre {MAX_VOCI} voci"
        return False
    if stato.byte > MAX_TOTALE:
        stato.limite = stato.limite or f"oltre {MAX_TOTALE // 2**20} MB decompressi"
        return False
    return True


def _zip(dati: bytes, prefisso: str, stato: Lettura) -> Iterator[Voce]:
    with zipfile.ZipFile(io.BytesIO(dati)) as z:
        for info in z.infolist():
            if not _conta(stato, info.file_size):
                return
            nome = prefisso + info.filename
            if info.is_dir() or info.flag_bits & 0x1:  # cartella, o cifrata (non si legge senza password)
                yield Voce(nome, 0 if info.is_dir() else info.file_size)
                continue
            with z.open(info) as fh:  # decompressione a pezzi: mai piu' di MAX_VOCE byte in memoria
                contenuto = fh.read(MAX_VOCE + 1)
            if (info.external_attr >> 16) & 0o170000 == 0o120000:  # collegamento: il contenuto e' la destinazione
                yield Voce(nome, info.file_size, collegamento=contenuto[:4096].decode("utf-8", "replace"))
                continue
            yield Voce(nome, info.file_size, contenuto[:MAX_VOCE], troncata=len(contenuto) > MAX_VOCE)


def _tar(dati: bytes, prefisso: str, stato: Lettura) -> Iterator[Voce]:
    with tarfile.open(fileobj=io.BytesIO(dati), mode="r:*") as t:  # tcv: ignore[B202] solo lettura in memoria, nessuna estrazione
        for m in t:
            if not _conta(stato, m.size):
                return
            nome = prefisso + m.name
            if m.issym() or m.islnk():
                yield Voce(nome, 0, collegamento=m.linkname)
            elif m.isfile():
                fh = t.extractfile(m)
                contenuto = fh.read(MAX_VOCE + 1) if fh else b""
                yield Voce(nome, m.size, contenuto[:MAX_VOCE], troncata=len(contenuto) > MAX_VOCE)
            else:
                yield Voce(nome, 0)


def percorso_fuori(nome: str) -> bool:
    """Un nome che, estratto, finirebbe fuori dalla cartella: assoluto (/, \\, C:) o con un pezzo `..`."""
    interno = nome.rsplit("!", 1)[-1]
    if interno.startswith(("/", "\\")) or (len(interno) > 1 and interno[1] == ":"):
        return True
    return ".." in interno.replace("\\", "/").split("/")


def collegamento_fuori(nome: str, destinazione: str) -> bool:
    """Un collegamento che punta fuori dalla cartella dell'archivio."""
    if destinazione.startswith(("/", "\\")) or (len(destinazione) > 1 and destinazione[1] == ":"):
        return True
    cartella = PurePosixPath(nome.rsplit("!", 1)[-1].replace("\\", "/")).parent
    livello = len([p for p in cartella.parts if p not in ("", ".")])
    for pezzo in destinazione.replace("\\", "/").split("/"):
        if pezzo == "..":
            livello -= 1
            if livello < 0:
                return True
        elif pezzo not in ("", "."):
            livello += 1
    return False
