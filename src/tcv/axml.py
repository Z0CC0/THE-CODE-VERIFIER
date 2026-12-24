"""Lettore minimo del manifest binario di Android (AXML, l'AndroidManifest.xml dentro un .apk).

Nell'APK il manifest non e' testo: e' un albero di blocchi con un elenco di testi (string pool), la mappa
dei nomi degli attributi agli id delle risorse di Android e gli elementi con i loro attributi. Qui si leggono
solo elementi e attributi, quanto basta per i controlli di sicurezza; il nome di un attributo si prende dall'id
della risorsa quando c'e' (gli offuscatori a volte cancellano i nomi). Il file e' dati non fidati: ogni lettura
controlla i limiti e un file rovinato da' `ErroreAxml`, mai altre eccezioni.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

MAX_TESTI = 200_000
MAX_ELEMENTI = 100_000

# id delle risorse di Android -> nome dell'attributo (android.R.attr)
ATTRIBUTI = {
    0x01010003: "name", 0x01010006: "permission", 0x01010010: "exported", 0x0101000F: "debuggable",
    0x01010280: "allowBackup", 0x010104EC: "usesCleartextTraffic", 0x01010527: "networkSecurityConfig",
    0x01010270: "targetSdkVersion", 0x0101020C: "minSdkVersion", 0x01010001: "label",
    0x01010007: "readPermission", 0x01010008: "writePermission",
}


class ErroreAxml(ValueError):
    pass


@dataclass
class Elemento:
    nome: str
    attributi: dict[str, object] = field(default_factory=dict)   # nome -> str, bool o int
    figli: list["Elemento"] = field(default_factory=list)
    padre: "Elemento | None" = field(default=None, repr=False)

    def trova(self, nome: str):
        """Tutti i discendenti con questo nome, in ordine."""
        for f in self.figli:
            if f.nome == nome:
                yield f
            yield from f.trova(nome)


def _u(d: bytes, fmt: str, pos: int):
    if pos < 0 or pos + struct.calcsize(fmt) > len(d):
        raise ErroreAxml("fuori dal file")
    return struct.unpack_from(fmt, d, pos)


def _testi(d: bytes, inizio: int) -> list[str]:
    _, testa, _, n, _, flag, testi_da, _ = _u(d, "<HHIIIIII", inizio)
    if n > MAX_TESTI:
        raise ErroreAxml("troppi testi")
    utf8 = bool(flag & 0x100)
    base = inizio + testi_da
    out = []
    for i in range(n):
        (off,) = _u(d, "<I", inizio + testa + 4 * i)
        p = base + off
        if utf8:
            (c,) = _u(d, "<B", p)
            p += 2 if c & 0x80 else 1           # lunghezza in caratteri, poi in byte
            (lung,) = _u(d, "<B", p)
            if lung & 0x80:
                (basso,) = _u(d, "<B", p + 1)
                lung, p = ((lung & 0x7F) << 8) | basso, p + 2
            else:
                p += 1
            out.append(d[p:p + lung].decode("utf-8", "replace"))
        else:
            (lung,) = _u(d, "<H", p)
            if lung & 0x8000:
                (basso,) = _u(d, "<H", p + 2)
                lung, p = ((lung & 0x7FFF) << 16) | basso, p + 4
            else:
                p += 2
            if p + 2 * lung > len(d):
                raise ErroreAxml("testo fuori dal file")
            out.append(d[p:p + 2 * lung].decode("utf-16-le", "replace"))
    return out


def leggi(d: bytes) -> Elemento:
    """La radice (di solito `manifest`) con tutto l'albero."""
    tipo, testa, _ = _u(d, "<HHI", 0)
    if tipo != 0x0003:
        raise ErroreAxml("non e' un XML binario di Android")
    testi: list[str] = []
    mappa: list[int] = []
    radice = Elemento("#documento")
    corrente = radice
    elementi = 0
    pos = testa
    while pos + 8 <= len(d):
        tipo, testa, dim = _u(d, "<HHI", pos)
        if dim < 8 or pos + dim > len(d):
            raise ErroreAxml("blocco rovinato")
        if tipo == 0x0001:
            testi = _testi(d, pos)
        elif tipo == 0x0180:
            mappa = [x for (x,) in struct.iter_unpack("<I", d[pos + 8:pos + dim - (dim - 8) % 4])]
        elif tipo == 0x0102:  # inizio di un elemento
            elementi += 1
            if elementi > MAX_ELEMENTI:
                raise ErroreAxml("troppi elementi")
            _, nome_i, a_inizio, a_dim, a_n = _u(d, "<IIHHH", pos + testa)
            el = Elemento(_testo(testi, nome_i), padre=corrente)
            for k in range(a_n):
                q = pos + testa + a_inizio + k * max(a_dim, 20)
                _, nome_a, grezzo, _, _, tipo_v, valore = _u(d, "<IIIHBBI", q)
                nome = ATTRIBUTI.get(mappa[nome_a]) if nome_a < len(mappa) else None
                nome = nome or _testo(testi, nome_a)
                el.attributi[nome] = _valore(testi, tipo_v, valore, grezzo)
            corrente.figli.append(el)
            corrente = el
        elif tipo == 0x0103 and corrente.padre is not None:  # fine di un elemento
            corrente = corrente.padre
        pos += dim
    if not radice.figli:
        raise ErroreAxml("nessun elemento")
    return radice.figli[0]


def _testo(testi: list[str], i: int) -> str:
    return testi[i] if 0 <= i < len(testi) else ""


def _valore(testi: list[str], tipo: int, valore: int, grezzo: int) -> object:
    if tipo == 0x12:      # booleano
        return valore != 0
    if tipo == 0x03:      # testo
        return _testo(testi, valore)
    if tipo in (0x10, 0x11):  # intero
        return valore - (1 << 32) if valore & 0x80000000 else valore
    if grezzo != 0xFFFFFFFF:
        return _testo(testi, grezzo)
    return f"@{valore:#x}" if tipo == 0x01 else valore
