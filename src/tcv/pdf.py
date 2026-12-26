"""Un PDF semplice scritto da TCV, senza librerie: testo che va a capo, titoli, etichette colorate, numeri di pagina.

I font sono i tre standard che ogni lettore di PDF ha gia' (Helvetica, Helvetica-Bold, Courier), con la codifica
WinAnsi: nessun font si incorpora. I caratteri che WinAnsi non ha diventano il loro equivalente piu' vicino
(una freccia diventa "->", una lettera con un segno la lettera senza) o "?". Pagine A4.

Il file e' tutto ASCII: ogni flusso di pagina e' compresso (Flate) e poi scritto in ASCII85, i testi fuori dai
flussi sono esadecimali UTF-16. Cosi' un programma che legge il file come testo non trova byte strani.

Uso:
    doc = Pdf(titolo="Report", piede="THE CODE VERIFIER - progetto")
    doc.titolo("Report"); doc.testo("..."); doc.etichetta_e_testo("HIGH", (0.7, 0.1, 0.1), "bandit/B608 ...")
    dati = doc.bytes()
"""

from __future__ import annotations

import base64
import unicodedata
import zlib
from datetime import datetime, timezone

LARGHEZZA, ALTEZZA = 595.28, 841.89          # A4 in punti
MARGINE_X, MARGINE_ALTO, MARGINE_BASSO = 50.0, 56.0, 56.0
NERO = (0.0, 0.0, 0.0)
GRIGIO = (0.42, 0.45, 0.50)                  # #6b7280, il grigio dei report HTML
LINEA = (0.82, 0.84, 0.87)

# Larghezze dei caratteri (millesimi del corpo) per i codici 32-255 di WinAnsiEncoding.
# Provenienza: le metriche dei font standard di Adobe (Core 14 AFM: Helvetica.afm, Helvetica-Bold.afm),
# solo la colonna WX dei caratteri di WinAnsi; 0 = codice non usato da WinAnsi.
_HELVETICA = """
278 278 355 556 556 889 667 191 333 333 389 584 278 333 278 278
556 556 556 556 556 556 556 556 556 556 278 278 584 584 584 556
1015 667 667 722 722 667 611 778 722 278 500 667 556 833 722 778
667 778 722 667 611 722 667 944 667 667 611 278 278 278 469 556
333 556 556 500 556 556 278 556 556 222 222 500 222 833 556 556
556 556 333 500 278 556 500 722 500 500 500 334 260 334 584 0
556 0 222 556 333 1000 556 556 333 1000 667 333 1000 0 611 0
0 222 222 333 333 350 556 1000 333 1000 500 333 944 0 500 667
278 333 556 556 556 556 260 556 333 737 370 556 584 333 737 333
400 584 333 333 333 556 537 278 333 333 365 556 834 834 834 611
667 667 667 667 667 667 1000 722 667 667 667 667 278 278 278 278
722 722 778 778 778 778 778 584 778 722 722 722 722 667 667 611
556 556 556 556 556 556 889 500 556 556 556 556 278 278 278 278
556 556 556 556 556 556 556 584 611 556 556 556 556 500 556 500
"""
_HELVETICA_BOLD = """
278 333 474 556 556 889 722 238 333 333 389 584 278 333 278 278
556 556 556 556 556 556 556 556 556 556 333 333 584 584 584 611
975 722 722 722 722 667 611 778 722 278 556 722 611 833 722 778
667 778 722 667 611 722 667 944 667 667 611 333 278 333 584 556
333 556 611 556 611 556 333 611 611 278 278 556 278 889 611 611
611 611 389 556 333 611 556 778 556 556 500 389 280 389 584 0
556 0 278 556 500 1000 556 556 333 1000 667 333 1000 0 611 0
0 278 278 500 500 350 556 1000 333 1000 556 333 944 0 500 667
278 333 556 556 556 556 280 556 333 737 370 556 584 333 737 333
400 584 333 333 333 611 556 278 333 333 365 556 834 834 834 611
722 722 722 722 722 722 1000 722 667 667 667 667 278 278 278 278
722 722 778 778 778 778 778 584 778 722 722 722 722 667 667 611
556 556 556 556 556 556 889 556 556 556 556 556 278 278 278 278
611 611 611 611 611 611 611 584 611 611 611 611 611 556 611 556
"""


def _tabella(testo: str) -> list[int]:
    valori = [int(x) for x in testo.split()]
    if len(valori) != 224:  # i caratteri da 32 a 255
        raise ValueError(f"tabella delle larghezze: {len(valori)} valori invece di 224")
    return [0] * 32 + [v or 556 for v in valori]


FONT = {"F1": "Helvetica", "F2": "Helvetica-Bold", "F3": "Courier"}
_LARGHEZZE = {"F1": _tabella(_HELVETICA), "F2": _tabella(_HELVETICA_BOLD), "F3": [600] * 256}

# I caratteri che WinAnsi non ha e un equivalente leggibile.
_SOSTITUTI = {
    "\u2192": "->", "\u2190": "<-", "\u2194": "<->", "\u21d2": "=>", "\u21d0": "<=", "\u2191": "^", "\u2193": "v",
    "\u2265": ">=", "\u2264": "<=", "\u2260": "!=", "\u2248": "~", "\u2212": "-", "\u2010": "-", "\u2011": "-",
    "\u2012": "-", "\u2015": "-", "\u2500": "-", "\u2502": "|", "\u2713": "v", "\u2714": "v", "\u2717": "x",
    "\u2718": "x", "\u25b6": ">", "\u25c0": "<", "\u25cf": "*", "\u2605": "*", "\u2009": " ", "\u200a": " ",
    "\u202f": " ", "\u2007": " ", "\u200b": "", "\ufeff": "", "\u2032": "'", "\u2033": '"', "\u00ad": "",
}


def _carattere(ch: str) -> bytes:
    """Un carattere in WinAnsi (cp1252), o il suo sostituto."""
    o = ord(ch)
    if o < 32 or o == 127:
        return b"    " if ch == "\t" else b" "
    try:
        return ch.encode("cp1252")
    except UnicodeEncodeError:
        pass
    if ch in _SOSTITUTI:
        return _SOSTITUTI[ch].encode("ascii")
    base = "".join(c for c in unicodedata.normalize("NFKD", ch) if not unicodedata.combining(c))
    try:
        return base.encode("cp1252") if base and base != ch else b"?"
    except UnicodeEncodeError:
        return b"?"


def codifica(testo: str) -> bytes:
    """Il testo in WinAnsi, carattere per carattere solo se serve (la via veloce e' quasi sempre quella)."""
    try:
        b = testo.encode("cp1252")
        if not any(c < 32 or c == 127 for c in b):
            return b
    except UnicodeEncodeError:
        pass
    return b"".join(_carattere(ch) for ch in testo)


def larghezza(b: bytes, font: str, corpo: float) -> float:
    """Quanto e' largo un testo gia' codificato, in punti."""
    w = _LARGHEZZE[font]
    return sum(map(w.__getitem__, b)) * corpo / 1000.0


def _stringa(b: bytes) -> bytes:
    """Una stringa PDF fra parentesi, tutta ASCII: \\ ( ) protetti, i byte oltre 126 in ottale."""
    out = bytearray(b"(")
    for c in b:
        if c in (40, 41, 92):
            out += b"\\" + bytes([c])
        elif 32 <= c < 127:
            out.append(c)
        else:
            out += b"\\%03o" % c
    out += b")"
    return bytes(out)


def _testo_info(testo: str) -> bytes:
    """Una stringa del dizionario Info (titolo, autore): UTF-16 in esadecimale, qualunque carattere."""
    return b"<FEFF" + testo.encode("utf-16-be").hex().upper().encode("ascii") + b">"


def _colore(rgb, tratto: bool = False) -> bytes:
    r, g, b = rgb
    return b"%.3f %.3f %.3f %s" % (r, g, b, b"RG" if tratto else b"rg")


def a_capo(testo: str, font: str, corpo: float, larghezza_max: float, prima: float | None = None) -> list[bytes]:
    """Le righe di un paragrafo (gia' codificate) entro `larghezza_max` punti; `prima` = larghezza della prima riga
    se diversa. Le parole piu' lunghe di una riga (percorsi, indirizzi) si spezzano dove serve."""
    w = _LARGHEZZE[font]
    scala = corpo / 1000.0
    spazio = w[32] * scala
    righe: list[bytes] = []
    for paragrafo in testo.split("\n"):
        parole = codifica(paragrafo).split(b" ")
        riga: list[bytes] = []
        usata = 0.0
        limite = prima if (prima is not None and not righe) else larghezza_max
        for parola in parole:
            lw = sum(map(w.__getitem__, parola)) * scala
            if riga and usata + spazio + lw > limite:
                righe.append(b" ".join(riga))
                riga, usata, limite = [], 0.0, larghezza_max
            if riga:
                riga.append(parola)
                usata += spazio + lw
                continue
            if lw > limite and len(parola) > 1:  # parola piu' lunga di una riga intera: a pezzi
                parola, lw = _a_pezzi(parola, w, scala, limite, larghezza_max, righe)
                limite = larghezza_max
            riga, usata = [parola], lw
        righe.append(b" ".join(riga))
    return righe


def _a_pezzi(parola: bytes, w: list[int], scala: float, limite: float, larghezza_max: float,
             righe: list[bytes]) -> tuple[bytes, float]:
    """Spezza una parola piu' larga della riga: i pezzi pieni vanno in `righe`, restituisce l'ultimo pezzo e la sua
    larghezza. Una passata sola sulla parola (prima ogni pezzo ricopiava e rimisurava tutto il resto: una parola di
    200 000 caratteri chiedeva secondi); i tagli sono gli stessi di prima."""
    inizio, n = 0, len(parola)
    resto = sum(map(w.__getitem__, parola))  # larghezza in millesimi: interi, le sottrazioni sono esatte
    lw = resto * scala
    while lw > limite and n - inizio > 1:
        fine, acc = inizio, 0.0
        while fine < n:
            c = w[parola[fine]]
            if acc + c * scala > limite and fine > inizio:
                break
            acc += c * scala
            resto -= c
            fine += 1
        righe.append(parola[inizio:fine])
        inizio, limite = fine, larghezza_max
        lw = resto * scala
    return parola[inizio:], lw


class Pdf:
    """Un documento che si riempie dall'alto in basso; le pagine si aggiungono da sole."""

    def __init__(self, titolo: str = "", piede: str = "", autore: str = "THE CODE VERIFIER",
                 pagina: str = "{n} / {totale}", comprimi: bool = True):
        self.nome = titolo
        self.piede = piede
        self.autore = autore
        self.modello_pagina = pagina
        self.comprimi = comprimi
        self.pagine: list[list[bytes]] = []
        self.y = 0.0
        self._nuova_pagina()

    # ------------------------------------------------------------ pagine
    @property
    def utile(self) -> float:
        return LARGHEZZA - 2 * MARGINE_X

    def _nuova_pagina(self) -> None:
        self.pagine.append([])
        self.y = ALTEZZA - MARGINE_ALTO

    def _serve(self, alto: float) -> None:
        """Se non c'e' posto per `alto` punti, pagina nuova."""
        if self.y - alto < MARGINE_BASSO:
            self._nuova_pagina()

    def interruzione(self) -> None:
        if self.pagine[-1]:
            self._nuova_pagina()

    def spazio(self, punti: float) -> None:
        self.y -= punti
        if self.y < MARGINE_BASSO:
            self._nuova_pagina()

    def tieni_insieme(self, punti: float) -> None:
        """Un blocco che non deve cominciare in fondo a una pagina."""
        self._serve(punti)

    # ------------------------------------------------------------ disegno
    def _scrivi(self, x: float, y: float, riga: bytes, font: str, corpo: float, colore=NERO) -> None:
        ops = self.pagine[-1]
        if colore != NERO:
            ops.append(_colore(colore))
        ops.append(b"BT /%s %.2f Tf %.2f %.2f Td %s Tj ET" % (font.encode(), corpo, x, y, _stringa(riga)))
        if colore != NERO:
            ops.append(b"0 g")

    def testo(self, testo: str, font: str = "F1", corpo: float = 9.5, rientro: float = 0.0, colore=NERO,
              interlinea: float = 1.32, dopo: float = 2.0, prima: float | None = None,
              x_prima: float | None = None) -> None:
        """Un paragrafo che va a capo. `prima`/`x_prima`: larghezza e posizione della prima riga, se diverse
        (per esempio accanto a un'etichetta)."""
        alto = corpo * interlinea
        righe = a_capo(testo, font, corpo, self.utile - rientro, prima)
        for i, riga in enumerate(righe):
            self._serve(alto)
            self.y -= alto
            x = x_prima if (i == 0 and x_prima is not None) else MARGINE_X + rientro
            if riga:
                self._scrivi(x, self.y + corpo * 0.25, riga, font, corpo, colore)
        self.y -= dopo

    def titolo(self, testo: str) -> None:
        self.testo(testo, font="F2", corpo=17, dopo=4)

    def intestazione(self, testo: str, livello: int = 1, colore=NERO) -> None:
        corpo = 13.0 if livello == 1 else 11.0
        self.tieni_insieme(corpo * 4)
        self.spazio(8 if livello == 1 else 5)
        self.testo(testo, font="F2", corpo=corpo, colore=colore, dopo=3)
        if livello == 1:
            self.riga()

    def riga(self, colore=LINEA) -> None:
        self._serve(4)
        y = self.y - 1
        self.pagine[-1].append(_colore(colore, tratto=True) + b" 0.6 w %.2f %.2f m %.2f %.2f l S 0 G"
                               % (MARGINE_X, y, LARGHEZZA - MARGINE_X, y))
        self.y -= 4

    def voce(self, testo: str, rientro: float = 8.0, corpo: float = 9.0, dopo: float = 1.0) -> None:
        """Una voce di un elenco puntato: le righe dopo la prima cominciano sotto il testo, non sotto il punto."""
        punto = 9.0
        alto = corpo * 1.32
        self._serve(alto)
        self._scrivi(MARGINE_X + rientro, self.y - alto + corpo * 0.25, b"\x95", "F1", corpo)  # il punto (WinAnsi)
        self.testo(testo, corpo=corpo, rientro=rientro + punto, dopo=dopo)

    def coppia(self, chiave: str, valore: str, corpo: float = 9.5, dopo: float = 0.5) -> None:
        """`chiave: valore` con la chiave in grassetto; il valore va a capo sotto se e' lungo."""
        k = codifica(chiave + ":")
        lk = larghezza(k, "F2", corpo) + 4
        alto = corpo * 1.32
        self._serve(alto)
        self._scrivi(MARGINE_X, self.y - alto + corpo * 0.25, k, "F2", corpo)
        self.testo(valore, corpo=corpo, dopo=dopo, prima=self.utile - lk, x_prima=MARGINE_X + lk)

    def etichetta_e_testo(self, etichetta: str, sfondo, testo: str, font: str = "F2", corpo: float = 9.5,
                          rientro: float = 0.0, dopo: float = 2.0) -> None:
        """Un'etichetta colorata (testo bianco su `sfondo`) e accanto un testo che va a capo sotto di essa."""
        e = codifica(etichetta)
        ce = corpo - 1.5
        le = larghezza(e, "F2", ce) + 8
        alto = corpo * 1.32
        self._serve(alto * 2)
        x0 = MARGINE_X + rientro
        y_base = self.y - alto + corpo * 0.25
        ops = self.pagine[-1]
        ops.append(_colore(sfondo) + b" %.2f %.2f %.2f %.2f re f 0 g" % (x0, y_base - 2.2, le, ce + 3.6))
        ops.append(b"1 g BT /F2 %.2f Tf %.2f %.2f Td %s Tj ET 0 g" % (ce, x0 + 4, y_base, _stringa(e)))
        self.testo(testo, font=font, corpo=corpo, rientro=rientro, dopo=dopo,
                   prima=self.utile - rientro - le - 6, x_prima=x0 + le + 6)

    # ------------------------------------------------------------ file
    def _flusso(self, contenuto: bytes) -> tuple[bytes, bytes]:
        if not self.comprimi:
            return b"", contenuto
        a85 = base64.a85encode(zlib.compress(contenuto, 6), wrapcol=100) + b"~>"
        return b" /Filter [/ASCII85Decode /FlateDecode]", a85

    def bytes(self) -> bytes:
        """Il file PDF intero: catalogo, pagine, font, contenuti, Info, tabella xref con le posizioni giuste."""
        totale = len(self.pagine)
        piede = codifica(self.piede)
        oggetti: list[bytes] = []   # l'oggetto n e' oggetti[n - 1]

        def aggiungi(corpo: bytes) -> int:
            oggetti.append(corpo)
            return len(oggetti)

        aggiungi(b"")  # 1: il catalogo, scritto alla fine
        aggiungi(b"")  # 2: l'albero delle pagine
        font = {k: aggiungi(b"<< /Type /Font /Subtype /Type1 /BaseFont /%s /Encoding /WinAnsiEncoding >>"
                            % v.encode()) for k, v in FONT.items()}
        risorse = b"<< /Font << " + b" ".join(b"/%s %d 0 R" % (k.encode(), n) for k, n in font.items()) + b" >> >>"
        figli = []
        for i, ops in enumerate(self.pagine, 1):
            numero = codifica(self.modello_pagina.format(n=i, totale=totale))
            fondo = [_colore(GRIGIO)]
            if piede:
                fondo.append(b"BT /F1 7.5 Tf %.2f %.2f Td %s Tj ET" % (MARGINE_X, MARGINE_BASSO - 26, _stringa(piede)))
            fondo.append(b"BT /F1 7.5 Tf %.2f %.2f Td %s Tj ET"
                         % (LARGHEZZA - MARGINE_X - larghezza(numero, "F1", 7.5), MARGINE_BASSO - 26, _stringa(numero)))
            fondo.append(b"0 g")
            filtro, dati = self._flusso(b"\n".join(ops + fondo))
            contenuto = aggiungi(b"<< /Length %d%s >>\nstream\n%s\nendstream" % (len(dati), filtro, dati))
            figli.append(aggiungi(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Resources %s "
                                  b"/Contents %d 0 R >>" % (LARGHEZZA, ALTEZZA, risorse, contenuto)))
        oggetti[0] = b"<< /Type /Catalog /Pages 2 0 R >>"
        oggetti[1] = b"<< /Type /Pages /Kids [%s] /Count %d >>" % (b" ".join(b"%d 0 R" % n for n in figli), totale)
        adesso = datetime.now(timezone.utc).strftime("D:%Y%m%d%H%M%SZ").encode()
        info = aggiungi(b"<< /Title %s /Author %s /Producer %s /CreationDate (%s) >>"
                        % (_testo_info(self.nome), _testo_info(self.autore), _testo_info("THE CODE VERIFIER"), adesso))
        out = bytearray(b"%PDF-1.4\n")
        posizioni = []
        for n, corpo in enumerate(oggetti, 1):
            posizioni.append(len(out))
            out += b"%d 0 obj\n%s\nendobj\n" % (n, corpo)
        xref = len(out)
        out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(oggetti) + 1)
        out += b"".join(b"%010d 00000 n \n" % p for p in posizioni)
        out += b"trailer\n<< /Size %d /Root 1 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (
            len(oggetti) + 1, info, xref)
        return bytes(out)
