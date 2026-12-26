"""Lettura dei programmi compilati (PE di Windows, ELF di Linux, Mach-O di macOS e iOS), senza eseguirli
e senza dipendenze.

Si leggono le intestazioni, non il codice macchina: le protezioni attive (ASLR, DEP/NX,
CFG, RELRO, PIE), la firma digitale, le funzioni di sistema importate, le librerie caricate
e le cartelle dove si cercano (Mach-O), le sezioni (nomi e entropia, per i file compressi o
offuscati) e i testi dentro il file. Il file e' dati non fidati: ogni lettura controlla i
limiti e un file rovinato da' solo un `Binario` con `errore`, mai un'eccezione.
"""

from __future__ import annotations

import math
import re
import struct
from collections import Counter
from dataclasses import dataclass, field

from tcv.lingua import M_

MAX_DLL = 512
MAX_FUNZIONI = 8192


@dataclass
class Sezione:
    nome: str
    eseguibile: bool
    entropia: float
    dimensione: int


@dataclass
class Binario:
    formato: str = ""                   # "pe", "elf", "macho" o "" se non riconosciuto
    bit: int = 0
    tipo: str = ""                      # "eseguibile", "libreria"
    dotnet: bool = False
    solo_il: bool = False               # .NET con solo codice intermedio (COMIMAGE_FLAGS_ILONLY): niente codice macchina
    firmato: bool = False
    protezioni: dict[str, bool] = field(default_factory=dict)   # nome (testo M_ se e' in italiano) -> attiva
    importazioni: dict[str, list[str]] = field(default_factory=dict)  # libreria -> funzioni
    sezioni: list[Sezione] = field(default_factory=list)
    librerie: list[str] = field(default_factory=list)   # Mach-O: le librerie caricate (LC_LOAD_DYLIB...)
    rpath: list[str] = field(default_factory=list)      # Mach-O: le cartelle dove si cercano (LC_RPATH)
    architetture: list[str] = field(default_factory=list)  # Mach-O: piu' di una nei file "fat"
    firma_adhoc: bool = False           # Mach-O firmato senza certificato (solo l'impronta del contenuto)
    cifrato: bool = False               # Mach-O cifrato dall'App Store (il codice non si legge)
    errore: str = ""

    @property
    def funzioni(self) -> set[str]:
        return {f for fs in self.importazioni.values() for f in fs}


def entropia(dati: bytes) -> float:
    if not dati:
        return 0.0
    n = len(dati)
    return abs(-sum(c / n * math.log2(c / n) for c in Counter(dati).values()))


def _u(dati: bytes, fmt: str, pos: int):
    dim = struct.calcsize(fmt)
    if pos < 0 or pos + dim > len(dati):
        raise ValueError("fuori dal file")
    return struct.unpack_from(fmt, dati, pos)


def _cstr(dati: bytes, pos: int, massimo: int = 512) -> str:
    if pos < 0 or pos >= len(dati):
        raise ValueError("fuori dal file")
    fine = dati.find(b"\0", pos, pos + massimo)
    return dati[pos:fine if fine >= 0 else pos + massimo].decode("ascii", "replace")


_MACHO = {b"\xfe\xed\xfa\xce": (">", 32), b"\xce\xfa\xed\xfe": ("<", 32),
          b"\xfe\xed\xfa\xcf": (">", 64), b"\xcf\xfa\xed\xfe": ("<", 64)}
_FAT = (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")


def formato(dati: bytes) -> str:
    """Il formato dai primi byte: "pe", "elf", "macho" o "". CAFEBABE e' anche l'inizio delle classi Java:
    un Mach-O "fat" ha subito dopo il numero di architetture (poche), una classe la versione (45 o piu')."""
    if dati[:2] == b"MZ":
        return "pe"
    if dati[:4] == b"\x7fELF":
        return "elf"
    if dati[:4] in _MACHO:
        return "macho"
    if dati[:4] in _FAT and len(dati) >= 8 and 0 < struct.unpack_from(">I", dati, 4)[0] <= 20:
        return "macho"
    return ""


def leggi(dati: bytes) -> Binario:
    try:
        tipo = formato(dati)
        if tipo == "pe":
            return _pe(dati)
        if tipo == "elf":
            return _elf(dati)
        if tipo == "macho":
            return _macho(dati)
        return Binario(errore="formato non riconosciuto (ne' PE ne' ELF ne' Mach-O)")
    except (ValueError, struct.error, IndexError, RecursionError) as exc:
        return Binario(errore=f"intestazioni non leggibili: {exc}")


# ----------------------------------------------------------------------- PE
def _pe(d: bytes) -> Binario:
    (lfanew,) = _u(d, "<I", 0x3C)
    if d[lfanew:lfanew + 4] != b"PE\0\0":
        return Binario(errore="MZ senza intestazione PE (programma DOS o file rovinato)")
    _, nsez, _, _, _, opt_dim, caratt = _u(d, "<HHIIIHH", lfanew + 4)
    opt = lfanew + 24
    (magic,) = _u(d, "<H", opt)
    if magic not in (0x10B, 0x20B):
        return Binario(errore=f"intestazione opzionale sconosciuta ({magic:#x})")
    b = Binario(formato="pe", bit=64 if magic == 0x20B else 32,
                tipo="libreria" if caratt & 0x2000 else "eseguibile")
    cartelle = _pe_opzionale(d, opt, b)
    tabella = _pe_sezioni(d, opt + opt_dim, nsez, b)
    if b.dotnet:
        b.solo_il = _pe_solo_il(d, tabella, cartelle[14][0])
    rva_imp, dim_imp = cartelle[1]
    if rva_imp and dim_imp:
        _pe_importazioni(d, tabella, rva_imp, b)
    return b


def _pe_opzionale(d: bytes, opt: int, b: Binario) -> list[tuple[int, int]]:
    """Dall'intestazione opzionale le protezioni, la firma e .NET; restituisce le 16 cartelle dei dati
    (indirizzo, dimensione)."""
    (dll_caratt,) = _u(d, "<H", opt + 70)
    n_dir_pos, dir_pos = (opt + 108, opt + 112) if b.bit == 64 else (opt + 92, opt + 96)
    (n_dir,) = _u(d, "<I", n_dir_pos)
    cartelle = [_u(d, "<II", dir_pos + 8 * i) if i < min(n_dir, 16) else (0, 0) for i in range(16)]
    b.protezioni = {"ASLR": bool(dll_caratt & 0x40), "DEP": bool(dll_caratt & 0x100),
                    "CFG": bool(dll_caratt & 0x4000)}
    if b.bit == 64:
        b.protezioni[M_("ASLR a 64 bit")] = bool(dll_caratt & 0x20)
    b.firmato = cartelle[4][1] > 0          # tabella dei certificati (Authenticode)
    b.dotnet = cartelle[14][1] > 0          # intestazione CLR
    return cartelle


def _pe_sezioni(d: bytes, sez_pos: int, nsez: int, b: Binario) -> list[tuple[int, int, int]]:
    """Le sezioni in b.sezioni; restituisce la tabella (indirizzo virtuale, dimensione, posizione nel file)."""
    tabella = []
    for i in range(min(nsez, 96)):
        nome_raw, vdim, vaddr, rdim, rptr = _u(d, "<8sIIII", sez_pos + 40 * i)
        (flag,) = _u(d, "<I", sez_pos + 40 * i + 36)
        nome = nome_raw.rstrip(b"\0").decode("ascii", "replace")
        grezzo = d[rptr:rptr + rdim] if 0 <= rptr < len(d) else b""
        tabella.append((vaddr, max(vdim, rdim), rptr))
        b.sezioni.append(Sezione(nome, bool(flag & 0x20000000 or flag & 0x20),
                                 round(entropia(grezzo[:4_000_000]), 2), rdim))
    return tabella


def _pe_solo_il(d: bytes, tabella: list[tuple[int, int, int]], rva_clr: int) -> bool:
    """L'intestazione CLR (IMAGE_COR20_HEADER, Flags a +16) dice COMIMAGE_FLAGS_ILONLY: l'assembly .NET ha solo codice
    intermedio, che compila il runtime; un assembly misto (C++/CLI) ha anche codice macchina. Se non si legge: no."""
    try:
        (flag,) = _u(d, "<I", _pe_offset(tabella, rva_clr) + 16)
    except ValueError:
        return False
    return bool(flag & 0x1)


def _pe_offset(tabella: list[tuple[int, int, int]], rva: int) -> int:
    for vaddr, dim, rptr in tabella:
        if vaddr <= rva < vaddr + dim:
            return rptr + rva - vaddr
    raise ValueError(f"RVA {rva:#x} fuori dalle sezioni")


def _pe_importazioni(d: bytes, tabella: list[tuple[int, int, int]], rva_imp: int, b: Binario) -> None:
    pos = _pe_offset(tabella, rva_imp)
    totale = 0
    for _ in range(MAX_DLL):
        oft, _, _, nome_rva, ft = _u(d, "<IIIII", pos)
        if not (oft or nome_rva or ft):
            break
        dll = _cstr(d, _pe_offset(tabella, nome_rva)).lower()
        funzioni = b.importazioni.setdefault(dll, [])
        totale = _pe_funzioni(d, tabella, _pe_offset(tabella, oft or ft), b.bit, funzioni, totale)
        pos += 20


def _pe_funzioni(d: bytes, tabella: list[tuple[int, int, int]], t: int, bit: int, funzioni: list[str],
                 totale: int) -> int:
    """Le funzioni importate da una DLL, dalla tabella che inizia in t; restituisce quante se ne sono lette in
    tutto (il limite MAX_FUNZIONI vale per il file intero)."""
    voce = 8 if bit == 64 else 4
    alto = 1 << (63 if bit == 64 else 31)
    while totale < MAX_FUNZIONI:
        (valore,) = _u(d, "<Q" if voce == 8 else "<I", t)
        if not valore:
            break
        if not valore & alto:  # per nome (non per numero d'ordine)
            funzioni.append(_cstr(d, _pe_offset(tabella, valore & 0x7FFFFFFF) + 2, 256))
        t += voce
        totale += 1
    return totale


# ---------------------------------------------------------------------- ELF
def _elf(d: bytes) -> Binario:
    classe, ordine = d[4], d[5]
    if classe not in (1, 2) or ordine not in (1, 2):
        return Binario(errore="ELF con classe o ordine dei byte sconosciuti")
    e = "<" if ordine == 1 else ">"
    a64 = classe == 2
    b = Binario(formato="elf", bit=64 if a64 else 32)
    (e_type,) = _u(d, e + "H", 16)
    if a64:
        phoff, shoff = _u(d, e + "QQ", 32)
        phent, phnum, shent, shnum = _u(d, e + "HHHH", 54)
    else:
        phoff, shoff = _u(d, e + "II", 28)
        phent, phnum, shent, shnum = _u(d, e + "HHHH", 42)
    interprete, stack_x, relro, dinamica = _elf_programmi(d, e, a64, phoff, phent, phnum)
    b.tipo = "eseguibile" if e_type == 2 or (e_type == 3 and interprete) else "libreria"
    adesso = _elf_bind_now(d, e, a64, dinamica) if dinamica else False
    b.protezioni = {"NX": stack_x is False, "RELRO": bool(relro), M_("RELRO completo"): bool(relro and adesso)}
    if b.tipo == "eseguibile":
        b.protezioni["PIE"] = e_type == 3
    # funzioni importate: i simboli non definiti di .dynsym
    _elf_importazioni(d, e, a64, _elf_sezioni(d, e, a64, shoff, shent, shnum), b)
    return b


def _elf_programmi(d: bytes, e: str, a64: bool, phoff: int, phent: int, phnum: int):
    """Dalle intestazioni di programma: interprete (PT_INTERP), stack eseguibile (PT_GNU_STACK), RELRO
    (PT_GNU_RELRO) e il segmento dinamico (posizione, dimensione); None per cio' che manca."""
    interprete = stack_x = relro = None
    dinamica = None
    for i in range(min(phnum, 256)):
        p = phoff + i * phent
        if a64:
            p_type, p_flags, p_off, _, _, p_filesz = _u(d, e + "IIQQQQ", p)
        else:
            p_type, p_off, _, _, p_filesz, _, p_flags = _u(d, e + "IIIIIII", p)
        if p_type == 3:
            interprete = True
        elif p_type == 0x6474E551:
            stack_x = bool(p_flags & 1)
        elif p_type == 0x6474E552:
            relro = True
        elif p_type == 2:
            dinamica = (p_off, p_filesz)
    return interprete, stack_x, relro, dinamica


def _elf_bind_now(d: bytes, e: str, a64: bool, dinamica: tuple[int, int]) -> bool:
    """Il segmento dinamico chiede di risolvere tutti i simboli all'avvio (BIND_NOW): serve al RELRO completo."""
    adesso = False
    passo = 16 if a64 else 8
    for j in range(min(dinamica[1] // passo, 4096)):
        tag, val = _u(d, e + ("qQ" if a64 else "iI"), dinamica[0] + j * passo)
        if tag == 0:
            break
        if tag == 24 or (tag == 30 and val & 0x8) or (tag == 0x6FFFFFFB and val & 0x1):
            adesso = True
    return adesso


def _elf_sezioni(d: bytes, e: str, a64: bool, shoff: int, shent: int, shnum: int) -> list[tuple]:
    """(tipo, posizione, dimensione, link, dimensione della voce) di ogni intestazione di sezione."""
    sezioni = []
    for i in range(min(shnum, 512)):
        s = shoff + i * shent
        if a64:
            _, sh_type, _, _, sh_off, sh_size, sh_link, _, _, sh_entsize = _u(d, e + "IIQQQQIIQQ", s)
        else:
            _, sh_type, _, _, sh_off, sh_size, sh_link, _, _, sh_entsize = _u(d, e + "IIIIIIIIII", s)
        sezioni.append((sh_type, sh_off, sh_size, sh_link, sh_entsize))
    return sezioni


def _elf_importazioni(d: bytes, e: str, a64: bool, sezioni: list[tuple], b: Binario) -> None:
    """I simboli non definiti delle tabelle dei simboli dinamici (SHT_DYNSYM), in b.importazioni[""]."""
    for sh_type, sh_off, sh_size, sh_link, sh_entsize in sezioni:
        if sh_type != 11 or not sh_entsize or sh_link >= len(sezioni):
            continue
        str_off = sezioni[sh_link][1]
        nomi = b.importazioni.setdefault("", [])
        for k in range(min(sh_size // sh_entsize, MAX_FUNZIONI)):
            q = sh_off + k * sh_entsize
            if a64:
                st_name, _, _, st_shndx = _u(d, e + "IBBH", q)
            else:
                (st_name,) = _u(d, e + "I", q)
                (st_shndx,) = _u(d, e + "H", q + 14)
            if st_name and st_shndx == 0:
                nomi.append(_cstr(d, str_off + st_name, 256))


# -------------------------------------------------------------------- Mach-O
_CPU = {7: "i386", 0x01000007: "x86_64", 12: "arm", 0x0100000C: "arm64", 0x0200000C: "arm64_32",
        18: "ppc", 0x01000012: "ppc64"}
MH_PIE, MH_ALLOW_STACK_EXECUTION = 0x200000, 0x20000
LC_SEGMENT, LC_SEGMENT_64, LC_SYMTAB = 0x1, 0x19, 0x2
LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB = (
    0xC, 0x80000018, 0x8000001F, 0x20, 0x80000023)
LC_RPATH, LC_CODE_SIGNATURE, LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64 = 0x8000001C, 0x1D, 0x21, 0x2C
_DYLIB = (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB)
MAX_COMANDI = 4096


def _macho(d: bytes) -> Binario:
    if d[:4] in _MACHO:
        return _macho_fetta(d)
    fette = _macho_fette(d)
    if not fette:
        return Binario(errore="Mach-O fat senza architetture")
    b = Binario(formato="macho", bit=max(f.bit for f in fette), tipo=fette[0].tipo,
                firmato=all(f.firmato for f in fette), firma_adhoc=any(f.firma_adhoc for f in fette),
                cifrato=any(f.cifrato for f in fette))
    nomi = {k for f in fette for k in f.protezioni}
    b.protezioni = {k: all(f.protezioni.get(k, True) for f in fette) for k in sorted(nomi)}
    for f in fette:
        _macho_aggiungi_fetta(b, f)
    return b


def _macho_fette(d: bytes) -> list[Binario]:
    """Le architetture di un Mach-O "fat" (fino a 20), ognuna letta come un Mach-O a se'."""
    fat64 = d[:4] == _FAT[1]
    (n,) = _u(d, ">I", 4)
    fette: list[Binario] = []
    for i in range(min(n, 20)):
        if fat64:
            _, _, off, dim = _u(d, ">iiQQ", 8 + 32 * i)
        else:
            _, _, off, dim = _u(d, ">iiII", 8 + 20 * i)
        if off <= 0 or off + dim > len(d):
            raise ValueError("architettura fuori dal file")
        fette.append(_macho_fetta(d[off:off + dim]))
    return fette


def _macho_aggiungi_fetta(b: Binario, f: Binario) -> None:
    """Architetture, sezioni, importazioni, librerie e rpath di una fetta nel Binario dell'intero file, senza
    ripetere cio' che c'e' gia'."""
    b.architetture += f.architetture
    b.sezioni += f.sezioni
    for lib, funzioni in f.importazioni.items():
        b.importazioni.setdefault(lib, []).extend(x for x in funzioni if x not in b.importazioni[lib])
    b.librerie += [x for x in f.librerie if x not in b.librerie]
    b.rpath += [x for x in f.rpath if x not in b.rpath]


def _lc_str(d: bytes, comando: int, dim: int, e: str) -> str:
    (pos,) = _u(d, e + "I", comando + 8)
    if not 0 < pos < dim:
        raise ValueError("testo fuori dal comando")
    fine = d.find(b"\0", comando + pos, comando + dim)
    return d[comando + pos:fine if fine >= 0 else comando + dim].decode("utf-8", "replace")


def _macho_fetta(d: bytes) -> Binario:
    e, bit = _MACHO[d[:4]]
    cpu, _, filetype, ncmds, _, flags = _u(d, e + "iiIIII", 4)
    b = Binario(formato="macho", bit=bit, architetture=[_CPU.get(cpu, f"cpu {cpu:#x}")],
                tipo={2: "eseguibile", 1: "oggetto"}.get(filetype, "libreria"))
    b.protezioni = {"NX": not flags & MH_ALLOW_STACK_EXECUTION}
    if b.tipo == "eseguibile":
        b.protezioni["PIE"] = bool(flags & MH_PIE)
    pos = 32 if bit == 64 else 28
    symtab = None
    for _ in range(min(ncmds, MAX_COMANDI)):
        cmd, dim = _u(d, e + "II", pos)
        if dim < 8 or pos + dim > len(d):
            raise ValueError("comando di caricamento rovinato")
        if cmd in _DYLIB:
            b.librerie.append(_lc_str(d, pos, dim, e))
        elif cmd == LC_RPATH:
            b.rpath.append(_lc_str(d, pos, dim, e))
        elif cmd == LC_CODE_SIGNATURE:
            (off,) = _u(d, e + "I", pos + 8)
            b.firmato = True
            b.firma_adhoc = not _firma_con_certificato(d, off)
        elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64):
            (cryptid,) = _u(d, e + "I", pos + 16)
            b.cifrato = cryptid != 0
        elif cmd == LC_SYMTAB:
            symtab = _u(d, e + "IIII", pos + 8)
        elif cmd in (LC_SEGMENT, LC_SEGMENT_64):
            _sezioni_macho(d, pos, cmd == LC_SEGMENT_64, e, b)
        pos += dim
    if symtab:
        _simboli_macho(d, symtab, bit, e, b)
    return b


def _sezioni_macho(d: bytes, pos: int, a64: bool, e: str, b: Binario) -> None:
    (nsez,) = _u(d, e + "I", pos + (64 if a64 else 48))
    inizio, passo = pos + (72 if a64 else 56), 80 if a64 else 68
    for i in range(min(nsez, 256)):
        s = inizio + passo * i
        nome = d[s:s + 16].rstrip(b"\0").decode("ascii", "replace")
        if a64:
            _, dim, off = _u(d, e + "QQI", s + 32)
            (flag,) = _u(d, e + "I", s + 64)
        else:
            _, dim, off = _u(d, e + "III", s + 32)
            (flag,) = _u(d, e + "I", s + 56)
        grezzo = d[off:off + dim] if off and 0 <= off < len(d) else b""
        b.sezioni.append(Sezione(nome, bool(flag & 0x80000400), round(entropia(grezzo[:4_000_000]), 2), dim))


def _simboli_macho(d: bytes, symtab: tuple, bit: int, e: str, b: Binario) -> None:
    """I simboli non definiti ed esterni: le funzioni prese dalle librerie. Con lo spazio dei nomi a due
    livelli il numero della libreria e' nel byte alto di n_desc."""
    symoff, nsyms, stroff, strsize = symtab
    passo = 16 if bit == 64 else 12
    for k in range(min(nsyms, MAX_FUNZIONI * 4)):
        q = symoff + k * passo
        n_strx, n_type, _, n_desc = _u(d, e + "IBBH", q)
        if (n_type & 0xE0) or (n_type & 0x0E) or not (n_type & 0x01) or not 0 < n_strx < strsize:
            continue  # simboli di debug, definiti o non esterni
        nome = _cstr(d, stroff + n_strx, 256)
        ordine = (n_desc >> 8) & 0xFF
        lib = b.librerie[ordine - 1] if 0 < ordine <= len(b.librerie) else ""
        b.importazioni.setdefault(lib, []).append(nome[1:] if nome.startswith("_") else nome)
        if sum(len(v) for v in b.importazioni.values()) >= MAX_FUNZIONI:
            break


def _firma_con_certificato(d: bytes, off: int) -> bool:
    """La firma di un Mach-O e' un SuperBlob (0xfade0cc0); con un certificato contiene un blob CMS
    (0xfade0b01) non vuoto e la CodeDirectory (0xfade0c02) non ha il segno ad-hoc (0x2); la firma
    ad-hoc (del linker o di `codesign -s -`) no."""
    if off <= 0 or off + 12 > len(d) or d[off:off + 4] != b"\xfa\xde\x0c\xc0":
        return False
    (n,) = _u(d, ">I", off + 8)
    cms = False
    for i in range(min(n, 64)):
        _, blob = _u(d, ">II", off + 12 + 8 * i)
        if off + blob + 16 > len(d):
            continue
        magia, lung = _u(d, ">II", off + blob)
        if magia == 0xFADE0C02 and _u(d, ">I", off + blob + 12)[0] & 0x2:
            return False
        if magia == 0xFADE0B01:
            cms = lung > 8
    return cms


# ------------------------------------------------------------------- testi
_ASCII = re.compile(rb"[\x20-\x7e]{8,}")
_UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){8,}")


def testi(dati: bytes, massimo: int = 64_000_000):
    """I testi dentro il file (ASCII e UTF-16), come fa il programma `strings`."""
    parte = dati[:massimo]
    for m in _ASCII.finditer(parte):
        yield m.group().decode("ascii")
    for m in _UTF16.finditer(parte):
        yield m.group().decode("utf-16-le")
