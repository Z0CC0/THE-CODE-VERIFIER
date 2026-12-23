"""Lettura dei programmi compilati (PE di Windows, ELF di Linux), senza eseguirli e senza dipendenze.

Si leggono le intestazioni, non il codice macchina: le protezioni attive (ASLR, DEP/NX,
CFG, RELRO), la firma digitale, le funzioni di sistema importate, le sezioni (nomi
e entropia, per i file compressi o offuscati) e i testi dentro il file. Il file e'
dati non fidati: ogni lettura controlla i limiti e un file rovinato da' solo un
`Binario` con `errore`, mai un'eccezione.
"""

from __future__ import annotations

import math
import re
import struct
from collections import Counter
from dataclasses import dataclass, field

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
    formato: str = ""                   # "pe", "elf" o "" se non riconosciuto
    bit: int = 0
    tipo: str = ""                      # "eseguibile", "libreria"
    dotnet: bool = False
    firmato: bool = False
    protezioni: dict[str, bool] = field(default_factory=dict)   # nome -> attiva
    importazioni: dict[str, list[str]] = field(default_factory=dict)  # libreria -> funzioni
    sezioni: list[Sezione] = field(default_factory=list)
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


def leggi(dati: bytes) -> Binario:
    try:
        if dati[:2] == b"MZ":
            return _pe(dati)
        if dati[:4] == b"\x7fELF":
            return _elf(dati)
        return Binario(errore="formato non riconosciuto (ne' PE ne' ELF)")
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
    (dll_caratt,) = _u(d, "<H", opt + 70)
    n_dir_pos, dir_pos = (opt + 108, opt + 112) if b.bit == 64 else (opt + 92, opt + 96)
    (n_dir,) = _u(d, "<I", n_dir_pos)
    cartelle = [_u(d, "<II", dir_pos + 8 * i) if i < min(n_dir, 16) else (0, 0) for i in range(16)]
    b.protezioni = {"ASLR": bool(dll_caratt & 0x40), "DEP": bool(dll_caratt & 0x100),
                    "CFG": bool(dll_caratt & 0x4000)}
    if b.bit == 64:
        b.protezioni["ASLR a 64 bit"] = bool(dll_caratt & 0x20)
    b.firmato = cartelle[4][1] > 0          # tabella dei certificati (Authenticode)
    b.dotnet = cartelle[14][1] > 0          # intestazione CLR
    sez_pos = opt + opt_dim
    tabella = []
    for i in range(min(nsez, 96)):
        nome_raw, vdim, vaddr, rdim, rptr = _u(d, "<8sIIII", sez_pos + 40 * i)
        (flag,) = _u(d, "<I", sez_pos + 40 * i + 36)
        nome = nome_raw.rstrip(b"\0").decode("ascii", "replace")
        grezzo = d[rptr:rptr + rdim] if 0 <= rptr < len(d) else b""
        tabella.append((vaddr, max(vdim, rdim), rptr))
        b.sezioni.append(Sezione(nome, bool(flag & 0x20000000 or flag & 0x20),
                                 round(entropia(grezzo[:4_000_000]), 2), rdim))

    def offset(rva: int) -> int:
        for vaddr, dim, rptr in tabella:
            if vaddr <= rva < vaddr + dim:
                return rptr + rva - vaddr
        raise ValueError(f"RVA {rva:#x} fuori dalle sezioni")

    rva_imp, dim_imp = cartelle[1]
    if rva_imp and dim_imp:
        pos, voce = offset(rva_imp), 8 if b.bit == 64 else 4
        alto = 1 << (63 if b.bit == 64 else 31)
        totale = 0
        for _ in range(MAX_DLL):
            oft, _, _, nome_rva, ft = _u(d, "<IIIII", pos)
            if not (oft or nome_rva or ft):
                break
            dll = _cstr(d, offset(nome_rva)).lower()
            funzioni = b.importazioni.setdefault(dll, [])
            t = offset(oft or ft)
            while totale < MAX_FUNZIONI:
                (valore,) = _u(d, "<Q" if voce == 8 else "<I", t)
                if not valore:
                    break
                if not valore & alto:  # per nome (non per numero d'ordine)
                    funzioni.append(_cstr(d, offset(valore & 0x7FFFFFFF) + 2, 256))
                t += voce
                totale += 1
            pos += 20
    return b


# ---------------------------------------------------------------------- ELF
def _elf(d: bytes) -> Binario:
    classe, ordine = d[4], d[5]
    if classe not in (1, 2) or ordine not in (1, 2):
        return Binario(errore="ELF con classe o ordine dei byte sconosciuti")
    e = "<" if ordine == 1 else ">"
    b = Binario(formato="elf", bit=64 if classe == 2 else 32)
    (e_type,) = _u(d, e + "H", 16)
    if classe == 2:
        phoff, shoff = _u(d, e + "QQ", 32)
        phent, phnum, shent, shnum = _u(d, e + "HHHH", 54)
    else:
        phoff, shoff = _u(d, e + "II", 28)
        phent, phnum, shent, shnum = _u(d, e + "HHHH", 42)
    interprete = stack_x = relro = None
    dinamica = None
    for i in range(min(phnum, 256)):
        p = phoff + i * phent
        if classe == 2:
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
    b.tipo = "eseguibile" if e_type == 2 or (e_type == 3 and interprete) else "libreria"
    adesso = False
    if dinamica:
        passo = 16 if classe == 2 else 8
        for j in range(min(dinamica[1] // passo, 4096)):
            tag, val = _u(d, e + ("qQ" if classe == 2 else "iI"), dinamica[0] + j * passo)
            if tag == 0:
                break
            if tag == 24 or (tag == 30 and val & 0x8) or (tag == 0x6FFFFFFB and val & 0x1):
                adesso = True
    b.protezioni = {"NX": stack_x is False, "RELRO": bool(relro), "RELRO completo": bool(relro and adesso)}
    if b.tipo == "eseguibile":
        b.protezioni["PIE"] = e_type == 3
    # funzioni importate: i simboli non definiti di .dynsym
    sezioni = []
    for i in range(min(shnum, 512)):
        s = shoff + i * shent
        if classe == 2:
            _, sh_type, _, _, sh_off, sh_size, sh_link, _, _, sh_entsize = _u(d, e + "IIQQQQIIQQ", s)
        else:
            _, sh_type, _, _, sh_off, sh_size, sh_link, _, _, sh_entsize = _u(d, e + "IIIIIIIIII", s)
        sezioni.append((sh_type, sh_off, sh_size, sh_link, sh_entsize))
    for sh_type, sh_off, sh_size, sh_link, sh_entsize in sezioni:
        if sh_type != 11 or not sh_entsize or sh_link >= len(sezioni):
            continue
        str_off = sezioni[sh_link][1]
        nomi = b.importazioni.setdefault("", [])
        for k in range(min(sh_size // sh_entsize, MAX_FUNZIONI)):
            q = sh_off + k * sh_entsize
            if classe == 2:
                st_name, _, _, st_shndx = _u(d, e + "IBBH", q)
            else:
                (st_name,) = _u(d, e + "I", q)
                (st_shndx,) = _u(d, e + "H", q + 14)
            if st_name and st_shndx == 0:
                nomi.append(_cstr(d, str_off + st_name, 256))
    return b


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
