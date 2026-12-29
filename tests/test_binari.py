"""Lettura dei programmi compilati: PE ed ELF costruiti byte per byte, piu' l'interprete Python vero."""

import shutil
import struct
import subprocess
import sys

import pytest

from tcv.binari import leggi
from tcv.models import Severity
from tcv.tools.binari import Binari, analizza

FAKE_TOKEN = "ghp_" + "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY3zA5"  # tcv: ignore[B105] valore finto per il collaudo


def pe(imports: dict[str, list[str]], *, dll=False, aslr=True, dep=True, cfg=True, firmato=False,
       sezione=b".text", extra=b"") -> bytes:
    """Un PE32+ minimo: una sezione con la tabella delle importazioni."""
    sez_rva, sez_raw = 0x1000, 0x200
    corpo = bytearray()
    desc_dim = 20 * (len(imports) + 1)
    corpo += b"\0" * desc_dim
    descrittori = []
    for nome_dll, funzioni in imports.items():
        ilt_off = len(corpo)
        corpo += b"\0" * (8 * (len(funzioni) + 1))
        voci = []
        for f in funzioni:
            voci.append(len(corpo))
            corpo += b"\0\0" + f.encode() + b"\0"
        for i, v in enumerate(voci):
            struct.pack_into("<Q", corpo, ilt_off + 8 * i, sez_rva + v)
        nome_off = len(corpo)
        corpo += nome_dll.encode() + b"\0"
        descrittori.append((sez_rva + ilt_off, sez_rva + nome_off, sez_rva + ilt_off))
    for i, (oft, nome, ft) in enumerate(descrittori):
        struct.pack_into("<IIIII", corpo, 20 * i, oft, 0, 0, nome, ft)
    corpo += extra
    corpo += b"\0" * (-len(corpo) % 0x200)
    caratt_dll = (0x40 if aslr else 0) | (0x20 if aslr else 0) | (0x100 if dep else 0) | (0x4000 if cfg else 0)
    opt = bytearray(240)
    struct.pack_into("<H", opt, 0, 0x20B)
    struct.pack_into("<HH", opt, 68, 2, caratt_dll)
    struct.pack_into("<I", opt, 108, 16)
    struct.pack_into("<II", opt, 112 + 8, sez_rva, desc_dim)           # importazioni
    if firmato:
        struct.pack_into("<II", opt, 112 + 32, sez_raw + len(corpo), 8)  # certificati
    testa = bytearray(0x40)
    testa[:2] = b"MZ"
    struct.pack_into("<I", testa, 0x3C, 0x40)
    coff = struct.pack("<4sHHIIIHH", b"PE\0\0", 0x8664, 1, 0, 0, 0, 240, 0x2022 if dll else 0x22)
    sez = struct.pack("<8sIIIIIIHHI", sezione.ljust(8, b"\0"), len(corpo), sez_rva, len(corpo), sez_raw,
                      0, 0, 0, 0, 0x60000020)
    file = bytearray(testa + coff + opt + sez)
    file += b"\0" * (sez_raw - len(file))
    return bytes(file + corpo + (b"\0" * 8 if firmato else b""))


def elf(simboli: list[str], *, pie=True, nx=True, relro=True, bind_now=True) -> bytes:
    """Un ELF a 64 bit minimo: intestazioni di programma e .dynsym con i simboli non definiti."""
    phs = [(0x6474E551, 6 if nx else 7, 0, 0)]
    if relro:
        phs.append((0x6474E552, 4, 0, 0))
    if pie:
        phs.append((3, 4, 0, 0))
    dyn = struct.pack("<qQ", 30, 0x8) if bind_now else b""
    dyn += struct.pack("<qQ", 0, 0)
    dynstr = b"\0" + b"".join(s.encode() + b"\0" for s in simboli)
    dynsym = b"\0" * 24
    pos = 1
    for s in simboli:
        dynsym += struct.pack("<IBBHQQ", pos, 0x12, 0, 0, 0, 0)
        pos += len(s) + 1
    phoff = 64
    phs.append((2, 6, None, len(dyn)))
    dati_off = phoff + 56 * len(phs)
    dyn_off, str_off = dati_off, dati_off + len(dyn)
    sym_off = str_off + len(dynstr)
    sh_off = sym_off + len(dynsym)
    testa = bytearray(64)
    testa[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<HHI", testa, 16, 3 if pie else 2, 0x3E, 1)
    struct.pack_into("<QQ", testa, 32, phoff, sh_off)
    struct.pack_into("<HHHHHH", testa, 52, 64, 56, len(phs), 64, 3, 0)
    ph = b"".join(struct.pack("<IIQQQQQQ", t, f, dyn_off if off is None else off, 0, 0, n, n, 8)
                  for t, f, off, n in phs)
    sh = b"\0" * 64
    sh += struct.pack("<IIQQQQIIQQ", 0, 11, 0, 0, sym_off, len(dynsym), 2, 1, 8, 24)
    sh += struct.pack("<IIQQQQIIQQ", 0, 3, 0, 0, str_off, len(dynstr), 0, 0, 1, 0)
    return bytes(testa + ph + dyn + dynstr + dynsym + sh)


def _regole(rel, dati):
    return {f.rule_id: f.severity for f in analizza(rel, dati)}


def test_pe_risky_program():
    dati = pe({"KERNEL32.dll": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
               "USER32.dll": ["SetWindowsHookExW", "GetAsyncKeyState"], "urlmon.dll": ["URLDownloadToFileW"]},
              aslr=False, dep=False, sezione=b"UPX1", extra=f"token={FAKE_TOKEN}".encode())
    b = leggi(dati)
    assert (b.formato, b.bit, b.tipo, b.firmato) == ("pe", 64, "eseguibile", False)
    assert b.importazioni["kernel32.dll"] == ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]
    assert _regole("a.exe", dati) == {
        "binario-protezioni": Severity.MEDIUM, "binario-non-firmato": Severity.LOW,
        "binario-iniezione": Severity.MEDIUM, "binario-tasti": Severity.LOW,
        "binario-scarica-esegue": Severity.LOW, "binario-impacchettato": Severity.LOW,
        "binario-segreto": Severity.HIGH}
    assert all(FAKE_TOKEN not in f.message for f in analizza("a.exe", dati))


def test_pe_clean_and_signed():
    assert _regole("ok.dll", pe({"kernel32.dll": ["GetTickCount"]}, dll=True)) == {}
    assert _regole("ok.exe", pe({"kernel32.dll": ["GetTickCount"]}, firmato=True)) == {}
    solo_cfg = analizza("x.exe", pe({"kernel32.dll": ["Sleep"]}, cfg=False, firmato=True))
    assert [(f.rule_id, f.severity) for f in solo_cfg] == [("binario-protezioni", Severity.INFO)]


def test_elf_protections_and_injection():
    debole = elf(["ptrace", "process_vm_writev", "puts"], pie=False, nx=False, relro=False)
    b = leggi(debole)
    assert (b.formato, b.tipo) == ("elf", "eseguibile")
    assert b.protezioni == {"NX": False, "RELRO": False, "RELRO completo": False, "PIE": False}
    assert _regole("tool", debole) == {"binario-protezioni": Severity.MEDIUM, "binario-iniezione": Severity.MEDIUM}
    forte = elf(["puts"])
    assert leggi(forte).protezioni == {"NX": True, "RELRO": True, "RELRO completo": True, "PIE": True}
    assert _regole("tool", forte) == {}


def test_broken_files_never_raise():
    vero = open(sys.executable, "rb").read()
    for rotto in (b"MZ", b"MZ" + b"\xff" * 100, vero[:1000], b"\x7fELF\x02\x01" + b"\0" * 10, b"testo"):
        assert analizza("x.exe", rotto) == [] or all(f.rule_id for f in analizza("x.exe", rotto))
    b = leggi(vero)  # Windows, Linux o macOS: il programma di Python di questo computer
    assert b.formato in ("pe", "elf", "macho") and b.bit == 64 and not b.errore and b.importazioni
    ignoto = leggi(b"testo")
    assert ignoto.formato == "" and "non riconosciuto" in ignoto.errore


@pytest.mark.skipif(not shutil.which("git"), reason="serve git")
def test_binary_saved_in_git_with_source_next_to_it(tmp_path):
    from tcv.config import Config
    from tcv.context import build_context
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "Cargo.toml").write_text("[package]\nname = 'x'\n", encoding="utf-8")
    (tmp_path / "app" / "x.exe").write_bytes(pe({"kernel32.dll": ["Sleep"]}, firmato=True))
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True)
    findings, detail = Binari().scan(None, build_context(tmp_path), Config(), tmp_path)
    assert detail == "1 programma compilato letto"
    assert [(f.rule_id, f.path) for f in findings] == [("binario-nel-repository", "app/x.exe")]
    assert "Cargo.toml" in findings[0].message


CAPA_JSON = {"meta": {"version": "10.0.0"}, "rules": {
    "inject shellcode using CreateRemoteThread": {"meta": {"namespace": "host-interaction/process/inject",
                                                            "attack": [{"id": "T1055"}]}},
    "write process memory": {"meta": {"namespace": "host-interaction/process/inject"}},
    "log keystrokes via polling": {"meta": {"namespace": "collection/keylog", "attack": [{"id": "T1056.001"}]}},
    "check for debugger via API": {"meta": {"namespace": "anti-analysis/anti-debugging/debugger-detection"}},
    "reference analysis tools strings": {"meta": {"namespace": "anti-analysis"}},
    "parse PE header": {"meta": {"namespace": "load-code/pe"}},
    "contain loop": {"meta": {"lib": True}},
}}


def test_parse_capa_keeps_security_capabilities():
    import json as _json
    from tcv.tools.capa import parse_capa
    out = {f.rule_id: f for f in parse_capa(_json.dumps(CAPA_JSON), "bin/x.dll")}
    assert set(out) == {"capa-iniezione", "capa-tasti", "capa-anti-debug"}
    assert out["capa-iniezione"].severity is Severity.MEDIUM and "T1055" in out["capa-iniezione"].message
    assert "write process memory" in out["capa-iniezione"].message and out["capa-iniezione"].path == "bin/x.dll"
    assert out["capa-anti-debug"].severity is Severity.INFO


def test_capa_skips_large_files_and_says_so(tmp_path, monkeypatch):
    from tcv.config import Config
    from tcv.context import build_context
    from tcv.runner import ProcResult
    from tcv.tools import capa
    (tmp_path / "piccolo.dll").write_bytes(pe({"kernel32.dll": ["Sleep"]}, dll=True))
    (tmp_path / "grande.exe").write_bytes(pe({"kernel32.dll": ["Sleep"]}) + b"\0" * (2 * 1024 * 1024))
    (tmp_path / "finto.dll").write_bytes(b"non e' un programma")
    lanciati = []

    def finto_run(cmd, **kw):
        if "--version" not in cmd:
            lanciati.append(cmd[-1])
        import json as _json
        return ProcResult(0, _json.dumps(CAPA_JSON), "", False)
    monkeypatch.setattr(capa, "run", finto_run)
    findings, detail = capa.Capa().scan("capa", build_context(tmp_path), Config(capa_max_mb=1), tmp_path)
    assert [p.replace("\\", "/").rsplit("/", 1)[-1] for p in lanciati] == ["piccolo.dll"]
    assert detail.startswith("1 programmi letti; saltati (oltre [capa].max_mb = 1") and "grande.exe (2 MB)" in detail
    assert {f.rule_id for f in findings} == {"capa-iniezione", "capa-tasti", "capa-anti-debug"}
