"""Gruppo 8b: segreti verificati, immagini Docker, kube-linter, archivi, Mach-O, APK/IPA, DAST e fuzzing.

Niente si scarica, niente contatta servizi e niente esegue codice: trufflehog, trivy, docker, ZAP e atheris
sono finti (si controlla il comando che verrebbe lanciato e si da' l'uscita che darebbero).
"""

import io
import json
import plistlib
import re
import struct
import tarfile
import zipfile
from pathlib import Path

import pytest

from tcv.context import build_context
from tcv.models import Category, Severity, ToolState
from tcv.runner import ProcResult

FAKE_TOKEN = "ghp_" + "R8x2Kq9LmZ4vT7nB3cW5yH1jF6dS0aPeXu2Q"  # tcv: ignore[B105] valore finto per il collaudo


# ------------------------------------------------------------------ Mach-O
def _pad8(b: bytes) -> bytes:
    return b + b"\0" * (-len(b) % 8)


def _firma(certificato: bool) -> bytes:
    cd = struct.pack(">II", 0xFADE0C02, 16) + b"\0" * 8
    blobs = [(0, cd)] + ([(0x10000, struct.pack(">II", 0xFADE0B01, 40) + b"\x30" * 32)] if certificato else [])
    testa = 12 + 8 * len(blobs)
    indice, corpo, off = b"", b"", testa
    for tipo, blob in blobs:
        indice += struct.pack(">II", tipo, off)
        corpo += blob
        off += len(blob)
    return struct.pack(">III", 0xFADE0CC0, testa + len(corpo), len(blobs)) + indice + corpo


def macho(*, tipo=2, pie=True, stack_x=False, firma="certificato", librerie=(), rpath=(), simboli=(),
          cpu=0x0100000C, extra=b"") -> bytes:
    """Un Mach-O a 64 bit (little endian) costruito a mano: una sezione di codice, librerie, rpath, simboli
    importati (dalla prima libreria) e la firma (None, "adhoc" o "certificato")."""
    codice = b"\x90" * 64 + extra
    nomi = _pad8(b"\0" + b"".join(b"_" + s.encode() + b"\0" for s in simboli))
    blob = _firma(firma == "certificato") if firma else b""

    def comandi(off_sez, off_sym, off_str, off_firma):
        out = [struct.pack("<II16sQQQQIIII", 0x19, 72 + 80, b"__TEXT", 0, 0x1000, 0, 0, 5, 5, 1, 0)
               + struct.pack("<16s16sQQIIIIIIII", b"__text", b"__TEXT", 0, len(codice), off_sez, 0, 0, 0,
                             0x80000400, 0, 0, 0)]
        for lib in librerie:
            c = _pad8(struct.pack("<IIIIII", 0xC, 0, 24, 2, 0x10000, 0x10000) + lib.encode() + b"\0")
            out.append(c[:4] + struct.pack("<I", len(c)) + c[8:])
        for r in rpath:
            c = _pad8(struct.pack("<III", 0x8000001C, 0, 12) + r.encode() + b"\0")
            out.append(c[:4] + struct.pack("<I", len(c)) + c[8:])
        if simboli:
            out.append(struct.pack("<IIIIII", 0x2, 24, off_sym, len(simboli), off_str, len(nomi)))
        if blob:
            out.append(struct.pack("<IIII", 0x1D, 16, off_firma, len(blob)))
        return b"".join(out), len(out)

    cmds, _ = comandi(0, 0, 0, 0)
    off_sez = 32 + len(cmds)
    off_sym = off_sez + len(codice)
    simb, pos = b"", 1
    for s in simboli:
        simb += struct.pack("<IBBHQ", pos, 0x01, 0, 1 << 8, 0)
        pos += len(s) + 2
    off_str = off_sym + len(simb)
    off_firma = off_str + len(nomi)
    cmds, n = comandi(off_sez, off_sym, off_str, off_firma)
    flags = (0x200000 if pie else 0) | (0x20000 if stack_x else 0)
    testa = struct.pack("<IiiIIIII", 0xFEEDFACF, cpu, 0, tipo, n, len(cmds), flags, 0)
    return testa + cmds + codice + simb + nomi + blob


def fat(*fette: bytes) -> bytes:
    off = 0x1000
    testa, corpo = struct.pack(">II", 0xCAFEBABE, len(fette)), b""
    for f in fette:
        cpu = struct.unpack_from("<i", f, 4)[0]
        testa += struct.pack(">iiIII", cpu, 0, off + len(corpo), len(f), 12)
        corpo += f + b"\0" * (-len(f) % 0x1000)
    return testa + b"\0" * (off - len(testa)) + corpo


def _regole(findings):
    return {f.rule_id: f.severity for f in findings}


def test_macho_firmato_e_protetto_non_da_niente():
    from tcv.binari import leggi
    from tcv.tools.binari import analizza
    dati = macho(librerie=["/usr/lib/libSystem.B.dylib"], rpath=["@executable_path/../Frameworks"],
                 simboli=["printf", "malloc"])
    b = leggi(dati)
    assert (b.formato, b.bit, b.tipo, b.architetture) == ("macho", 64, "eseguibile", ["arm64"])
    assert b.protezioni == {"NX": True, "PIE": True} and b.firmato and not b.firma_adhoc
    assert b.librerie == ["/usr/lib/libSystem.B.dylib"] and b.rpath == ["@executable_path/../Frameworks"]
    assert b.importazioni == {"/usr/lib/libSystem.B.dylib": ["printf", "malloc"]}
    assert analizza("App", dati) == []


def test_macho_debole_rpath_scrivibile_e_iniezione():
    from tcv.tools.binari import analizza
    dati = macho(pie=False, stack_x=True, firma=None, rpath=["/tmp/lib", "@loader_path"],  # tcv: ignore[B108] il percorso che la regola deve trovare
                 librerie=["/usr/lib/libSystem.B.dylib"],
                 simboli=["task_for_pid", "mach_vm_write", "thread_create_running"])
    trovati = analizza("bin/strumento", dati)
    assert _regole(trovati) == {"binario-protezioni": Severity.MEDIUM, "binario-non-firmato": Severity.LOW,
                                "binario-percorso-scrivibile": Severity.MEDIUM, "binario-iniezione": Severity.MEDIUM}
    prot = next(f for f in trovati if f.rule_id == "binario-protezioni")
    assert "NX" in prot.message and "PIE" in prot.message and "Mach-O a 64 bit" in prot.message
    rp = next(f for f in trovati if f.rule_id == "binario-percorso-scrivibile")
    assert "/tmp/lib" in rp.message and "@loader_path" not in rp.message  # tcv: ignore[B108] testo atteso


def test_macho_adhoc_homebrew_e_libreria():
    from tcv.tools.binari import analizza
    adhoc = analizza("App", macho(firma="adhoc", librerie=["/opt/homebrew/lib/libssl.3.dylib"]))
    assert _regole(adhoc) == {"binario-non-firmato": Severity.INFO, "binario-percorso-scrivibile": Severity.LOW}
    # una libreria non ha bisogno di PIE e non conta la firma; un percorso relativo e' grave
    lib = analizza("libx.dylib", macho(tipo=6, pie=False, firma=None, librerie=["libz.dylib"]))
    assert _regole(lib) == {"binario-percorso-scrivibile": Severity.MEDIUM}


def test_firma_adhoc_riconosciuta_anche_con_cms_vuoto_o_segno_adhoc():
    from tcv.binari import _firma_con_certificato
    assert _firma_con_certificato(b"\0" * 4 + _firma(True), 4) is True
    assert _firma_con_certificato(b"\0" * 4 + _firma(False), 4) is False
    segnata = bytearray(_firma(True))
    cd = segnata.index(b"\xfa\xde\x0c\x02")
    segnata[cd + 15] = 0x2  # CodeDirectory con il segno ad-hoc: niente certificato anche se c'e' un CMS
    assert _firma_con_certificato(b"\0" * 4 + bytes(segnata), 4) is False


def test_macho_fat_e_classe_java():
    from tcv.binari import formato, leggi
    dati = fat(macho(cpu=0x01000007), macho(cpu=0x0100000C, pie=False))
    b = leggi(dati)
    assert b.formato == "macho" and b.architetture == ["x86_64", "arm64"]
    assert b.protezioni["PIE"] is False and b.firmato  # spenta in una fetta = spenta
    classe = b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\0" * 64  # classe Java 8: stesso inizio, versione 52
    assert formato(classe) == "" and leggi(classe).formato == ""


def test_macho_rovinati_mai_eccezioni():
    from tcv.binari import leggi
    buono = macho(librerie=["/usr/lib/libSystem.B.dylib"], simboli=["x"])
    for rotto in (buono[:40], buono[:200], b"\xcf\xfa\xed\xfe" + b"\xff" * 60,
                  b"\xca\xfe\xba\xbe\x00\x00\x00\x02" + b"\xff" * 40):
        b = leggi(rotto)
        assert isinstance(b.errore, str)


def test_binari_legge_i_file_senza_estensione(tmp_path):
    from tcv.config import Config
    from tcv.tools.binari import Binari
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "strumento").write_bytes(macho(firma=None))
    (tmp_path / "LICENSE").write_text("MIT\n", encoding="utf-8")
    trovati, dettaglio = Binari().scan(None, build_context(tmp_path), Config(), tmp_path)
    assert [(f.rule_id, f.path) for f in trovati] == [("binario-non-firmato", "bin/strumento")]
    assert dettaglio == "1 programmi compilati letti"


# --------------------------------------------------------------- archivi
def _zip(voci: dict, collegamenti: dict | None = None) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for nome, dati in voci.items():
            z.writestr(nome, dati)
        for nome, dest in (collegamenti or {}).items():
            info = zipfile.ZipInfo(nome)
            info.external_attr = (0o120777 << 16)
            z.writestr(info, dest)
    return b.getvalue()


def _tar(voci: dict, collegamenti: dict | None = None, modo="w:gz") -> bytes:
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode=modo) as t:
        for nome, dati in voci.items():
            info = tarfile.TarInfo(nome)
            info.size = len(dati)
            t.addfile(info, io.BytesIO(dati))
        for nome, dest in (collegamenti or {}).items():
            info = tarfile.TarInfo(nome)
            info.type, info.linkname = tarfile.SYMTYPE, dest
            t.addfile(info)
    return b.getvalue()


def test_zip_con_percorsi_fuori_programmi_e_segreti():
    from tests.test_binari import pe
    from tcv.tools.archivi import analizza
    dati = _zip({"ok/a.txt": "ciao", "../../evil.sh": "x", "/etc/cron.d/x": "y",
                 "bin/tool.exe": pe({"kernel32.dll": ["ExitProcess"]}),
                 "conf/app.yml": f"github_token: {FAKE_TOKEN}\n", "deploy/.env": "A=1\n",
                 "interno.zip": _zip({"x/../../../fuori.txt": "z"})},
                {"link": "/etc/passwd"})
    trovati, stato = analizza("dist/pacchetto.zip", dati)
    assert not stato.errore and not stato.limite
    regole = _regole(trovati)
    assert regole == {"archivio-percorso-fuori": Severity.HIGH, "archivio-programma": Severity.LOW,
                      "archivio-segreto": Severity.HIGH, "archivio-file-sensibile": Severity.HIGH}
    fuori = next(f for f in trovati if f.rule_id == "archivio-percorso-fuori")
    assert fuori.message.startswith("4 voci") and "interno.zip!x/../../../fuori.txt" in fuori.message  # anche nell'annidato
    assert "e altri 1" in fuori.message  # il quarto e' il collegamento verso /etc/passwd
    segreto = next(f for f in trovati if f.rule_id == "archivio-segreto")
    assert FAKE_TOKEN not in segreto.message and "conf/app.yml" in segreto.message and "riga 1" in segreto.message
    assert all(f.path == "dist/pacchetto.zip" for f in trovati)


def test_tar_gz_con_collegamento_che_esce_e_jar_pulito():
    from tcv.tools.archivi import analizza
    trovati, _ = analizza("rel.tar.gz", _tar({"a/b.txt": b"x"}, {"a/su": "../../../etc", "a/ok": "../b.txt"}))
    assert [(f.rule_id, "a/su -> ../../../etc" in f.message) for f in trovati] == [("archivio-percorso-fuori", True)]
    pulito, _ = analizza("lib.jar", _zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n",
                                          "com/x/A.class": b"\xca\xfe\xba\xbe\x00\x00\x00\x34\x00\x00"}))
    assert pulito == []


def test_archivio_rovinato_e_limiti(monkeypatch):
    from tcv import archivi
    from tcv.tools.archivi import analizza
    trovati, stato = analizza("rotto.zip", b"PK\x03\x04" + b"\0" * 50)
    assert trovati == [] and "non leggibile" in stato.errore
    monkeypatch.setattr(archivi, "MAX_VOCI", 3)
    _, stato = analizza("tanti.zip", _zip({f"f{i}.txt": "x" for i in range(10)}))
    assert stato.limite == "oltre 3 voci"
    monkeypatch.setattr(archivi, "MAX_VOCE", 10)  # una voce lunga si legge solo in parte, mai tutta in memoria
    voci = list(archivi.voci(_zip({"grande.txt": "x" * 1000}), "g.zip"))
    assert voci[0].troncata and len(voci[0].dati) == 10


def test_strumento_archivi_nel_progetto(tmp_path):
    from tcv.config import Config
    from tcv.tools.archivi import Archivi
    ctx = build_context(tmp_path)
    assert Archivi().applicable(ctx)[0] is False
    (tmp_path / "vecchio.zip").write_bytes(_zip({"../x": "y"}))
    (tmp_path / "rotto.tgz").write_bytes(b"non e' un tar")
    ctx = build_context(tmp_path)
    assert Archivi().applicable(ctx)[0] is True
    trovati, dettaglio = Archivi().scan(None, ctx, Config(), tmp_path)
    assert [f.rule_id for f in trovati] == ["archivio-percorso-fuori"]
    assert dettaglio.startswith("2 archivi letti in memoria") and "non leggibili: rotto.tgz" in dettaglio


def test_archivi_troppi_prima_quelli_in_git(tmp_path, monkeypatch):
    from tcv.config import Config
    from tcv.tools import archivi as strumento
    for i in range(4):
        (tmp_path / f"a{i}.zip").write_bytes(_zip({"x.txt": "y"}))
    (tmp_path / "z.zip").write_bytes(_zip({"../fuori": "y"}))
    monkeypatch.setattr(strumento, "MAX_ARCHIVI", 2)
    monkeypatch.setattr("tcv.tools.secrets._in_git", lambda ctx: ["z.zip"])
    trovati, dettaglio = strumento.Archivi().scan(None, build_context(tmp_path), Config(), tmp_path)
    assert [f.path for f in trovati] == ["z.zip"]
    assert dettaglio == "2 archivi letti in memoria; altri 3 non letti (oltre i primi 2, prima quelli salvati in git)"


# -------------------------------------------------------------- APK (AXML)
_RES = {"name": 0x01010003, "exported": 0x01010010, "debuggable": 0x0101000F, "allowBackup": 0x01010280,
        "usesCleartextTraffic": 0x010104EC, "permission": 0x01010006, "targetSdkVersion": 0x01010270}


def axml(eventi: list) -> bytes:
    """Un AndroidManifest.xml binario: eventi ("+", tag, {attr: valore}) e ("-", tag)."""
    attributi = sorted({a for e in eventi if e[0] == "+" for a in e[2]}, key=lambda a: (a not in _RES, a))
    con_id = [a for a in attributi if a in _RES]
    testi: list[str] = list(attributi)

    def i(t):
        if t not in testi:
            testi.append(t)
        return testi.index(t)
    for e in eventi:
        i(e[1])
        for v in (e[2].values() if e[0] == "+" else []):
            if isinstance(v, str):
                i(v)
    corpo_testi = b""
    offset = []
    for t in testi:
        offset.append(len(corpo_testi))
        corpo_testi += struct.pack("<H", len(t)) + t.encode("utf-16-le") + b"\0\0"
    corpo_testi += b"\0" * (-len(corpo_testi) % 4)
    inizio = 28 + 4 * len(testi)
    pool = struct.pack("<HHIIIIII", 1, 28, inizio + len(corpo_testi), len(testi), 0, 0, inizio, 0)
    pool += b"".join(struct.pack("<I", o) for o in offset) + corpo_testi
    mappa = struct.pack("<HHI", 0x180, 8, 8 + 4 * len(con_id)) + b"".join(struct.pack("<I", _RES[a]) for a in con_id)
    nodi = b""
    for e in eventi:
        if e[0] == "+":
            attr = b""
            for nome, v in e[2].items():
                if isinstance(v, bool):
                    tipo, dato, grezzo = 0x12, 0xFFFFFFFF if v else 0, 0xFFFFFFFF
                elif isinstance(v, int):
                    tipo, dato, grezzo = 0x10, v, 0xFFFFFFFF
                else:
                    tipo, dato, grezzo = 0x03, i(v), i(v)
                attr += struct.pack("<IIIHBBI", 0xFFFFFFFF, i(nome), grezzo, 8, 0, tipo, dato)
            nodi += struct.pack("<HHIII", 0x102, 16, 36 + len(attr), 1, 0xFFFFFFFF)
            nodi += struct.pack("<IIHHHHHH", 0xFFFFFFFF, i(e[1]), 20, 20, len(e[2]), 0, 0, 0) + attr
        else:
            nodi += struct.pack("<HHIIIII", 0x103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, i(e[1]))
    corpo = pool + mappa + nodi
    return struct.pack("<HHI", 3, 8, 8 + len(corpo)) + corpo


def _manifest(app: dict, componenti: list, target=30) -> bytes:
    ev = [("+", "manifest", {"package": "it.prova.app"}), ("+", "uses-sdk", {"targetSdkVersion": target}),
          ("-", "uses-sdk"), ("+", "application", app)]
    ev += componenti
    return axml(ev + [("-", "application"), ("-", "manifest")])


def _filtro(*azioni, categorie=()):
    out: list[tuple] = [("+", "intent-filter", {})]
    for a in azioni:
        out += [("+", "action", {"name": a}), ("-", "action")]
    for c in categorie:
        out += [("+", "category", {"name": c}), ("-", "category")]
    return out + [("-", "intent-filter")]


def test_apk_manifest_debuggable_backup_cleartext_esportati():
    from tests.test_binari import elf
    from tcv.tools.archivi import analizza
    componenti = (
        [("+", "activity", {"name": ".Principale"})]
        + _filtro("android.intent.action.MAIN", categorie=["android.intent.category.LAUNCHER"]) + [("-", "activity")]
        + [("+", "activity", {"name": ".Condividi"})] + _filtro("android.intent.action.SEND") + [("-", "activity")]
        + [("+", "receiver", {"name": ".Avvio", "exported": True}), ("-", "receiver")]
        + [("+", "service", {"name": ".Protetto", "exported": True, "permission": "it.prova.PERMESSO"}),
           ("-", "service")]
        + [("+", "provider", {"name": ".Dati", "exported": False}), ("-", "provider")])
    manifest = _manifest({"debuggable": True, "allowBackup": True, "usesCleartextTraffic": True}, componenti)
    apk = _zip({"AndroidManifest.xml": manifest, "classes.dex": b"dex\n035\0",
                "lib/arm64-v8a/libnativo.so": elf([], relro=False, bind_now=False),
                "lib/x86/libnativo.so": elf([], relro=False, bind_now=False)})
    trovati, _ = analizza("app/release/app.apk", apk)
    regole = _regole(trovati)
    assert regole == {"apk-debuggable": Severity.HIGH, "apk-backup": Severity.LOW, "apk-cleartext": Severity.MEDIUM,
                      "apk-componente-esportato": Severity.MEDIUM, "binario-protezioni": Severity.LOW}
    esposti = next(f for f in trovati if f.rule_id == "apk-componente-esportato")
    assert esposti.message.startswith("2 componenti") and ".Condividi" in esposti.message
    assert ".Avvio" in esposti.message and ".Principale" not in esposti.message and ".Protetto" not in esposti.message
    nativi = [f for f in trovati if f.rule_id == "binario-protezioni"]
    assert len(nativi) == 1 and "lib/arm64-v8a/libnativo.so" in nativi[0].message  # un solo processore


def test_apk_pulito_e_vecchio_target():
    from tcv.axml import leggi
    from tcv.tools.archivi import controlla_manifest
    pulito = _manifest({"allowBackup": False, "usesCleartextTraffic": False}, [])
    assert controlla_manifest("a.apk", leggi(pulito)) == []
    vecchio = _manifest({}, [("+", "activity", {"name": ".X"})] + _filtro("x.y.Z") + [("-", "activity")], target=26)
    assert _regole(controlla_manifest("a.apk", leggi(vecchio))) == {
        "apk-backup": Severity.INFO, "apk-cleartext": Severity.LOW, "apk-componente-esportato": Severity.MEDIUM}


def test_axml_rovinato():
    from tcv.axml import ErroreAxml, leggi
    from tcv.tools.archivi import analizza
    buono = _manifest({}, [])
    for rotto in (b"", b"\x03\x00\x08\x00", buono[:60], b"\x03\x00\x08\x00" + b"\xff" * 100):
        with pytest.raises(ErroreAxml):
            leggi(rotto)
    trovati, _ = analizza("x.apk", _zip({"AndroidManifest.xml": buono[:60]}))
    assert [f.rule_id for f in trovati] == ["apk-manifest-illeggibile"]


# ----------------------------------------------------------------------- IPA
def test_ipa_ats_spento_eccezioni_e_programma():
    from tcv.tools.archivi import analizza
    info = {"CFBundleExecutable": "Prova", "NSAppTransportSecurity": {
        "NSAllowsArbitraryLoads": True,
        "NSExceptionDomains": {"vecchio.example.com": {"NSExceptionAllowsInsecureHTTPLoads": True},
                               "sicuro.example.com": {"NSIncludesSubdomains": True}}}}
    ipa = _zip({"Payload/Prova.app/Info.plist": plistlib.dumps(info, fmt=plistlib.FMT_BINARY),
                "Payload/Prova.app/Prova": macho(stack_x=True),
                "Payload/Prova.app/Frameworks/Lib.framework/Lib": macho(tipo=6, firma=None)})
    trovati, _ = analizza("build/Prova.ipa", ipa)
    assert _regole(trovati) == {"ipa-ats-spento": Severity.MEDIUM, "ipa-ats-eccezione": Severity.LOW,
                                "binario-protezioni": Severity.MEDIUM}
    assert "vecchio.example.com" in next(f for f in trovati if f.rule_id == "ipa-ats-eccezione").message
    assert "Payload/Prova.app/Prova" in next(f for f in trovati if f.rule_id == "binario-protezioni").message
    xml = _zip({"Payload/P.app/Info.plist": plistlib.dumps({"NSAppTransportSecurity": {}})})
    assert analizza("P.ipa", xml)[0] == []
    rotto = _zip({"Payload/P.app/Info.plist": b"bplist00\xff\xff"})
    assert [f.rule_id for f in analizza("P.ipa", rotto)[0]] == ["ipa-plist-illeggibile"]


# --------------------------------------------------------------- trufflehog
def _riga_th(verificato: bool, **fonte) -> str:
    return json.dumps({"SourceMetadata": {"Data": fonte}, "DetectorName": "Github", "Verified": verificato,
                       "Raw": FAKE_TOKEN, "RawV2": FAKE_TOKEN, "Redacted": FAKE_TOKEN[:8],
                       "ExtraData": {"rotation_guide": "https://howtorotate.com/docs/tutorials/github/"}})


def test_trufflehog_parse_solo_verificati_e_mai_il_valore(tmp_path):
    from tcv.tools.trufflehog import parse
    ctx = build_context(tmp_path)
    testo = "\n".join([
        _riga_th(True, Filesystem={"file": "conf\\app.py", "line": 3}),
        _riga_th(True, Filesystem={"file": "conf\\app.py", "line": 3}),        # stesso segreto: una volta
        _riga_th(False, Filesystem={"file": "altro.py", "line": 1}),           # non verificato: fuori
        _riga_th(True, Git={"file": "vecchio.env", "line": 2, "commit": "65543222d968cdbc"}),
        '{"level":"info-0","msg":"finished scanning"}', "non json"])
    trovati = parse(testo, ctx)
    assert [(f.path, f.line, f.severity, f.category) for f in trovati] == [
        ("conf/app.py", 3, Severity.CRITICAL, Category.SECRET), ("vecchio.env", 2, Severity.CRITICAL, Category.SECRET)]
    assert all("funziona ancora" in f.message and "va revocato subito" in f.message for f in trovati)
    assert "commit 65543222" in trovati[1].message and "howtorotate.com" in trovati[0].message
    assert not any(FAKE_TOKEN[:8] in json.dumps(f.to_dict()) for f in trovati)


def _cfg(tmp_path, testo=""):
    from tcv.config import load_config
    (tmp_path / ".tcv.toml").write_text(testo, encoding="utf-8")
    return load_config(tmp_path)


def test_trufflehog_spento_di_default_e_mai_non_fidato(tmp_path, monkeypatch):
    from tcv import config
    from tcv.tools.trufflehog import Trufflehog
    lanciati: list[list[str]] = []

    def finto(cmd, **kw):
        lanciati.append(cmd)
        return ProcResult(0, "", "")
    monkeypatch.setattr("tcv.tools.trufflehog.run", finto)
    monkeypatch.setattr(Trufflehog, "executable", lambda self: "trufflehog")
    ctx = build_context(tmp_path)
    r = Trufflehog().execute(ctx, _cfg(tmp_path), tmp_path)
    assert r.state is ToolState.SKIPPED and "--verifica-segreti" in r.detail and not lanciati
    acceso = _cfg(tmp_path, "[trufflehog]\nenabled = true\n")
    assert acceso.trufflehog_enabled
    non_fidato = config.load_config(tmp_path, untrusted=True)  # dalla 0.9.6 il .tcv.toml del progetto non si usa
    assert not non_fidato.trufflehog_enabled and "non usato" in non_fidato.warnings[0]
    da_base = config.load_config(tmp_path, untrusted=True, base=str(tmp_path / ".tcv.toml"))
    assert not da_base.trufflehog_enabled and any("[trufflehog].enabled" in w for w in da_base.warnings)
    r = Trufflehog().execute(ctx, non_fidato, tmp_path)
    assert r.state is ToolState.SKIPPED and not lanciati
    non_fidato.trufflehog_enabled = True  # anche se qualcuno lo riaccende: mai per un progetto non fidato
    assert Trufflehog().execute(ctx, non_fidato, tmp_path).state is ToolState.SKIPPED and not lanciati


def test_trufflehog_acceso_lancia_file_e_storia(tmp_path, monkeypatch):
    from tcv.tools.trufflehog import Trufflehog
    (tmp_path / ".git").mkdir()
    lanciati = []

    def finto(cmd, **kw):
        lanciati.append(cmd)
        if "--version" in cmd:
            return ProcResult(0, "", "trufflehog 3.101.0")
        uscita = _riga_th(True, Git={"file": "a.py", "line": 1, "commit": "abc"}) if cmd[1] == "git" else ""
        return ProcResult(0, uscita, '{"level":"info-0","msg":"running source"}')
    monkeypatch.setattr("tcv.tools.trufflehog.run", finto)
    monkeypatch.setattr("tcv.tools.base.run", finto)
    monkeypatch.setattr(Trufflehog, "executable", lambda self: "trufflehog")
    cfg = _cfg(tmp_path, "[trufflehog]\nenabled = true\n[scan]\nexclude = [\"vendor/\"]\n")
    r = Trufflehog().execute(build_context(tmp_path), cfg, tmp_path)
    assert r.state is ToolState.OK and [f.rule_id for f in r.findings] == ["segreto-attivo-github"]
    fs, git = [c for c in lanciati if "--version" not in c]
    assert fs[1:3] == ["filesystem", "."] and "--results=verified" in fs and "--no-update" in fs
    assert git[1] == "git" and git[2].startswith("file:")
    escludi = Path(next(a for a in fs if a.startswith("--exclude-paths=")).split("=", 1)[1]).read_text(encoding="utf-8")
    assert r"(^|[\\/])\.git[\\/]" in escludi and "vendor" in escludi


def test_engine_verifica_segreti_rifiutata_se_non_fidato(tmp_path):
    from tcv.engine import scan
    (tmp_path / "a.txt").write_text("x\n", encoding="utf-8")
    r = scan(tmp_path, only=["trufflehog"], verifica_segreti=True, untrusted=True)
    assert any("verifica dei segreti non fatta" in w for w in r.warnings)
    assert r.runs[0].state is ToolState.SKIPPED


# ---------------------------------------------------------- trivy immagini
def test_trivy_immagini_senza_docker_lo_dice_e_va_avanti(tmp_path, monkeypatch):
    from tcv.tools.trivy import TrivyImmagini
    monkeypatch.setattr("tcv.tools.trivy.which", lambda *n: None)
    ctx = build_context(tmp_path)
    assert TrivyImmagini().execute(ctx, _cfg(tmp_path), tmp_path).detail.startswith("nessuna immagine indicata")
    cfg = _cfg(tmp_path, '[trivy]\nimmagini = ["mia-app:latest"]\n')
    r = TrivyImmagini().execute(ctx, cfg, tmp_path)
    assert r.state is ToolState.SKIPPED and r.detail.startswith("Docker non c'e' su questo computer")
    assert "mia-app:latest" in r.detail


def test_trivy_immagini_con_docker_finto(tmp_path, monkeypatch):
    from tcv.tools.trivy import TrivyImmagini
    lanciati = []

    def finto(cmd, **kw):
        lanciati.append(cmd)
        if cmd[1] == "info":
            return ProcResult(0, "27.0.1\n", "")
        if cmd[1] == "image":
            if cmd[-1] == "manca:1":
                return ProcResult(1, "", "unable to find the specified image")
            out = Path(cmd[cmd.index("--output") + 1])
            out.write_text(json.dumps({"Results": [{"Target": "mia-app:latest (debian 12.5)", "Vulnerabilities": [
                {"VulnerabilityID": "CVE-2024-0001", "PkgName": "openssl", "InstalledVersion": "3.0.11",
                 "FixedVersion": "3.0.13", "Severity": "HIGH", "Title": "difetto"}]}]}), encoding="utf-8")
            return ProcResult(0, "", "")
        return ProcResult(0, "Version: 0.58.0", "")
    monkeypatch.setattr("tcv.tools.trivy.which", lambda *n: "docker")
    monkeypatch.setattr("tcv.tools.base.which", lambda *n: "docker")  # needs = ("docker",)
    monkeypatch.setattr("tcv.tools.trivy.run", finto)
    monkeypatch.setattr("tcv.tools.base.run", finto)
    monkeypatch.setattr(TrivyImmagini, "executable", lambda self: "trivy")
    cfg = _cfg(tmp_path, '[trivy]\nimmagini = ["mia-app:latest", "manca:1"]\n')
    r = TrivyImmagini().execute(build_context(tmp_path), cfg, tmp_path)
    assert r.state is ToolState.OK and "1 immagini analizzate" in r.detail and "manca:1" in r.detail
    (f,) = r.findings
    assert (f.tool, f.path, f.category, f.package, f.fixed_in) == ("trivy-immagini", None, Category.DEPENDENCY,
                                                                  "openssl", "3.0.13")
    assert f.message.startswith("immagine mia-app:latest (mia-app:latest (debian 12.5)): openssl 3.0.11")
    immagine = next(c for c in lanciati if c[1] == "image")
    assert immagine[2:4] == ["--image-src", "docker"]


def test_immagini_nomi_controllati_e_non_fidato(tmp_path):
    from tcv.config import load_config
    with pytest.raises(ValueError, match="non e' il nome di un'immagine"):
        _cfg(tmp_path, '[trivy]\nimmagini = ["--config=x"]\n')
    (tmp_path / ".tcv.toml").write_text('[trivy]\nimmagini = ["a:1"]\n', encoding="utf-8")
    assert load_config(tmp_path).trivy_immagini == ["a:1"]
    assert load_config(tmp_path, untrusted=True).trivy_immagini == []


# -------------------------------------------------------------- kube-linter
DEPLOY = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      containers:
        - name: web
          image: nginx:latest
"""


def _progetto_k8s(tmp_path):
    (tmp_path / "deploy").mkdir()
    (tmp_path / "deploy" / "app.yaml").write_text(DEPLOY, encoding="utf-8")
    (tmp_path / "chart" / "templates").mkdir(parents=True)
    (tmp_path / "chart" / "Chart.yaml").write_text("apiVersion: v2\nname: prova\nversion: 0.1.0\n", encoding="utf-8")
    (tmp_path / "chart" / "templates" / "dep.yaml").write_text("kind: Deployment\n", encoding="utf-8")
    return build_context(tmp_path)


def _report_kube(tmp_path):
    def voce(check, file, msg, nome):
        return {"Diagnostic": {"Message": msg}, "Check": check, "Remediation": "Rimedio.",
                "Object": {"Metadata": {"FilePath": str(file)},
                           "K8sObject": {"Name": nome, "GroupVersionKind": {"Kind": "Deployment"}}}}
    return json.dumps({"Reports": [
        voce("privileged-container", tmp_path / "deploy" / "app.yaml", 'container "web" is privileged', "web"),
        voce("host-network", tmp_path / "chart" / "prova" / "templates" / "dep.yaml", "shares host network", "r"),
        voce("unset-cpu-requirements", tmp_path / "deploy" / "app.yaml", "cpu request 0", "web"),
        voce("dangling-service", tmp_path / "deploy" / "app.yaml", "no deployments", "web")],
        "Summary": {"ChecksStatus": "Failed"}})


def test_kube_linter_parse_e_percorso_del_chart(tmp_path):
    from tcv.tools.kubelinter import parse
    trovati = parse(_report_kube(tmp_path), _progetto_k8s(tmp_path))
    assert [(f.rule_id, f.path, f.severity, f.category) for f in trovati] == [
        ("privileged-container", "deploy/app.yaml", Severity.HIGH, Category.SECURITY),
        ("host-network", "chart/templates/dep.yaml", Severity.HIGH, Category.SECURITY),
        ("unset-cpu-requirements", "deploy/app.yaml", Severity.LOW, Category.QUALITY),
        ("dangling-service", "deploy/app.yaml", Severity.LOW, Category.BUG)]
    assert trovati[0].message == 'Deployment web: container "web" is privileged - Rimedio.'


def test_kube_linter_parte_solo_con_kubernetes(tmp_path, monkeypatch):
    from tcv.config import Config
    from tcv.tools.kubelinter import KubeLinter
    (tmp_path / "x.yaml").write_text("chiave: valore\n", encoding="utf-8")
    assert KubeLinter().applicable(build_context(tmp_path)) == (False, "nessun manifest Kubernetes ne' chart Helm")
    ctx = _progetto_k8s(tmp_path)
    assert KubeLinter()._bersagli(ctx) == ["chart", "deploy/app.yaml"]
    lanciati = []

    def finto(cmd, **kw):
        lanciati.append(cmd)
        Path(cmd[cmd.index("--output") + 1]).write_text(_report_kube(tmp_path), encoding="utf-8")
        return ProcResult(1, "", "Error: found 4 lint errors")
    monkeypatch.setattr("tcv.tools.kubelinter.run", finto)
    trovati, dettaglio = KubeLinter().scan("kube-linter", ctx, Config(), tmp_path)
    assert len(trovati) == 4 and dettaglio == "1 manifest, 1 chart Helm"
    assert lanciati[0][:4] == ["kube-linter", "lint", "--format", "json"] and lanciati[0][-2:] == ["chart", "deploy/app.yaml"]


def test_catalogo_trufflehog_e_kube_linter():
    from tcv.download import CATALOG
    nomi = {("trufflehog", ("windows", "x64")): "trufflehog_3.101.0_windows_amd64.tar.gz",
            ("trufflehog", ("macos", "arm64")): "trufflehog_3.101.0_darwin_arm64.tar.gz",
            ("kube-linter", ("windows", "x64")): "kube-linter-windows.tar.gz",
            ("kube-linter", ("linux", "arm64")): "kube-linter-linux_arm64.tar.gz"}
    for (tool, sistema), file in nomi.items():
        assert re.fullmatch(CATALOG[tool].assets[sistema], file), (tool, file)
    assert not re.fullmatch(CATALOG["kube-linter"].assets[("linux", "x64")], "kube-linter-linux.sigstore.json")


# ---------------------------------------------------------------------- ZAP
ZAP = {"@version": "2.16.0", "site": [{"@name": "http://host.docker.internal:3000", "alerts": [
    {"pluginid": "10038", "alert": "Content Security Policy (CSP) Header Not Set", "riskcode": "2",
     "confidence": "3", "count": "4", "cweid": "693", "solution": "<p>Imposta l'intestazione</p><p>CSP.</p>",
     "instances": [{"uri": "http://host.docker.internal:3000/", "method": "GET"}]},
    {"pluginid": "10096", "alert": "Timestamp Disclosure", "riskcode": "0", "confidence": "1", "count": "1",
     "cweid": "-1", "instances": []},
    {"pluginid": "1", "alert": "Falso", "riskcode": "3", "confidence": "0", "instances": []}]}]}


def test_zap_parse():
    from tcv.dinamica import parse_zap
    trovati = parse_zap(json.dumps(ZAP), "http://localhost:3000")
    assert [(f.rule_id, f.severity, f.cwe, f.confidence) for f in trovati] == [
        ("zap-10038", Severity.MEDIUM, ["CWE-693"], "high"), ("zap-10096", Severity.INFO, [], "low")]
    assert trovati[0].message == ("Content Security Policy (CSP) Header Not Set: su 4 indirizzi di "
                                  "http://localhost:3000 (es. http://host.docker.internal:3000/). "
                                  "Rimedio: Imposta l'intestazione CSP.")
    assert all(f.path is None and f.tool == "zap" for f in trovati)


def test_zap_indirizzi_e_comando():
    from tcv.dinamica import ErroreDinamica, comando_zap, controlla_indirizzo, per_docker
    for male in ("ftp://x", "localhost:3000", "-t http://x", "http://", "http://a b"):
        with pytest.raises(ErroreDinamica):
            controlla_indirizzo(male)
    assert per_docker("http://127.0.0.1:8080/app?x=1") == ("http://host.docker.internal:8080/app?x=1", True)
    assert per_docker("https://staging.example.com/") == ("https://staging.example.com/", False)
    cmd = comando_zap("docker", "https://staging.example.com", Path("/tmp/z"), 2)  # tcv: ignore[B108] solo il testo del comando
    assert "--add-host=host.docker.internal:host-gateway" not in cmd
    assert cmd[-9:] == ["ghcr.io/zaproxy/zaproxy:stable", "zap-baseline.py", "-t", "https://staging.example.com",
                        "-J", "zap.json", "-I", "-m", "2"]


def test_zap_senza_docker(monkeypatch):
    from tcv import dinamica
    monkeypatch.setattr("tcv.tools.trivy.which", lambda *n: None)
    with pytest.raises(dinamica.ErroreDinamica, match="Docker non c'e' su questo computer"):
        dinamica.zap("http://localhost:3000", runner=lambda *a, **k: pytest.fail("lanciato"))


def _report_base(d: Path) -> dict:
    from tcv.engine import scan
    from tcv.cli import write_outputs
    (d / "a.py").write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    r = scan(d, only=["secrets"])
    r.findings.append(__import__("tcv.models", fromlist=["Finding"]).Finding(
        tool="zap", rule_id="zap-vecchio", message="vecchio", severity=Severity.HIGH, category=Category.SECURITY,
        fingerprint="f" * 20))
    write_outputs(r, d / "tcv-report", ["json"])
    return json.loads((d / "tcv-report" / "report.json").read_text(encoding="utf-8"))


def _docker_finto(monkeypatch):
    def finto(cmd, **kw):
        if cmd[1] == "info":
            return ProcResult(0, "27.0.1\n", "")
        cartella = Path(cmd[cmd.index("-v") + 1].rsplit(":/zap/wrk/", 1)[0])
        (cartella / "zap.json").write_text(json.dumps(ZAP), encoding="utf-8")
        return ProcResult(2, "WARN: ...", "")
    monkeypatch.setattr("tcv.tools.trivy.which", lambda *n: "docker")
    monkeypatch.setattr("tcv.tools.trivy.run", finto)
    monkeypatch.setattr("tcv.dinamica.which", lambda *n: "docker")
    monkeypatch.setattr("tcv.dinamica.run", finto)


def test_comando_dast_mette_gli_avvisi_nel_report(tmp_path, monkeypatch):
    from tcv.comandi import carica, commit, esegui
    prima = _report_base(tmp_path)
    assert any(f["tool"] == "zap" for f in prima["findings"])
    _docker_finto(monkeypatch)
    ctx = carica(tmp_path)
    res = esegui(ctx, "scansioni.dast", {"indirizzo": "http://localhost:3000"})
    assert res["text"] == "eseguita scansione dinamica http://localhost:3000 risultati=2 medium=1 info=1"
    commit(ctx)
    dopo = json.loads((tmp_path / "tcv-report" / "report.json").read_text(encoding="utf-8"))
    zap = sorted(f["rule_id"] for f in dopo["findings"] if f["tool"] == "zap")
    assert zap == ["zap-10038", "zap-10096"]  # quello vecchio di ZAP sostituito
    assert len(dopo["findings"]) == len(prima["findings"]) - 1 + 2  # gli altri restano
    assert [t["name"] for t in dopo["tools"]][-1] == "zap" and dopo["summary"]["active"] == len(dopo["findings"])
    assert (tmp_path / "tcv-report" / "report.html").is_file()
    assert all(f["fingerprint"] for f in dopo["findings"])


def test_comando_dast_senza_docker_e_mostra(tmp_path, monkeypatch, capsys):
    from tcv.cli import main
    monkeypatch.setattr("tcv.tools.trivy.which", lambda *n: None)
    assert main(["dast", "http://localhost:3000", "--progetto", str(tmp_path)]) == 2
    assert "Docker non c'e' su questo computer" in capsys.readouterr().err
    assert not (tmp_path / "tcv-report").exists()
    assert main(["dast", "http://localhost:3000", "--progetto", str(tmp_path), "--mostra"]) == 0
    assert "zap-baseline.py -t http://host.docker.internal:3000" in capsys.readouterr().out


# ----------------------------------------------------------------- atheris
USCITA_ATHERIS = """INFO: Seed: 123
#2	INITED cov: 12 ft: 12 corp: 1/1b exec/s: 0 rss: 40Mb
#57	NEW    cov: 20 ft: 21 corp: 2/5b lim: 4 exec/s: 0 rss: 40Mb
 === Uncaught Python exception: ===
IndexError: list index out of range
Traceback (most recent call last):
  File "/tmp/tcv-fuzz-x/tcv_prova_fuzz.py", line 31, in prova
    funzione(dati)
  File "{root}/src/lettore.py", line 7, in leggi
    return parti[2]
==1234== ERROR: libFuzzer: fuzz target exited
MS: 1 InsertByte-; base unit: 0
artifact_prefix='/tmp/tcv-fuzz-x/'; Test unit written to /tmp/tcv-fuzz-x/crash-da39a3ee5e6b4b0d
"""


def test_fuzz_parse_eccezione_tempo_memoria(tmp_path):
    from tcv.dinamica import parse_fuzz
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "lettore.py").write_text("x\n" * 10, encoding="utf-8")
    trovati, caso = parse_fuzz(USCITA_ATHERIS.replace("{root}", tmp_path.as_posix()), tmp_path, "lettore:leggi")
    (f,) = trovati
    assert (f.rule_id, f.path, f.line, f.category) == ("fuzz-eccezione", "src/lettore.py", 7, Category.BUG)
    assert "IndexError: list index out of range" in f.message and "tcv-report/fuzz/crash-da39a3ee5e6b4b0d" in f.message
    assert caso == "crash-da39a3ee5e6b4b0d"
    tempo, _ = parse_fuzz("==1== ERROR: libFuzzer: timeout after 10 seconds\n", tmp_path, "m:f")
    memoria, _ = parse_fuzz("==1== ERROR: libFuzzer: out-of-memory (used: 2100Mb)\n", tmp_path, "m:f")
    assert [tempo[0].rule_id, memoria[0].rule_id] == ["fuzz-tempo", "fuzz-memoria"]
    assert parse_fuzz("#1000\tDONE cov: 10\nDone 1000 runs in 5 second(s)\n", tmp_path, "m:f") == ([], "")


def test_fuzz_windows_non_fidato_e_valori(tmp_path, monkeypatch):
    from tcv import dinamica
    vietato = lambda *a, **k: pytest.fail("lanciato")  # noqa: E731
    monkeypatch.setattr(dinamica, "_windows", lambda: True)
    with pytest.raises(dinamica.ErroreDinamica, match="atheris non gira su Windows"):
        dinamica.fuzz(tmp_path, "m:f", 5, runner=vietato)
    monkeypatch.setattr(dinamica, "_windows", lambda: False)
    with pytest.raises(dinamica.ErroreDinamica, match="progetto non fidato"):
        dinamica.fuzz(tmp_path, "m:f", 5, untrusted=True, runner=vietato)
    (tmp_path / ".tcv.toml").write_text("[scan]\nuntrusted = true\n", encoding="utf-8")
    with pytest.raises(dinamica.ErroreDinamica, match="progetto non fidato"):
        dinamica.fuzz(tmp_path, "m:f", 5, runner=vietato)
    for bersaglio, secondi in (("m.f", 5), ("m:f;import os", 5), ("m:f", 0), ("m:f", 99999)):
        with pytest.raises(dinamica.ErroreDinamica):
            dinamica.controlla_fuzz(bersaglio, secondi, "testo", ["ValueError"])


def test_comando_fuzz_con_atheris_finto_salva_il_caso(tmp_path, monkeypatch):
    from tcv import dinamica
    from tcv.comandi import ErroreComando, carica, commit, esegui
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "lettore.py").write_text("def leggi(t):\n    return t.split(',')[2]\n", encoding="utf-8")
    monkeypatch.setattr(dinamica, "_windows", lambda: False)
    lanciati = []

    def finto(cmd, **kw):
        lanciati.append((cmd, kw))
        if cmd[1] == "-c":
            return ProcResult(0, "", "")
        cartella = Path(cmd[3].split("=", 1)[1])
        (cartella / "crash-da39a3ee5e6b4b0d").write_bytes(b"a,b")
        return ProcResult(1, "", USCITA_ATHERIS.replace("{root}", tmp_path.as_posix())
                          .replace("/tmp/tcv-fuzz-x/", str(cartella) + "/"))  # tcv: ignore[B108] testo d'esempio sostituito
    monkeypatch.setattr(dinamica, "run", finto)
    ctx = carica(tmp_path)
    res = esegui(ctx, "scansioni.fuzz", {"funzione": "lettore:leggi", "secondi": 5, "eccezioni_attese": "ValueError,KeyError"})
    assert res["text"] == "eseguito fuzzing lettore:leggi secondi=5 risultati=1 medium=1"
    assert res["data"]["caso"] == "tcv-report/fuzz/crash-da39a3ee5e6b4b0d"
    cmd, kw = lanciati[1]
    assert cmd[2:] == ["-max_total_time=5", cmd[3], "-timeout=10", "-rss_limit_mb=2048"]
    assert kw["env"]["TCV_FUZZ_BERSAGLIO"] == "lettore:leggi" and kw["env"]["TCV_FUZZ_ATTESE"] == "ValueError,KeyError"
    assert str(tmp_path / "src") in kw["env"]["PYTHONPATH"]
    commit(ctx)
    assert (tmp_path / "tcv-report" / "fuzz" / "crash-da39a3ee5e6b4b0d").read_bytes() == b"a,b"
    report = json.loads((tmp_path / "tcv-report" / "report.json").read_text(encoding="utf-8"))
    assert [(f["tool"], f["path"], f["line"]) for f in report["findings"]] == [("fuzz", "src/lettore.py", 7)]
    with pytest.raises(ErroreComando, match="scansioni.fuzz: funzione: given"):
        esegui(carica(tmp_path), "scansioni.fuzz", {"funzione": "non valida"})


def test_banco_di_prova_si_compila():
    from tcv.dinamica import PROVA
    compile(PROVA, "tcv_prova_fuzz.py", "exec")


def test_scansioni_esegui_immagini_e_verifica_segreti(tmp_path, monkeypatch):
    from tcv.comandi import ErroreComando, carica, esegui
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    with pytest.raises(ErroreComando, match="scansioni.esegui: immagini: given"):
        esegui(carica(tmp_path), "scansioni.esegui", {"strumenti": "trivy-immagini", "immagini": "--config=x"})
    monkeypatch.setattr("tcv.tools.trivy.which", lambda *n: None)
    ctx = carica(tmp_path)
    esegui(ctx, "scansioni.esegui", {"strumenti": "trivy-immagini,trufflehog", "immagini": "a:1",
                                     "verifica_segreti": True, "non_fidato": True})
    report = ctx.report or {}
    stati = {t["name"]: t for t in report["tools"]}
    assert stati["trivy-immagini"]["state"] == "skipped" and "progetto non fidato" in stati["trufflehog"]["detail"]
    assert any("verifica dei segreti non fatta" in w for w in report["warnings"])
