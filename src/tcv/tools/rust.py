"""Strumento interno `rust`: cio' che clippy e osv-scanner non dicono sui progetti Rust.

- dipendenze prese da un repository git invece che da crates.io (Cargo.lock): nessuna
  versione pubblicata e controllata, il codice puo' cambiare sotto lo stesso nome;
- crate presenti in piu' versioni (un riepilogo per Cargo.lock): compilazione piu' lunga e
  correzioni da fare in piu' punti;
- i blocchi `unsafe` per file: li' il compilatore non controlla la memoria, sono i punti da
  rileggere per primi;
- controllo dei certificati spento (`danger_accept_invalid_certs(true)` di reqwest e native-tls,
  `SslVerifyMode::NONE` di openssl, verificatore fatto a mano di rustls).
"""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.tools.base import Tool
from tcv.lingua import N_, tr

_UNSAFE = re.compile(r"\bunsafe\s*(?:\{|fn\b|impl\b|trait\b|extern\b)")


def _pacchetti(testo: str) -> list[tuple[str, str, str]]:
    out = []
    for blocco in testo.split("[[package]]")[1:]:
        nome = re.search(r'^name = "([^"]+)"', blocco, re.M)
        ver = re.search(r'^version = "([^"]+)"', blocco, re.M)
        fonte = re.search(r'^source = "([^"]+)"', blocco, re.M)
        if nome and ver:
            out.append((nome.group(1), ver.group(1), fonte.group(1) if fonte else ""))
    return out


def analizza_lock(rel: str, testo: str) -> list[Finding]:
    out = []
    pacchetti = _pacchetti(testo)
    for nome, ver, fonte in pacchetti:
        if fonte.startswith("git+"):
            dove = fonte.split("?")[0].split("#")[0].removeprefix("git+")
            out.append(Finding(tool="rust", rule_id="rust-dipendenza-git", severity=Severity.LOW,
                               category=Category.SUPPLY_CHAIN, path=rel, package=nome, version=ver,
                               message=f"{nome} {ver} viene da un repository git ({dove}), non da crates.io: niente "
                                       "versione pubblicata e controllata dagli avvisi, il codice puo' cambiare"))
    versioni: dict[str, set[str]] = {}
    for nome, ver, fonte in pacchetti:
        if fonte:
            versioni.setdefault(nome, set()).add(ver)
    doppi = sorted(n for n, v in versioni.items() if len(v) > 1)
    if doppi:
        out.append(Finding(tool="rust", rule_id="rust-crate-doppi", severity=Severity.INFO, category=Category.QUALITY,
                           path=rel, message=f"{len(doppi)} crate in piu' versioni ({', '.join(doppi[:8])}"
                                             f"{' ...' if len(doppi) > 8 else ''}): `cargo tree -d` dice chi le porta"))
    return out


_TLS_RS = re.compile(r"\.danger_accept_invalid_(?:certs|hostnames)\s*\(\s*true\s*\)"
                     r"|\.set_verify\s*\(\s*(?:openssl::ssl::)?SslVerifyMode::NONE\s*\)"
                     r"|\.dangerous\s*\(\s*\)\s*\.set_certificate_verifier\s*\(")


def senza_commenti_rs(testo: str) -> str:
    """Toglie i commenti // e /* */ lasciando le righe al loro posto (le stringhe con // restano come sono)."""
    testo = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group()), testo, flags=re.DOTALL)
    return re.sub(r"(?m)^(\s*)//.*$", r"\1", testo)


def analizza_rs(rel: str, testo: str) -> list[Finding]:
    out = []
    codice = senza_commenti_rs(testo)
    for m in _TLS_RS.finditer(codice):
        nomi = "il nome del server" if "hostnames" in m.group() else "il certificato del server"
        verificatore = "set_certificate_verifier" in m.group()
        out.append(Finding(tool="rust", rule_id="rust-tls-spento", severity=Severity.LOW if verificatore else Severity.HIGH,
                           category=Category.SECURITY, path=rel, line=codice.count("\n", 0, m.start()) + 1,
                           cwe=["CWE-295"],
                           message=("verificatore dei certificati fatto a mano (rustls dangerous): controllare che "
                                    "verifichi davvero catena, scadenza e nome del server" if verificatore else
                                    f"{nomi} non viene controllato: chi sta in mezzo alla rete si finge il server e "
                                    "legge o cambia i dati. Per un certificato fatto in casa aggiungerlo con "
                                    "add_root_certificate")))
    trovati = list(_UNSAFE.finditer(testo))
    if not trovati:
        return out
    return out + [Finding(tool="rust", rule_id="rust-unsafe", severity=Severity.INFO, category=Category.SECURITY, path=rel,
                    line=testo.count("\n", 0, trovati[0].start()) + 1, cwe=["CWE-119"],
                    message=f"{len(trovati)} punti unsafe nel file: li' il compilatore non controlla la memoria, "
                            "vanno riletti per primi (ognuno con un commento SAFETY che dica perche' e' sicuro)")]


class Rust(Tool):
    name = "rust"
    description = (N_("Interno: Rust, dipendenze da git, crate in piu' versioni, blocchi unsafe per file, controllo dei "
                   "certificati spento"))
    builtin = True
    cacheable = True

    def applicable(self, ctx: ProjectContext):
        return any(PurePosixPath(f).name in ("Cargo.lock", "Cargo.toml") or f.endswith(".rs") for f in ctx.files), \
            tr("nessun progetto Rust")

    def relevant(self, ctx: ProjectContext) -> bool:
        return ctx.touches([f for f in ctx.files if f.endswith((".rs", "Cargo.lock"))])

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        out: list[Finding] = []
        for rel in ctx.scan_files:
            if not (rel.endswith(".rs") or PurePosixPath(rel).name == "Cargo.lock"):
                continue
            try:
                testo = (ctx.root / rel).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            out += analizza_lock(rel, testo) if rel.endswith("Cargo.lock") else analizza_rs(rel, testo)
        return out, ""
