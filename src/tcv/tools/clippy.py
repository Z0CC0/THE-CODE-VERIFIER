"""Rust linting with cargo clippy.

Key rule: if the crate does not compile on
this machine (e.g. a Windows-only Tauri window scanned on a Mac), that is a
tool failure, not a list of defects.
"""

from __future__ import annotations

import fnmatch
import json
import posixpath
import re
import tomllib
from pathlib import Path, PurePosixPath

from tcv import cache_strumenti
from tcv.config import Config
from tcv.context import ProjectContext
from tcv.letture import leggi_testo, righe
from tcv.letture import senza_prefisso as letture_senza_prefisso
from tcv.models import Category, Finding, Severity
from tcv.runner import run
from tcv.semplificazioni import rust
from tcv.tools.base import Tool, ToolFailure, current_os
from tcv.lingua import M_, N_, tr

_TARGET_CFG_RE = re.compile(r"\[target\.['\"]?cfg\(\s*(windows|unix|target_os\s*=\s*\"(\w+)\")")

_LINT_SEVERITY = {
    "clippy::correctness": Severity.HIGH,
    "clippy::suspicious": Severity.MEDIUM,
}

# Lint della serie "restriction" (spente di default) che trovano i punti dove il programma puo' andare in crash
# (panic). Provate su THE-QUANT desktop/ e THE-CORD-LITE: scartate indexing_slicing (101 su THE-QUANT, quasi
# tutte su serde_json::Value, che con un indice sbagliato da' Null e non va in crash), string_slice (17, quasi tutte
# su testi ASCII o gia' controllate con is_char_boundary), arithmetic_side_effects (159, ogni somma) e
# integer_division (3, divisori costanti: non e' un crash). Nel codice di prova non contano: clippy non compila i
# collaudi (niente --all-targets).
CRASH_LINTS = {
    "clippy::unwrap_used": M_("unwrap(): se il valore manca (None o Err) il programma va in crash"),
    "clippy::expect_used": M_("expect(): se il valore manca (None o Err) il programma va in crash con quel messaggio"),
    "clippy::panic": M_("panic! lasciato nel codice del programma: lo ferma di colpo"),
    "clippy::todo": M_("todo!() lasciato nel codice: se ci si arriva il programma va in crash"),
    "clippy::unimplemented": M_("unimplemented!() lasciato nel codice: se ci si arriva il programma va in crash"),
}
CRASH_ARGS = [a for lint in CRASH_LINTS for a in ("-W", lint)]

# Casi innocui di unwrap/expect, riconosciuti dalla riga: un lock avvelenato (succede solo dopo un altro crash),
# un testo fisso o una COSTANTE convertiti (o funziona sempre o non funziona mai, e si vede alla prima prova),
# un'espressione regolare scritta nel codice, l'avvio di Tauri nel main (lo scheletro di ogni app Tauri).
_INNOCUI = re.compile(
    r"\.(?:lock|read|write)\(\)\s*\.(?:unwrap|expect)\("
    r"|(?:\"[^\"\n]*\"|\b[A-Z][A-Z0-9_]{2,}\b)\s*\.parse(?:::<[^>]*>)?\(\)\s*\.(?:unwrap|expect)\("
    r"|Regex::new\(\s*r?#*\""
    r"|tauri::Builder|tauri::generate_context!"
)


def platform_constraints(manifest_text: str) -> set[str]:
    """Platforms named in [target.'cfg(...)'] sections of Cargo.toml."""
    out = set()
    for m in _TARGET_CFG_RE.finditer(manifest_text):
        out.add(m.group(2) or m.group(1))
    return out


def top_level_manifests(manifests: list[str], read) -> list[str]:
    """Drop members of a cargo workspace already covered by its root."""
    covered: set[str] = set()
    for m in manifests:
        try:
            data = tomllib.loads(read(m))
        except tomllib.TOMLDecodeError:
            continue
        members = (data.get("workspace") or {}).get("members") or []
        base = PurePosixPath(m).parent
        for other in manifests:
            if other == m:
                continue
            rel_dir = PurePosixPath(other).parent
            for pat in members:
                full = (base / pat).as_posix()
                if fnmatch.fnmatch(rel_dir.as_posix(), full.removeprefix("./")):
                    covered.add(other)
    return [m for m in manifests if m not in covered]


class Clippy(Tool):
    name = "clippy"
    description = N_("Linter Rust (cargo clippy), consapevole della piattaforma")
    executables = ("cargo",)
    versione_ricordabile = False  # lanciatore che resta uguale quando si aggiorna il programma vero
    runs_project_code = True  # build.rs and procedural macros run during the build
    install = {"any": N_("installa Rust da https://rustup.rs, poi: rustup component add clippy")}

    def applicable(self, ctx: ProjectContext):
        return (bool(ctx.cargo_manifests), tr("nessun Cargo.toml"))

    def relevant(self, ctx: ProjectContext):
        return ctx.has_language("rust") or ctx.touches(ctx.cargo_manifests)

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        read = lambda rel: (ctx.root / rel).read_text(encoding="utf-8", errors="replace")
        findings: list[Finding] = []
        failures: list[str] = []
        notes: list[str] = []
        # la cartella delle compilazioni resta fra una scansione e l'altra (cache_strumenti): cargo ricompila solo
        # cio' che e' cambiato e ripete gli avvisi gia' trovati
        target, stabile = cache_strumenti.per_scansione("clippy", ctx, cfg, workdir / "cargo-target")
        try:
            self._manifest(exe, ctx, cfg, target, read, findings, failures, notes)
        finally:
            if stabile:
                cache_strumenti.rispetta_tetto("clippy", tenere=target)
        if failures and not findings:
            raise ToolFailure("; ".join(failures + notes))
        return findings, "; ".join(failures + notes)

    def _manifest(self, exe, ctx: ProjectContext, cfg: Config, target: Path, read, findings: list[Finding],
                  failures: list[str], notes: list[str]) -> None:
        for manifest in top_level_manifests(ctx.cargo_manifests, read):
            constraints = platform_constraints(read(manifest))
            if constraints:
                notes.append(tr("{manifest}: codice specifico per {elenco}", manifest=manifest,
                                elenco=", ".join(sorted(constraints))))
            # cargo writes Cargo.lock next to the manifest when it is missing:
            # remove it afterwards so the scan leaves the project untouched.
            lock = (ctx.root / manifest).parent / "Cargo.lock"
            had_lock = lock.exists()
            try:
                res = run([exe, "clippy", "--manifest-path", str(ctx.root / manifest),
                           "--message-format=json", "--quiet",
                           "--target-dir", str(target), "--", *CRASH_ARGS,
                           *(rust.ARGOMENTI if cfg.semplifica_attiva else [])],
                          cwd=ctx.root, timeout=cfg.timeout)
            finally:
                if not had_lock and lock.exists():
                    lock.unlink()
            if res.timed_out:
                failures.append(f"{manifest}: timeout")
                continue
            lints, compile_errors, build_ok = parse(res.stdout, ctx, PurePosixPath(manifest).parent.as_posix(),
                                                    cfg.semplifica_min_saved if cfg.semplifica_attiva else None)
            # Deny-by-default lints (the most serious ones) make the build fail
            # too: only a failure without lints means "does not compile here".
            if compile_errors or (not build_ok and not lints):
                why = compile_errors[0] if compile_errors else "build fallita"
                hint = ""
                if constraints and current_os() not in constraints:
                    hint = f" (probabile causa: il crate richiede {', '.join(sorted(constraints))}, qui e' {current_os()})"
                failures.append(f"{manifest}: non compila su questa macchina: {why}{hint}")
                continue
            findings.extend(lints)


def percorso_dal_crate(file_name: str | None, ctx: ProjectContext, base: str = "") -> str | None:
    """Il percorso di un file citato da cargo, relativo al progetto. Cargo lo scrive relativo alla radice del
    workspace del crate controllato (desktop/ per desktop/Cargo.toml), non alla cartella del progetto: "src/main.rs"
    di desktop/ e' desktop/src/main.rs. Si prova dalla cartella del manifest risalendo fino al progetto (il workspace
    puo' stare piu' in alto) e si prende il primo file che esiste; se nessuno esiste, quello dalla cartella del
    manifest."""
    if file_name is None:
        return None
    rel = ctx.rel(file_name)
    if not rel or not base or base == "." or Path(letture_senza_prefisso(file_name)).is_absolute():
        return rel
    cartelle = PurePosixPath(base)
    candidati = [posixpath.normpath((c / rel).as_posix()) for c in (cartelle, *cartelle.parents)]
    return next((c for c in candidati if (ctx.root / c).is_file()), candidati[0])


class _Riscritture:
    """I suggerimenti di clippy che accorciano il codice, letti nella stessa uscita: diventano risultati di semplifica
    e spariscono dall'elenco dei difetti. `minimo` None: semplifica e' spento, resta tutto a clippy."""

    def __init__(self, ctx: ProjectContext, minimo: int | None):
        self.ctx, self.minimo = ctx, minimo
        self.righe: dict[str, list[str]] = {}
        self.limite = rust.limite_rustfmt(next((t for n in ("rustfmt.toml", ".rustfmt.toml") if n in ctx.files
                                                and (t := leggi_testo(ctx.root / n))), None)) if minimo else 0

    def risultato(self, messaggio: dict, path: str | None) -> Finding | None:
        from tcv.tools.semplifica import risultato
        if self.minimo is None or not path or not _nel_progetto(path) or self.ctx.is_test_path(path) \
                or self.ctx.is_example_path(path):
            return None
        if path not in self.righe:
            self.righe[path] = righe(leggi_testo(self.ctx.root / path) or "")
        proposta = rust.proposta(messaggio, self.righe[path], self.limite, self.minimo)
        return risultato(path, proposta) if proposta else None


def parse(stdout: str, ctx: ProjectContext, base: str = "",
          accorcia: int | None = None) -> tuple[list[Finding], list[str], bool]:
    """Return (lint findings, compile error messages, build succeeded). base: la cartella del Cargo.toml
    controllato, relativa al progetto (i percorsi di cargo sono relativi a quella). accorcia: le righe che deve
    togliere un suggerimento per passare a semplifica (None: nessuno ci passa)."""
    riscritture = _Riscritture(ctx, accorcia)
    findings: list[Finding] = []
    errors: list[str] = []
    build_ok = True
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        reason = msg.get("reason")
        if reason == "build-finished":
            build_ok = bool(msg.get("success"))
            continue
        if reason != "compiler-message":
            continue
        m = msg.get("message") or {}
        level = m.get("level")
        code = ((m.get("code") or {}).get("code")) or ""
        text = m.get("message", "")
        if level == "error" and not code and text.startswith("aborting due to"):
            continue  # summary line of the errors already listed
        if level == "error" and not code.startswith("clippy::"):
            errors.append(text)
            continue
        if not code.startswith("clippy::") or level not in ("warning", "error"):
            continue
        span = next((s for s in m.get("spans", []) if s.get("is_primary")), None)
        path = percorso_dal_crate(span.get("file_name"), ctx, base) if span else None
        if _da_saltare(code, span, path):
            continue
        piu_corto = riscritture.risultato(m, path)
        if piu_corto is not None:
            findings.append(piu_corto)
        if piu_corto is not None or code in rust.LINT_IN_PIU:
            continue
        group = _lint_group(m)
        findings.append(Finding(
            tool="clippy",
            rule_id=code,
            message=(M_("{spiegazione} ({msg})", spiegazione=CRASH_LINTS[code], msg=text) if code in CRASH_LINTS
                     else text),
            severity=_LINT_SEVERITY.get(group or "", Severity.HIGH if level == "error" else Severity.LOW),
            category=Category.BUG,
            path=path,
            line=span.get("line_start") if span else None,
        ))
    return findings, errors, build_ok


def _da_saltare(code: str, span: dict | None, path: str | None) -> bool:
    if path and not _nel_progetto(path):
        return True  # codice generato nella cartella di compilazione (OUT_DIR, es. Slint) o di un crate esterno
    return code in CRASH_LINTS and _innocuo(span, path)


def _nel_progetto(path: str) -> bool:
    """ctx.rel lascia assoluti (o con ..) i percorsi fuori dalla cartella del progetto."""
    return not (path.startswith(("/", "../")) or (len(path) > 1 and path[1] == ":"))


def _innocuo(span: dict | None, path: str | None) -> bool:
    if path and PurePosixPath(path).name == "build.rs":
        return True  # in uno script di compilazione un crash ferma la compilazione, non il programma
    # solo la parte evidenziata da clippy: sulla stessa riga ci puo' essere un altro unwrap, non innocuo
    parti = []
    for t in (span or {}).get("text") or []:
        riga = str(t.get("text", ""))
        inizio, fine = int(t.get("highlight_start") or 1), int(t.get("highlight_end") or len(riga) + 1)
        parti.append(riga[inizio - 1:fine - 1])
    return bool(_INNOCUI.search(" ".join(parti)))


def _lint_group(m: dict) -> str | None:
    # Clippy adds a note like "`#[warn(clippy::correctness)]` on by default".
    for child in m.get("children", []):
        text = child.get("message", "")
        g = re.search(r"clippy::(correctness|suspicious|style|complexity|perf|pedantic|nursery)", text)
        if g:
            return f"clippy::{g.group(1)}"
    return None
