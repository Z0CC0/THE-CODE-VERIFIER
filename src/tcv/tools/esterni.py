"""Gli strumenti esterni dichiarati (vedi `tcv.plugin` e PLUGIN.md): un comando, i suoi risultati in SARIF o in
JSON semplice, trasformati in risultati di TCV come quelli degli strumenti interni."""

from __future__ import annotations

import fnmatch
import json
import re
import sys
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urlparse

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity, ToolRun, ToolState
from tcv.plugin import Dichiarazione
from tcv.runner import first_line, run, which
from tcv.tools.base import Tool, ToolFailure
from tcv.lingua import tr

MAX_USCITA = 50 * 1024 * 1024   # oltre, l'uscita del plugin non si legge
MAX_RISULTATI = 20_000
_CWE = re.compile(r"CWE[-_ ]?(\d+)", re.IGNORECASE)
_SARIF_LIVELLI = {"error": Severity.HIGH, "warning": Severity.MEDIUM, "note": Severity.LOW, "none": Severity.INFO}


class Esterno(Tool):
    """Uno strumento esterno dichiarato con un file TOML o con [[plugin]] in .tcv.toml."""

    builtin = False

    def __init__(self, d: Dichiarazione, root_progetto: Path | None = None):
        self.d = d
        self.name = d.nome
        provenienza = tr("plugin del progetto") if d.del_progetto else f"plugin ({d.origine})"
        self.description = f"{d.descrizione or tr('strumento esterno')} [{provenienza}]"
        self.runs_project_code = d.esegue_codice_del_progetto
        self.cacheable = d.cache
        self.install = {"any": d.installa or tr("vedi la dichiarazione in {origine}", origine=d.origine)}
        self.root_progetto = root_progetto

    def _argomenti(self, valori: dict[str, str]) -> list[str]:
        out = []
        for a in self.d.comando:
            for k, v in valori.items():
                a = a.replace(k, v)
            out.append(a)
        return out

    def executable(self) -> str | None:
        primo = self.d.comando[0]
        if primo == "{python}":
            return sys.executable
        if "{plugin}" in primo and self.d.cartella is not None:
            path = Path(primo.replace("{plugin}", str(self.d.cartella)))
            return str(path) if path.is_file() else None
        return which(primo)

    def version(self, exe: str) -> str | None:
        return None  # un comando qualunque: nessuna opzione per la versione da dare per scontata

    def cache_options(self, cfg: Config) -> dict:
        # gli script della cartella del plugin fanno parte della chiave: cambiato lo script, si rifa' tutto
        script: dict[str, list[int] | None] = {}
        if self.d.cartella is not None:
            for a in self.d.comando:
                if "{plugin}" in a:
                    path = Path(a.replace("{plugin}", str(self.d.cartella)))
                    try:
                        st = path.stat()
                        script[a] = [st.st_size, st.st_mtime_ns]
                    except OSError:
                        script[a] = None
        return {"comando": self.d.comando, "formato": self.d.formato, "quando": self.d.quando,
                "categoria": self.d.categoria, "gravita": self.d.gravita, "script": script}

    def _file(self, ctx: ProjectContext) -> list[str]:
        if not self.d.quando:
            return list(ctx.scan_files)
        return [f for f in ctx.scan_files
                if any(fnmatch.fnmatch(f, g) or fnmatch.fnmatch(PurePosixPath(f).name, g) for g in self.d.quando)]

    def applicable(self, ctx: ProjectContext) -> tuple[bool, str]:
        if self.d.quando and not self._file(ctx):
            return False, tr("nessun file {file}", file=", ".join(self.d.quando))
        return True, ""

    def execute(self, ctx: ProjectContext, cfg: Config, workdir: Path, cache=None) -> ToolRun:
        # dichiarato nel progetto: solo se e' nella configurazione di questa scansione (mai con --untrusted)
        if self.d.del_progetto and (self.d.nome not in {p.nome for p in cfg.plugin} or (
                self.root_progetto is not None and self.root_progetto != ctx.root.resolve())):
            motivo = (tr("progetto non fidato: i plugin di .tcv.toml non girano") if cfg.untrusted
                      else tr("dichiarato nella configurazione di un altro progetto"))
            return ToolRun(self.name, ToolState.SKIPPED, motivo)
        return super().execute(ctx, cfg, workdir, cache)

    def scan(self, exe: str, ctx: ProjectContext, cfg: Config, workdir: Path):
        uscita = workdir / ("uscita.sarif" if self.d.formato == "sarif" else "uscita.json")
        elenco = workdir / "file.txt"
        elenco.write_text("\n".join(self._file(ctx)) + "\n", encoding="utf-8")
        valori = {"{cartella}": str(ctx.root), "{uscita}": str(uscita), "{elenco}": str(elenco),
                  "{python}": sys.executable}
        if self.d.cartella is not None:
            valori["{plugin}"] = str(self.d.cartella)
        argomenti = self._argomenti(valori)
        res = run([exe, *argomenti[1:]], cwd=ctx.root, timeout=min(self.d.timeout, cfg.timeout))
        if res.timed_out:
            raise ToolFailure(tr("non ha finito entro {secondi} s", secondi=min(self.d.timeout, cfg.timeout)))
        if res.returncode not in self.d.codici_ok:
            raise ToolFailure(tr("uscito con codice {codice}: {messaggio}", codice=res.returncode,
                                 messaggio=first_line(res.stderr) or first_line(res.stdout) or tr("nessun messaggio")))
        if self.d.uscita == "file":
            if not uscita.is_file():
                raise ToolFailure(tr("non ha scritto {nome} ({{uscita}} nel comando)", nome=uscita.name))
            if uscita.stat().st_size > MAX_USCITA:
                raise ToolFailure(tr("uscita troppo grande"))
            testo = uscita.read_text(encoding="utf-8", errors="replace")
        else:
            testo = res.stdout
        if not testo.strip():
            return [], tr("nessuna uscita")
        try:
            dati = json.loads(testo)
        except json.JSONDecodeError as exc:
            raise ToolFailure(tr("uscita non JSON ({errore} alla riga {riga})", errore=exc.msg, riga=exc.lineno)) from None
        trovati = leggi_sarif(dati, ctx, self) if self.d.formato == "sarif" else leggi_json(dati, ctx, self)
        if len(trovati) > MAX_RISULTATI:
            return trovati[:MAX_RISULTATI], tr("tenuti i primi {tenuti} di {totale} risultati", tenuti=MAX_RISULTATI, totale=len(trovati))
        return trovati, ""

    # --- la conversione dei campi, uguale per i due formati
    def _gravita(self, valore) -> Severity:
        if valore is None or str(valore).strip() == "":
            return Severity(self.d.gravita)
        return Severity.parse(str(valore), Severity(self.d.gravita))

    def _categoria(self, valore) -> Category:
        try:
            return Category(str(valore)) if valore else Category(self.d.categoria)
        except ValueError:
            return Category(self.d.categoria)

    def _percorso(self, valore, ctx: ProjectContext) -> str | None:
        if not valore:
            return None
        uri = str(valore)
        if uri.startswith("file:"):
            uri = unquote(urlparse(uri).path)
            if re.match(r"^/[A-Za-z]:", uri):
                uri = uri[1:]
        return ctx.rel(uri)


def _riga(valore) -> int | None:
    try:
        n = int(valore)
    except (TypeError, ValueError):
        return None
    return n if n > 0 else None


def _cwe(*testi) -> list[str]:
    return sorted({f"CWE-{m}" for t in testi for m in _CWE.findall(json.dumps(t) if not isinstance(t, str) else t)})


def leggi_json(dati, ctx: ProjectContext, s: Esterno) -> list[Finding]:
    """Il JSON semplice: una lista di risultati, o {"results": [...]} (anche "risultati"). Ogni risultato:
    path, line, rule, message, severity, e se si vuole category, cwe (testo o lista), confidence."""
    if isinstance(dati, dict):
        dati = dati.get("results", dati.get("risultati"))
    if not isinstance(dati, list):
        raise ToolFailure(tr("JSON semplice: serve una lista di risultati o {\"results\": [...]}"))
    out = []
    for r in dati:
        if not isinstance(r, dict):
            continue
        messaggio = str(r.get("message") or r.get("messaggio") or "").strip()
        regola = str(r.get("rule") or r.get("rule_id") or r.get("regola") or s.name).strip()
        if not messaggio:
            continue
        cwe = r.get("cwe") or []
        out.append(Finding(
            tool=s.name, rule_id=regola[:200], message=messaggio[:2000],
            severity=s._gravita(r.get("severity", r.get("gravita"))),
            category=s._categoria(r.get("category", r.get("categoria"))),
            path=s._percorso(r.get("path") or r.get("file") or r.get("percorso"), ctx),
            line=_riga(r.get("line", r.get("riga"))),
            cwe=_cwe(cwe, regola), confidence=str(r["confidence"]) if r.get("confidence") else None))
    return out


def _sarif_risultato(r: dict, regola: dict, ctx: ProjectContext, s: Esterno) -> Finding:
    rid = str(r.get("ruleId") or (r.get("rule") or {}).get("id") or s.name)
    props = {**(regola.get("properties") or {}), **(r.get("properties") or {})}
    messaggio = str((r.get("message") or {}).get("text")
                    or (regola.get("shortDescription") or {}).get("text") or rid).strip()
    pos = ((r.get("locations") or [{}])[0] or {}).get("physicalLocation") or {}
    gravita = props.get("severity") or props.get("gravita")
    livello = str(r.get("level") or (regola.get("defaultConfiguration") or {}).get("level") or "").lower()
    sev = s._gravita(gravita) if gravita else _SARIF_LIVELLI.get(livello, Severity(s.d.gravita))
    return Finding(
        tool=s.name, rule_id=rid[:200], message=messaggio[:2000], severity=sev,
        category=s._categoria(props.get("category") or props.get("categoria")),
        path=s._percorso((pos.get("artifactLocation") or {}).get("uri"), ctx),
        line=_riga((pos.get("region") or {}).get("startLine")),
        cwe=_cwe(rid, props.get("tags") or [], props.get("cwe") or [], regola.get("relationships") or []))


def leggi_sarif(dati, ctx: ProjectContext, s: Esterno) -> list[Finding]:
    """SARIF 2.1.0: runs[].results[] con ruleId, level, message.text e la prima posizione."""
    if not isinstance(dati, dict) or not isinstance(dati.get("runs"), list):
        raise ToolFailure(tr("SARIF: manca runs[]"))
    out = []
    for run_ in (x for x in dati["runs"] if isinstance(x, dict)):
        driver = ((run_.get("tool") or {}).get("driver") or {})
        regole = {r.get("id"): r for r in driver.get("rules") or [] if isinstance(r, dict)}
        for r in (x for x in run_.get("results") or [] if isinstance(x, dict)):
            rid = str(r.get("ruleId") or (r.get("rule") or {}).get("id") or s.name)
            out.append(_sarif_risultato(r, regole.get(rid, {}), ctx, s))
    return out


class Rotto(Tool):
    """Una dichiarazione sbagliata: compare nel report come strumento fallito, con l'errore da correggere."""

    builtin = True

    def __init__(self, nome: str, errore: str):
        self.name = nome
        self.description = tr("plugin con la dichiarazione da correggere")
        self.errore = errore

    def execute(self, ctx, cfg, workdir, cache=None) -> ToolRun:
        return ToolRun(self.name, ToolState.FAILED, tr("dichiarazione non valida: {errore}", errore=self.errore))

    def scan(self, exe, ctx, cfg, workdir):  # mai chiamato
        return [], ""


def _nome_libero(nome: str, presi: set[str]) -> str | None:
    base = re.sub(r"[^a-z0-9-]", "-", nome.lower()).strip("-")[:30] or "plugin"
    for cand in (f"plugin-{base}", f"plugin-{base}-2", f"plugin-{base}-3"):
        if cand not in presi:
            return cand
    return None


def strumenti(presi: set[str]) -> list[Tool]:
    """Gli strumenti della cartella dei plugin di TCV e quelli del progetto (dall'ultima configurazione letta)."""
    from tcv import plugin

    out: list[Tool] = []
    root, del_progetto = plugin.del_progetto()
    for voce in [*plugin.dalla_cartella(), *del_progetto]:
        if isinstance(voce, tuple):
            nome = _nome_libero(voce[0], presi)
            if nome:
                presi.add(nome)
                out.append(Rotto(nome, voce[1]))
            continue
        if voce.nome in presi:
            nome = _nome_libero(voce.nome, presi)
            if nome:
                presi.add(nome)
                out.append(Rotto(nome, f"{voce.origine}: il nome {voce.nome!r} e' gia' usato da un altro strumento"))
            continue
        presi.add(voce.nome)
        out.append(Esterno(voce, root if voce.del_progetto else None))
    return out
