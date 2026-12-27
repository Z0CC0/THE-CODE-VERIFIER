"""`tcv fix`: correzioni automatiche dei problemi che hanno una sola soluzione sicura.

- azioni GitHub non bloccate (`uses: actions/checkout@v5`) -> lo SHA del commit a cui
  il tag punta oggi, con il tag in un commento: stesso codice, ma non cambia piu' da solo;
- requisiti Python senza versione (`flask`) -> la versione installata nell'ambiente del
  progetto, se c'e' (nessuna versione inventata);
- immagini Docker Hub senza tag o con `latest` (`FROM python`, `image: postgres`) -> il
  digest dell'immagine di oggi (`python:latest@sha256:...`);
- dipendenze vulnerabili con una versione corretta nella stessa linea (vedi
  `correzioni_dipendenze`): requisiti fissati, overrides di pnpm/npm, `cargo update --precise`;
- il codice che si puo' riscrivere piu' corto (vedi `correzioni_semplifica`): solo chiesto per id o per regola.

Nulla viene scritto senza conferma: prima si mostrano le modifiche. Servono la rete
(GitHub, Docker Hub) e git; cio' che non si puo' risolvere viene detto e lasciato com'e'.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import tempfile
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from tcv import (__version__, correzioni_codice, correzioni_semplifica, correzioni_sicurezza, correzioni_strumenti,
                 correzioni_workflow)
from tcv.context import ProjectContext, build_context
from tcv.lingua import tr
from tcv.models import SEMPLIFICA
from tcv.runner import run, which
from tcv.tools.supplychain import is_workflow
from tcv.letture import righe as righe_di

_USES = re.compile(r"^(?P<pre>\s*-?\s*uses:\s*['\"]?)(?P<ref>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[^@\s'\"]*)?)@"
                   r"(?P<tag>[^\s'\"#]+)(?P<post>['\"]?)(?P<rest>.*)$")
_REQ = re.compile(r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?P<extras>\[[A-Za-z0-9_,.\s-]+\])?\s*(?P<marker>;.*)?$")
_FROM = re.compile(r"^(?P<pre>\s*FROM\s+(?:--\S+\s+)*)(?P<image>\S+)(?P<rest>.*)$", re.I)
_IMAGE = re.compile(r"^(?P<pre>\s*image:\s*['\"]?)(?P<image>[^\s'\"#]+)(?P<rest>['\"]?.*)$")
_SHA = re.compile(r"^[0-9a-f]{40}$")
_HUB_NAME = re.compile(r"^(?:docker\.io/)?(?P<repo>[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)?)"
                       r"(?::(?P<tag>[\w][\w.-]{0,127}))?$")


@dataclass
class Correzione:
    file: str
    riga: int
    prima: str
    dopo: str
    regola: str
    motivo: str
    comando: list[str] | None = None   # un comando da lanciare dopo i file (aggiorna un lockfile), riga 0
    cartella: str = ""                 # dove lanciarlo, relativa al progetto
    dopo_la_riga: bool = False         # `dopo` si aggiunge dopo la riga `riga` (che deve essere ancora `prima`)
    righe: int = 1                     # righe di oggi sostituite da `dopo`, da `riga` in giu' (`prima` e' il loro testo)
    sicura: bool = True                # False: cambia cio' che il codice fa in qualche caso: si applica solo scelta
    #                                    per id, mai con «tutte»
    anche: list["Correzione"] = field(default_factory=list)  # quelle che la accompagnano (un import che le serve)

    @property
    def id(self) -> str:
        chi = " ".join(self.comando) if self.comando else self.prima
        segno = "+" if self.dopo_la_riga else ""
        return hashlib.sha1(f"{self.file}:{self.riga}:{segno}{chi}:{self.dopo}".encode(),
                            usedforsecurity=False).hexdigest()[:12]

    def to_dict(self) -> dict:
        motivo = self.motivo
        if self.anche:
            motivo += tr(" (aggiunge: {righe})", righe="; ".join(c.dopo.strip() for c in self.anche))
        d = {"id": self.id, "file": self.file, "riga": self.riga, "regola": self.regola, "prima": self.prima,
             "dopo": self.dopo, "motivo": motivo, "sicura": self.sicura}
        if self.righe != 1:
            d["righe"] = self.righe
        if self.comando:
            d.update(prima="", dopo="$ " + " ".join(self.comando), comando=self.comando, cartella=self.cartella)
        elif self.riga == 0:
            d.update(prima=tr("(file intero)"), dopo=tr("(file intero, vedi --dry-run)"))
        elif self.dopo_la_riga:
            d.update(prima=tr("(dopo la riga {riga}) {prima}", riga=self.riga, prima=self.prima.strip()), dopo=self.dopo)
        return d


# --------------------------------------------------------------- risolutori
class Risolutori:
    """Le domande alla rete, una volta sola per valore. Si possono sostituire nei collaudi."""

    def __init__(self, root: Path):
        self.root = root
        self._sha: dict[tuple[str, str], str | None] = {}
        self._versioni: dict[str, str] | None = None
        self._digest: dict[str, str | None] = {}

    def sha_del_tag(self, repo: str, tag: str) -> str | None:
        key = (repo, tag)
        if key not in self._sha:
            self._sha[key] = _ls_remote(repo, tag)
        return self._sha[key]

    def versione_installata(self, pacchetto: str) -> str | None:
        if self._versioni is None:
            self._versioni = _installed_versions(self.root)
        return self._versioni.get(_norm(pacchetto))

    def digest_immagine(self, image: str) -> str | None:
        if image not in self._digest:
            self._digest[image] = _hub_digest(image)
        return self._digest[image]

    def ultima_versione(self, ecosistema: str, nome: str) -> str | None:
        """L'ultima versione pubblicata di un pacchetto npm o PyPI."""
        if not hasattr(self, "_ultime"):
            self._ultime: dict[tuple[str, str], str | None] = {}
        key = (ecosistema, nome)
        if key not in self._ultime:
            from urllib.parse import quote

            from tcv.tools.dependencies import _fetch_json
            if ecosistema == "npm":
                dati = _fetch_json(f"https://registry.npmjs.org/{quote(nome, safe='@')}/latest")
                self._ultime[key] = str(dati.get("version")) if dati and dati.get("version") else None
            else:
                dati = _fetch_json(f"https://pypi.org/pypi/{quote(nome)}/json")
                self._ultime[key] = str((dati or {}).get("info", {}).get("version") or "") or None
        return self._ultime[key]

    def vulnerabilita(self) -> list:
        """Le dipendenze vulnerabili del progetto, chieste oggi a osv-scanner, trivy e pip-audit."""
        from tcv.engine import scan
        from tcv.models import Category, Status

        res = scan(self.root, only=["osv-scanner", "trivy", "pip-audit"], cache=False)
        return [f for f in res.findings if f.category is Category.DEPENDENCY and f.status is Status.ACTIVE]


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _ls_remote(repo: str, tag: str) -> str | None:
    git = which("git")
    if not git or not re.fullmatch(r"[\w.-]+/[\w.-]+", repo) or tag.startswith("-"):
        return None
    # mai una richiesta di password: un repository privato senza credenziali da' None, non si blocca
    res = run([git, "ls-remote", f"https://github.com/{repo}.git", f"refs/tags/{tag}", f"refs/tags/{tag}^{{}}",
               f"refs/heads/{tag}"], timeout=60, env={"GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never"})
    if res.returncode != 0:
        return None
    refs: dict[str, str] = {}
    for line in res.stdout.splitlines():
        if "\t" in line:
            sha_riga, ref = line.split("\t", 1)
            refs[ref] = sha_riga
    sha = refs.get(f"refs/tags/{tag}^{{}}") or refs.get(f"refs/tags/{tag}") or refs.get(f"refs/heads/{tag}")
    return sha if sha and _SHA.match(sha) else None


def _installed_versions(root: Path) -> dict[str, str]:
    """Pacchetti installati nell'ambiente virtuale del progetto (non in quello di TCV)."""
    from tcv.tools.tests_runner import project_python
    import sys

    py = project_python(root)
    if py == sys.executable:
        return {}  # nessun ambiente del progetto: meglio non indovinare
    code = ("import importlib.metadata as m, json; "
            "print(json.dumps({d.metadata['Name']: d.version for d in m.distributions() if d.metadata['Name']}))")
    res = run([py, "-c", code], cwd=root, timeout=120)
    try:
        return {_norm(k): v for k, v in json.loads(res.stdout or "{}").items()}
    except ValueError:
        return {}


def _get_json(url: str, headers: dict | None = None) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": f"the-code-verifier/{__version__}", **(headers or {})})
    with urllib.request.urlopen(req, timeout=60) as resp:  # tcv: ignore[B310] indirizzi https fissi
        return json.loads(resp.read(2_000_000))


def _hub_digest(image: str) -> str | None:
    """Digest di oggi di un'immagine Docker Hub (`python:3.12` -> `sha256:...`)."""
    m = _HUB_NAME.match(image)
    if not m:
        return None
    repo = m.group("repo") if "/" in m.group("repo") else f"library/{m.group('repo')}"
    tag = m.group("tag") or "latest"
    try:
        token = _get_json("https://auth.docker.io/token?service=registry.docker.io&scope="
                          f"repository:{repo}:pull").get("token")
        accept = ", ".join(["application/vnd.oci.image.index.v1+json",
                            "application/vnd.docker.distribution.manifest.list.v2+json",
                            "application/vnd.docker.distribution.manifest.v2+json",
                            "application/vnd.oci.image.manifest.v1+json"])
        req = urllib.request.Request(f"https://registry-1.docker.io/v2/{repo}/manifests/{tag}", method="HEAD",
                                     headers={"Authorization": f"Bearer {token}", "Accept": accept,
                                              "User-Agent": f"the-code-verifier/{__version__}"})
        with urllib.request.urlopen(req, timeout=60) as resp:  # tcv: ignore[B310] indirizzo https fisso
            digest = resp.headers.get("Docker-Content-Digest", "")
    except (OSError, ValueError):
        return None
    return digest if re.fullmatch(r"sha256:[0-9a-f]{64}", digest) else None


# --------------------------------------------------------------- proposte
_SEGNALATI: dict[Path, tuple[float, dict[str, list[dict]]]] = {}


def segnalati(root: Path) -> dict[str, list[dict]]:
    """I risultati attivi dell'ultima scansione (tcv-report/report.json), per file: alcune correzioni toccano solo
    le righe che una regola di TCV ha segnalato. Niente se non c'e' una scansione; si saltano quelli giudicati
    falsi positivi."""
    path = root / "tcv-report" / "report.json"
    try:
        quando = path.stat().st_mtime
    except OSError:
        return {}
    if root in _SEGNALATI and _SEGNALATI[root][0] == quando:
        return _SEGNALATI[root][1]
    dati = _ultimo_report(root)
    per_file: dict[str, list[dict]] = {}
    for f in dati.get("findings") or []:
        if not isinstance(f, dict) or f.get("status") != "active" or not f.get("path") or not f.get("line"):
            continue
        if (f.get("review") or {}).get("verdict") == "false_positive":
            continue
        per_file.setdefault(str(f["path"]), []).append(f)
    _SEGNALATI[root] = (quando, per_file)
    return per_file


def _ultimo_report(root: Path) -> dict:
    try:
        dati = json.loads((root / "tcv-report" / "report.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return dati if isinstance(dati, dict) else {}


def _da_semplificare(root: Path) -> list[dict]:
    """I punti da semplificare dell'ultima scansione, senza quelli messi da parte."""
    from tcv.review import load_reviews
    from tcv.sintesi import SEMPLIFICABILE, in_vigore, perche_non_conta
    report = _ultimo_report(root)
    punti = [f for f in report.get("findings") or [] if isinstance(f, dict) and f.get("tool") == SEMPLIFICA]
    if not punti:
        return []
    try:
        verdetti = load_reviews(root)
    except (OSError, ValueError):
        verdetti = {}
    return [f for f in in_vigore(punti, verdetti, report, root)
            if perche_non_conta(f, verdetti.get(str(f.get("fingerprint")))) == SEMPLIFICABILE]


def proponi(root: Path, risolutori: Risolutori | None = None, regole: set[str] | None = None,
            ctx: ProjectContext | None = None, untrusted: bool = False) -> tuple[list[Correzione], list[str]]:
    """Le correzioni possibili e le note su cio' che non si e' potuto correggere. `untrusted`: niente correzioni
    che eseguono codice del progetto (clippy, eslint con la configurazione del progetto)."""
    root = root.resolve()
    ctx = ctx or build_context(root)
    risolutori = risolutori or Risolutori(root)
    vuole = (lambda r: True) if not regole else (lambda r: r in regole)
    out: list[Correzione] = []
    note: list[str] = []
    for rel in ctx.scan_files:
        out += _proposte_file(root, rel, ctx, risolutori, vuole, note)
    if regole and "file-sensibili" in regole:  # solo su richiesta: cambia cosa contiene il repository
        out += _proposte_sensibili(root, note)
    out += _proposte_dipendenze(root, ctx, risolutori, vuole, note)
    if any(vuole(r) for r in correzioni_semplifica.REGOLE):
        out += correzioni_semplifica.proponi(root, ctx, _da_semplificare(root), Correzione, note, vuole)
    if any(vuole(r) for r in correzioni_strumenti.REGOLE):
        out += correzioni_strumenti.proponi(root, ctx, Correzione, note, vuole, regole, untrusted)
    return out, note


def _proposte_file(root: Path, rel: str, ctx: ProjectContext, risolutori: Risolutori, vuole,
                   note: list[str]) -> list[Correzione]:
    """Le correzioni di un file, secondo il tipo: workflow, Python, JavaScript, poi i file di dichiarazioni."""
    if is_workflow(rel):
        return _proposte_workflow(root, rel, risolutori, vuole, note)
    if rel.endswith(".py") and any(vuole(r) for r in (*correzioni_codice.REGOLE, *correzioni_sicurezza.REGOLE)):
        return _proposte_python(root, rel, vuole, note)
    if rel.endswith(correzioni_sicurezza.ESTENSIONI_JS) and any(vuole(r) for r in correzioni_sicurezza.REGOLE_JS):
        testo = _testo_utf8(root, rel)
        if testo is None:
            return []
        return correzioni_sicurezza.javascript(root, rel, testo, Correzione, note, vuole, segnalati(root).get(rel, []))
    return _proposte_dichiarazioni(root, rel, ctx, risolutori, vuole, note)


def _testo_utf8(root: Path, rel: str) -> str | None:
    try:
        return (root / rel).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def _proposte_workflow(root: Path, rel: str, risolutori: Risolutori, vuole, note: list[str]) -> list[Correzione]:
    out: list[Correzione] = []
    if vuole("unpinned-action"):
        out += _azioni(rel, _righe(root / rel), risolutori, note)
    if vuole("checkout-token"):
        out += _checkout_token(rel, _righe(root / rel), note)
    if vuole("installazione-senza-versione"):
        out += _installazioni(rel, _righe(root / rel), risolutori, note)
    if vuole("template-injection"):
        out += correzioni_workflow.iniezioni(rel, _righe(root / rel), Correzione, note, _blocchi_job)
    if vuole("permessi-workflow"):
        out += correzioni_workflow.permessi(rel, _righe(root / rel), Correzione, note, _blocchi_job)
    return out


def _proposte_python(root: Path, rel: str, vuole, note: list[str]) -> list[Correzione]:
    testo = _testo_utf8(root, rel)
    if testo is None:
        return []
    out: list[Correzione] = []
    if any(vuole(r) for r in correzioni_codice.REGOLE):
        out += correzioni_codice.codice(rel, testo, Correzione, note, vuole)
    if any(vuole(r) for r in correzioni_sicurezza.REGOLE):
        out += correzioni_sicurezza.python(root, rel, testo, Correzione, note, vuole, segnalati(root).get(rel, []))
    return out


def _proposte_dichiarazioni(root: Path, rel: str, ctx: ProjectContext, risolutori: Risolutori, vuole,
                            note: list[str]) -> list[Correzione]:
    """requirements, Dockerfile, compose e i sorgenti MQL."""
    name = Path(rel).name
    if name.startswith("requirements") and name.endswith(".txt") and vuole("unpinned-requirement"):
        return _requisiti(rel, _righe(root / rel), risolutori, note)
    if (name == "Dockerfile" or name.startswith("Dockerfile.") or name.endswith(".Dockerfile")) \
            and vuole("unpinned-base-image"):
        return _immagini(rel, _righe(root / rel), risolutori, note, _FROM, "unpinned-base-image")
    if rel in ctx.iac.get("compose", []) and vuole("unpinned-compose-image"):
        return _immagini(rel, _righe(root / rel), risolutori, note, _IMAGE, "unpinned-compose-image")
    if rel.lower().endswith((".mq4", ".mq5", ".mqh")) and vuole("mql-esito-ignorato"):
        return _mql_esiti(rel, _righe(root / rel), note)
    return []


def _proposte_sensibili(root: Path, note: list[str]) -> list[Correzione]:
    res = run(["git", "ls-files", "-z"], cwd=root, timeout=60) if which("git") else None
    if res is not None and res.returncode == 0:
        return correzioni_codice.sensibili(root, [f for f in res.stdout.split("\0") if f], Correzione, note)
    note.append(tr("file sensibili: non e' un repository git"))
    return []


def _proposte_dipendenze(root: Path, ctx: ProjectContext, risolutori: Risolutori, vuole,
                         note: list[str]) -> list[Correzione]:
    from tcv import correzioni_dipendenze

    out: list[Correzione] = []
    if vuole("dipendenze-senza-attesa"):
        from tcv.tools.supplychain import controlla_attesa
        out += correzioni_dipendenze.attese(root, controlla_attesa(ctx), Correzione, _righe, note)
    if vuole("vulnerable-dependency"):
        dip, note_dip = correzioni_dipendenze.proponi(root, risolutori.vulnerabilita(), Correzione, _righe)
        out += dip
        note += note_dip
    return out


_MQL_ORDINE = re.compile(
    r"^(?P<ind>\s*)(?P<chiamata>(?:(?P<ogg>\w+)\s*(?:\.|->)\s*)?(?P<nome>Buy|Sell|BuyLimit|SellLimit|BuyStop|SellStop"
    r"|PositionOpen|PositionClose|PositionClosePartial|PositionModify|OrderOpen|OrderModify|OrderDelete|OrderSend"
    r"|OrderClose|OrderCloseBy)\s*\((?P<args>.*)\))\s*;\s*(?P<commento>//.*)?$")
_MQL4_FUNZIONI = {"OrderSend", "OrderClose", "OrderModify", "OrderDelete", "OrderCloseBy"}


def _parentesi_bilanciate(testo: str) -> bool:
    livello = 0
    for c in testo:
        livello += {"(": 1, ")": -1}.get(c, 0)
        if livello < 0:
            return False
    return livello == 0


def _mql_esiti(rel: str, righe: list[str], note: list[str]) -> list[Correzione]:
    """Un ordine su una riga da solo (`trade.Buy(...);`) diventa `if(!trade.Buy(...)) Print(...)` con il codice
    d'errore del broker. Le chiamate su piu' righe si lasciano e si elencano."""
    out = []
    mql4 = rel.lower().endswith(".mq4")
    for n, riga in enumerate(righe, 1):
        m = _MQL_ORDINE.match(riga)
        if not m or not _parentesi_bilanciate(m.group("args")):
            continue
        ogg, nome, chiamata = m.group("ogg"), m.group("nome"), m.group("chiamata")
        if ogg is None and nome not in _MQL4_FUNZIONI:
            continue  # una funzione dell'EA con lo stesso nome
        if ogg is not None:
            nuovo = (f'if(!{chiamata}) Print("{nome} non riuscito: ", {ogg}.ResultRetcode(), " ", '
                     f'{ogg}.ResultRetcodeDescription());')
        elif nome == "OrderSend" and mql4:
            nuovo = f'if({chiamata} < 0) Print("OrderSend non riuscito: ", GetLastError());'
        elif nome == "OrderSend" and rel.lower().endswith(".mqh"):
            note.append(tr("{rel}:{n}: OrderSend in un .mqh (MQL4 o MQL5?): da sistemare a mano", rel=rel, n=n))
            continue
        else:
            nuovo = f'if(!{chiamata}) Print("{nome} non riuscito: ", GetLastError());'
        dopo = m.group("ind") + nuovo + (f"  {m.group('commento')}" if m.group("commento") else "")
        out.append(Correzione(rel, n, riga, dopo, "mql-esito-ignorato",
                              tr("l'EA sa se il broker ha rifiutato l'ordine e lo scrive nel registro")))
    return out


_INSTALLA = re.compile(r"(?P<cmd>\bnpm\s+(?:install|i|add)\s+(?:-g|--global)\b|\bpnpm\s+add\s+(?:-g|--global)\b"
                       r"|\b(?:python3?\s+-m\s+)?pip3?\s+install\b)(?P<resto>[^\n&|;#]*)")
_NOME_PACCHETTO = re.compile(r"^(?:@[a-z0-9][\w.-]*/)?[A-Za-z0-9][\w.-]*$")


def _installazioni(rel: str, righe: list[str], risolutori: "Risolutori", note: list[str]) -> list[Correzione]:
    """`npm install -g eslint` e `pip install ruff` in un workflow installano ogni volta l'ultima versione, anche una
    compromessa pubblicata un'ora prima: si fissa quella di oggi (`eslint@10.17.0`, `ruff==0.12.3`)."""
    out = []
    for n, riga in enumerate(righe, 1):
        if riga.lstrip().startswith("#"):
            continue
        nuova = riga
        for m in _INSTALLA.finditer(riga):
            npm = "pip" not in m.group("cmd")
            if "${{" in m.group("resto") or re.search(r"[\"'`]", m.group("resto")):
                continue  # espressioni di GitHub o argomenti tra virgolette: non si tocca
            parti = m.group("resto").split()
            if not npm and any(p in ("-r", "--requirement", "-e", "--editable", "-c") for p in parti):
                continue
            cambiato = []
            for p in parti:
                if p.startswith("-") or "$" in p or "/" in p.lstrip("@") or p.startswith(".") or "[" in p:
                    cambiato.append(p)
                    continue
                if (npm and re.search(r".@", p)) or (not npm and re.search(r"[=<>~!]", p)):
                    cambiato.append(p)  # ha gia' una versione
                    continue
                if not _NOME_PACCHETTO.match(p):
                    cambiato.append(p)
                    continue
                ver = risolutori.ultima_versione("npm" if npm else "pypi", p)
                if not ver:
                    note.append(tr("{rel}:{n}: {p}: ultima versione non trovata, lasciato com'e'", rel=rel, n=n, p=p))
                    cambiato.append(p)
                    continue
                cambiato.append(f"{p}@{ver}" if npm else f"{p}=={ver}")
            if cambiato != parti:
                vecchio = m.group(0)
                spazi = re.match(r"\s*", m.group("resto")).group(0)  # type: ignore[union-attr]
                coda = re.search(r"\s*$", m.group("resto")).group(0)  # type: ignore[union-attr]
                nuova = nuova.replace(vecchio, m.group("cmd") + spazi + " ".join(cambiato) + coda, 1)
        if nuova != riga:
            out.append(Correzione(rel, n, riga, nuova, "installazione-senza-versione",
                                  tr("la versione di oggi, non quella che sara' pubblicata domani (anche compromessa)")))
    return out


_CHECKOUT = re.compile(r"^(?P<ind>\s*)(?P<dash>-\s+)?uses:\s*['\"]?actions/checkout@")
# Segni che un job usa le credenziali di git dopo il checkout: li' il token deve restare.
_USA_GIT = re.compile(r"\bgit\s+(?:push|commit|tag|remote|fetch|pull|submodule)\b|create-pull-request|git-auto-commit"
                      r"|add-and-commit|github-push-action|semantic-release|changesets/action|release-please"
                      r"|peaceiris/actions-gh-pages|JamesIves/github-pages-deploy|ad-m/github-push", re.I)


def _blocchi_job(righe: list[str]) -> list[tuple[int, int]]:
    """(inizio, fine) dei job di un workflow, righe contate da 0; il file intero se non c'e' `jobs:`."""
    jobs = next((i for i, r in enumerate(righe) if re.match(r"^jobs:\s*(?:#.*)?$", r)), None)
    if jobs is None:
        return [(0, len(righe))]
    rientro = None
    inizi = []
    for i in range(jobs + 1, len(righe)):
        r = righe[i]
        if not r.strip() or r.lstrip().startswith("#"):
            continue
        ind = len(r) - len(r.lstrip())
        if ind == 0:
            break
        if rientro is None:
            rientro = ind
        if ind == rientro and re.match(r"^\s*[\w.-]+:\s*(?:#.*)?$", r):
            inizi.append(i)
    fine_jobs = next((i for i in range(jobs + 1, len(righe)) if righe[i].strip() and not righe[i][0].isspace()
                      and not righe[i].lstrip().startswith("#")), len(righe))
    return [(a, inizi[k + 1] if k + 1 < len(inizi) else fine_jobs) for k, a in enumerate(inizi)]


def _checkout_token(rel: str, righe: list[str], note: list[str]) -> list[Correzione]:
    """actions/checkout senza `persist-credentials: false`: il token di GitHub resta nella cartella per tutti i
    passi dopo (zizmor: artipacked). Si aggiunge, ma solo nei job che non usano git con le credenziali."""
    out = []
    for inizio, fine in _blocchi_job(righe):
        corpo = "\n".join(righe[inizio:fine])
        for i in range(inizio, fine):
            m = _CHECKOUT.match(righe[i])
            if not m:
                continue
            chiave = len(m.group("ind")) + (len(m.group("dash")) if m.group("dash") else 0)
            # le righe del passo: quelle dopo con rientro almeno pari alle sue chiavi (il passo dopo comincia piu' a sinistra)
            passo_fine = i + 1
            while passo_fine < fine and (not righe[passo_fine].strip()
                                         or len(righe[passo_fine]) - len(righe[passo_fine].lstrip()) >= chiave):
                passo_fine += 1
            passo = "\n".join(righe[i:passo_fine])
            if re.search(r"persist-credentials\s*:", passo) or re.search(r"^\s*token\s*:", passo, re.M):
                continue
            if _USA_GIT.search(corpo):
                note.append(tr("{rel}:{n}: actions/checkout tiene il token, ma il job usa git (push, commit...): "
                               "lasciato com'e'", rel=rel, n=i + 1))
                continue
            sp = " " * chiave
            con = next((k for k in range(i + 1, passo_fine) if re.match(rf"^{sp}with:\s*(?:#.*)?$", righe[k])), None)
            if con is not None:
                out.append(Correzione(rel, con + 1, righe[con], f"{sp}  persist-credentials: false", "checkout-token",
                                      tr("il token di GitHub non resta nella cartella per i passi dopo (nessun push "
                                         "nel job)"),
                                      dopo_la_riga=True))
            else:
                out.append(Correzione(rel, i + 1, righe[i], f"{sp}with:\n{sp}  persist-credentials: false",
                                      "checkout-token",
                                      tr("il token di GitHub non resta nella cartella per i passi dopo (nessun push "
                                         "nel job)"),
                                      dopo_la_riga=True))
    return out


def _righe(path: Path) -> list[str]:
    try:
        return righe_di(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError):
        return []


def _azioni(rel, righe, ris: Risolutori, note) -> list[Correzione]:
    out = []
    for n, riga in enumerate(righe, 1):
        m = _USES.match(riga)
        if not m or _SHA.match(m.group("tag")) or m.group("ref").startswith("./"):
            continue
        repo = "/".join(m.group("ref").split("/")[:2])
        sha = ris.sha_del_tag(repo, m.group("tag"))
        if not sha:
            note.append(tr("{rel}:{n}: {ref}@{tag}: tag non trovato su GitHub, lasciato com'e'",
                           rel=rel, n=n, ref=m.group("ref"), tag=m.group("tag")))
            continue
        commento = m.group("rest") if "#" in m.group("rest") else f" # {m.group('tag')}{m.group('rest')}"
        nuova = f"{m.group('pre')}{m.group('ref')}@{sha}{m.group('post')}{commento}"
        out.append(Correzione(rel, n, riga, nuova, "unpinned-action",
                              tr("{tag} oggi e' il commit {sha}: stesso codice, non cambia piu' da solo",
                                 tag=m.group("tag"), sha=sha[:12])))
    return out


def _requisiti(rel, righe, ris: Risolutori, note) -> list[Correzione]:
    out = []
    for n, riga in enumerate(righe, 1):
        testo = riga.split("#")[0].strip()
        m = _REQ.match(testo)
        if not testo or not m:
            continue
        versione = ris.versione_installata(m.group("name"))
        if not versione:
            note.append(tr("{rel}:{n}: {nome}: non installato nell'ambiente del progetto, versione "
                           "sconosciuta: lasciato com'e'", rel=rel, n=n, nome=m.group("name")))
            continue
        marker = f" {m.group('marker')}" if m.group("marker") else ""
        commento = riga[len(riga.split("#")[0]):] if "#" in riga else ""
        nuova = f"{m.group('name')}{m.group('extras') or ''}=={versione}{marker}" + (f"  {commento}" if commento else "")
        out.append(Correzione(rel, n, riga, nuova, "unpinned-requirement",
                              tr("la versione installata nell'ambiente del progetto e' {versione}", versione=versione)))
    return out


def _immagini(rel, righe, ris: Risolutori, note, pattern, regola) -> list[Correzione]:
    from tcv.tools.supplychain import _unpinned_image

    out, stadi = [], set()
    for n, riga in enumerate(righe, 1):
        m = pattern.match(riga)
        if not m:
            continue
        image = m.group("image")
        alias = re.search(r"\s+AS\s+(\S+)", m.group("rest") or "", re.I)
        if image.lower() in stadi:
            continue
        if alias:
            stadi.add(alias.group(1).lower())
        if not _unpinned_image(image):
            continue
        digest = ris.digest_immagine(image)
        if not digest:
            note.append(tr("{rel}:{n}: {image}: digest non trovato (solo Docker Hub), lasciato com'e'",
                           rel=rel, n=n, image=image))
            continue
        fissa = image if ":" in image.rsplit("/", 1)[-1] else f"{image}:latest"
        out.append(Correzione(rel, n, riga, f"{m.group('pre')}{fissa}@{digest}{m.group('rest')}", regola,
                              tr("{fissa} oggi e' {digest}…: la stessa immagine a ogni build",
                                 fissa=fissa, digest=digest[:19])))
    return out


# ----------------------------------------------------------------- uso
def _nel_progetto(root: Path, file: str) -> Path | None:
    """Il percorso di un file della correzione, solo se sta dentro il progetto."""
    base = root.resolve()
    path = (base / file).resolve()
    if not path.is_relative_to(base):
        return None
    return path


def diff(root: Path, correzioni: list[Correzione]) -> str:
    righe: list[str] = []
    nuovi = testi_nuovi(root, correzioni)
    for file in sorted(nuovi):
        path = _nel_progetto(root, file)
        prima = _righe(path) if path else []
        righe += difflib.unified_diff(prima, righe_di(nuovi[file]), f"a/{file}", f"b/{file}", lineterm="")
    for c in correzioni:
        if c.comando:
            dove = f" (in {c.cartella})" if c.cartella else ""
            righe.append(f"$ {' '.join(c.comando)}{dove}   # {c.motivo}")
    return "\n".join(righe)


def _con_le_correzioni(originali: list[str], correzioni: list[Correzione], crlf: bool) -> list[str]:
    """Le righe del file con le correzioni applicate. Si applica solo una correzione le cui righe sono ancora
    `prima`; due correzioni sulle stesse righe: vale la prima (l'altra si rifa' al giro dopo). Le aggiunte dopo
    una riga sostituita da un'altra correzione su piu' righe si saltano."""
    def testo(c: Correzione) -> str:
        return c.dopo.replace("\n", "\r\n") if crlf else c.dopo

    sostituzioni: dict[int, tuple[int, str]] = {}   # inizio (da 0) -> (fine esclusa, testo nuovo)
    occupate: set[int] = set()
    aggiunte: dict[int, list[str]] = {}             # prima della riga (da 0) -> testi, cioe' dopo la riga `riga`
    visti: set[str] = set()
    for c in correzioni:
        if c.id in visti:
            continue  # la stessa correzione due volte (lo stesso import aggiunto da due correzioni)
        visti.add(c.id)
        n = max(1, c.righe)
        if c.dopo_la_riga:
            if 0 < c.riga <= len(originali) and originali[c.riga - 1] == c.prima:
                aggiunte.setdefault(c.riga, []).insert(0, testo(c))  # come prima: la piu' recente sopra
            continue
        if c.riga <= 0 or c.riga - 1 + n > len(originali):
            continue
        intervallo = range(c.riga - 1, c.riga - 1 + n)
        if "\n".join(originali[intervallo.start:intervallo.stop]) != c.prima.replace("\r\n", "\n") \
                or any(i in occupate for i in intervallo):
            continue
        occupate.update(intervallo)
        sostituzioni[intervallo.start] = (intervallo.stop, testo(c))
    out: list[str] = []
    i = 0
    while True:
        out += aggiunte.get(i, [])
        if i >= len(originali):
            return out
        if i in sostituzioni:
            fine, nuovo = sostituzioni[i]
            out.append(nuovo)
            i = fine
            continue
        out.append(originali[i])
        i += 1


def da_testi(rel: str, prima: str, dopo: str, regola: str, motivo: str, sicura: bool = True) -> list[Correzione]:
    """Le correzioni che portano il testo `prima` del file `rel` a `dopo`, un pezzo cambiato per correzione (cosi'
    ognuna si vede e si sceglie da sola). Una riga aggiunta o tolta porta con se' la riga sopra (o sotto), perche'
    una correzione sostituisce sempre righe di oggi con altre righe."""
    a = righe_di(prima)
    b = righe_di(dopo)
    pezzi: list[tuple[int, int, int, int]] = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        if i1 == i2 or j1 == j2:  # solo aggiunte o solo tolte: con una riga uguale accanto
            if i1 > 0:
                i1, j1 = i1 - 1, j1 - 1
            elif i2 < len(a):
                i2, j2 = i2 + 1, j2 + 1
            else:  # file vuoto, o tolto tutto: il file intero
                return [Correzione(rel, 0, prima, dopo, regola, motivo, sicura=sicura)]
        if pezzi and i1 < pezzi[-1][1]:  # la riga accanto e' gia' del pezzo prima: un pezzo solo
            p1, _p2, q1, _q2 = pezzi[-1]
            pezzi[-1] = (p1, i2, q1, j2)
        else:
            pezzi.append((i1, i2, j1, j2))
    return [Correzione(rel, i1 + 1, "\n".join(a[i1:i2]), "\n".join(b[j1:j2]), regola, motivo, righe=i2 - i1,
                       sicura=sicura) for i1, i2, j1, j2 in pezzi]


def testi_nuovi(root: Path, correzioni: list[Correzione]) -> dict[str, str]:
    """File -> nuovo contenuto. Una correzione la cui riga e' cambiata nel frattempo si salta."""
    out: dict[str, str] = {}
    correzioni = [x for c in correzioni for x in (c, *c.anche)]
    for file in sorted({c.file for c in correzioni if not c.comando}):
        path = _nel_progetto(root, file)
        if path is None:
            continue  # fuori dal progetto: mai
        raw = path.read_bytes() if path.is_file() else b""  # un file nuovo (un .gitignore che non c'era)
        crlf = b"\r\n" in raw
        testo = raw.decode("utf-8")
        intero = next((c for c in correzioni if c.file == file and c.riga == 0 and not c.comando), None)
        if intero is not None:  # il file intero (un JSON riscritto)
            if testo.replace("\r\n", "\n") == intero.prima.replace("\r\n", "\n"):
                nuovo = intero.dopo.replace("\r\n", "\n")
                out[file] = nuovo.replace("\n", "\r\n") if crlf else nuovo
            continue
        righe = _con_le_correzioni(righe_di(testo), [c for c in correzioni if c.file == file and not c.comando],
                                   crlf)
        nuovo = ("\r\n" if crlf else "\n").join(righe) + ("\r\n" if crlf else "\n") if testo.endswith(("\n", "\r")) \
            else ("\r\n" if crlf else "\n").join(righe)
        if nuovo != testo:
            out[file] = nuovo
    return out


def esegui_comandi(root: Path, correzioni: list[Correzione]) -> list[str]:
    """Lancia i comandi delle correzioni (dopo applica). Restituisce una riga di esito per comando."""
    esiti = []
    for c in correzioni:
        if not c.comando:
            continue
        exe = which(c.comando[0])
        mostra = " ".join(c.comando)
        if not exe:
            esiti.append(tr("da lanciare a mano (manca {programma}): {comando}", programma=c.comando[0], comando=mostra))
            continue
        res = run([exe, *c.comando[1:]], cwd=root / c.cartella if c.cartella else root, timeout=900)
        esiti.append(f"{mostra}: " + (tr("fatto") if res.returncode == 0 else
                                       tr("errore {codice}: {testo}", codice=res.returncode,
                                          testo=(res.stderr or res.stdout).strip()[-300:])))
    return esiti


def applica(root: Path, correzioni: list[Correzione]) -> list[str]:
    scritti = []
    for file, testo in testi_nuovi(root, correzioni).items():
        path = _nel_progetto(root, file)
        if path is None:
            continue
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(testo)
        os.replace(tmp, path)
        scritti.append(file)
    return scritti
