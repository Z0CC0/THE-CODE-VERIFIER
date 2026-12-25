"""Built-in supply-chain checks (no external tool needed)."""

from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.tools.base import Tool
from tcv.lingua import M_, N_

_REQ_SKIP = re.compile(r"^\s*(#|-r|-c|--|-e|$)")
_PINNED = re.compile(r"===?\s*[\w.*+!-]+")
_USES = re.compile(r"^[ \t]*-?[ \t]*uses:[ \t]*([^\s#]+)", re.M)  # [ \t]: \s andrebbe a capo e sbaglierebbe la riga
_UFFICIALI = ("actions/", "github/")  # le azioni di GitHub stesso
_SHA = re.compile(r"@[0-9a-f]{40}$")
# FROM [--platform=...] image [AS name]
_FROM = re.compile(r"^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", re.M | re.I)
_COMPOSE_IMAGE = re.compile(r"^\s*image:\s*[\"']?([^\s\"'#]+)", re.M)

# manifest -> lockfiles that pin it (lockfile may live in a parent folder: workspaces)
_LOCK_FOR = {
    "package.json": ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock",
                     "npm-shrinkwrap.json"),
    "Cargo.toml": ("Cargo.lock",),
    "composer.json": ("composer.lock",),
    "Gemfile": ("Gemfile.lock",),
    "go.mod": ("go.sum",),
    "Pipfile": ("Pipfile.lock",),
}


class SupplyChain(Tool):
    name = "supplychain"
    description = (N_("Controlli interni: versioni non fissate, lockfile mancanti, azioni CI e immagini Docker "
                   "non bloccate"))
    builtin = True
    cacheable = True

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        read = lambda rel: (ctx.root / rel).read_text(encoding="utf-8", errors="replace")
        out: list[Finding] = []
        compose = set(ctx.iac.get("compose", []))
        for rel in ctx.scan_files:
            name = PurePosixPath(rel).name
            if name.startswith("requirements") and name.endswith(".txt"):
                out += check_requirements(rel, read(rel))
            elif is_workflow(rel):
                out += check_workflow(rel, read(rel))
            elif name == "Dockerfile" or name.endswith(".Dockerfile") or name.startswith("Dockerfile."):
                out += check_dockerfile(rel, read(rel))
            elif rel in compose:
                out += check_compose(rel, read(rel))
        out += check_lockfiles(ctx)
        out += controlla_lockfile(ctx)
        out += controlla_indici(ctx)
        out += controlla_attesa(ctx)
        return out, ""


def is_workflow(rel: str) -> bool:
    """A GitHub Actions workflow, or the action.yml of a composite action."""
    name = PurePosixPath(rel).name
    return (rel.startswith(".github/workflows/") and name.endswith((".yml", ".yaml"))) or name in ("action.yml",
                                                                                                    "action.yaml")


def check_requirements(rel: str, text: str) -> list[Finding]:
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        if _REQ_SKIP.match(line) or "@" in line or "://" in line:
            continue
        spec = line.split("#")[0].split(";")[0].strip()
        if spec and not _PINNED.search(spec):
            out.append(Finding(
                tool="supplychain", rule_id="unpinned-requirement",
                message=M_("Versione non fissata: '{spec}' (usare ==)", spec=spec),
                severity=Severity.LOW, category=Category.SUPPLY_CHAIN,
                path=rel, line=i, cwe=["CWE-1104"],
            ))
    return out


def check_workflow(rel: str, text: str) -> list[Finding]:
    out = []
    for m in _USES.finditer(text):
        ref = m.group(1).strip("'\"")
        if ref.startswith("./") or ref.startswith("docker://"):
            continue
        if not _SHA.search(ref):
            line = text.count("\n", 0, m.start(1)) + 1
            ufficiale = ref.lower().startswith(_UFFICIALI)
            out.append(Finding(
                tool="supplychain", rule_id="unpinned-action",
                message=(M_("Azione CI non bloccata a uno SHA: {ref} (azione di GitHub stesso); tcv fix la blocca "
                            "allo SHA di oggi", ref=ref) if ufficiale else
                         M_("Azione CI non bloccata a uno SHA: {ref}: chi controlla quel repository puo' cambiare il "
                            "codice che gira nella tua CI, con i suoi segreti (come tj-actions/changed-files nel "
                            "2025); tcv fix la blocca allo SHA di oggi", ref=ref)),
                severity=Severity.LOW if ufficiale else Severity.MEDIUM, category=Category.SUPPLY_CHAIN,
                path=rel, line=line, cwe=["CWE-829", "CWE-1357"],
            ))
    return out


def _unpinned_image(image: str) -> bool:
    if image.lower() == "scratch" or "@sha256:" in image or "$" in image:
        return False
    tag = image.rsplit("/", 1)[-1].partition(":")[2]
    return not tag or tag == "latest"


def check_dockerfile(rel: str, text: str) -> list[Finding]:
    out = []
    stages: set[str] = set()
    for m in _FROM.finditer(text):
        image, alias = m.group(1), m.group(2)
        if image.lower() in stages:  # FROM builder: an earlier stage of this file
            if alias:
                stages.add(alias.lower())
            continue
        if alias:
            stages.add(alias.lower())
        if _unpinned_image(image):
            line = text.count("\n", 0, m.start()) + 1
            out.append(Finding(
                tool="supplychain", rule_id="unpinned-base-image",
                message=M_("Immagine base senza versione fissa: {immagine}", immagine=image),
                severity=Severity.LOW, category=Category.SUPPLY_CHAIN,
                path=rel, line=line, cwe=["CWE-1104"],
            ))
    return out


def check_compose(rel: str, text: str) -> list[Finding]:
    out = []
    for m in _COMPOSE_IMAGE.finditer(text):
        image = m.group(1)
        if _unpinned_image(image):
            out.append(Finding(
                tool="supplychain", rule_id="unpinned-compose-image",
                message=M_("Immagine senza versione fissa nel file compose: {immagine}", immagine=image),
                severity=Severity.LOW, category=Category.SUPPLY_CHAIN,
                path=rel, line=text.count("\n", 0, m.start()) + 1, cwe=["CWE-1104"],
            ))
    return out


def _needs_lock(ctx: ProjectContext, rel: str, name: str) -> bool:
    """False for manifests that legitimately have nothing to lock."""
    try:
        text = (ctx.root / rel).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    if name in ("package.json", "composer.json"):
        try:
            data = json.loads(text)
        except ValueError:
            return True
        keys = ("dependencies", "devDependencies") if name == "package.json" else ("require", "require-dev")
        return bool(isinstance(data, dict) and any(data.get(k) for k in keys))
    if name == "go.mod":
        return re.search(r"^\s*require\b", text, re.M) is not None
    if name == "Cargo.toml":
        # Library crates legitimately omit Cargo.lock; only flag binaries.
        return "[[bin]]" in text or (ctx.root / rel).parent.joinpath("src", "main.rs").exists()
    return True


def check_lockfiles(ctx: ProjectContext) -> list[Finding]:
    out = []
    present = {PurePosixPath(p).as_posix() for p in ctx.lockfiles}
    for rel in ctx.files:
        p = PurePosixPath(rel)
        locks = _LOCK_FOR.get(p.name)
        if p.name == "pyproject.toml":
            try:
                text = (ctx.root / rel).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if "[tool.poetry]" not in text:
                continue
            locks = ("poetry.lock",)
        if not locks:
            continue
        dirs = {p.parent, *p.parents}  # lockfile may live at a workspace root
        if any((d / l).as_posix() in present for d in dirs for l in locks):
            continue
        if not _needs_lock(ctx, rel, p.name):
            continue
        out.append(Finding(
            tool="supplychain", rule_id="missing-lockfile",
            message=M_("Nessun lockfile per {file} ({lock}): le dipendenze possono cambiare a ogni installazione",
                       file=rel, lock=" / ".join(locks[:3])),
            severity=Severity.LOW, category=Category.SUPPLY_CHAIN,
            path=rel, cwe=["CWE-1104"],
        ))
    return out



# --------------------------------------------------------- lockfile alterati, indici non ufficiali
_NPM_UFFICIALI = ("registry.npmjs.org", "registry.yarnpkg.com")
_PYPI_UFFICIALI = ("pypi.org", "files.pythonhosted.org", "pypi.python.org")
_INTEGRITA = re.compile(r"^(sha512|sha384|sha256|sha1)-[A-Za-z0-9+/]+=*$")
_URL = re.compile(r"^(?P<schema>[a-z][a-z0-9+.-]*):(?://(?:[^@/]*@)?(?P<host>[^/:?#]+))?", re.I)


def _origine(url: str, ufficiali: tuple[str, ...]) -> str | None:
    """None se l'indirizzo e' del registro ufficiale (o un file locale); altrimenti il tipo: http, git, host."""
    url = url.strip().strip("'\"")
    m = _URL.match(url)
    if not m:
        return None
    schema, host = m.group("schema").lower(), (m.group("host") or "").lower()
    if schema in ("file", "link", "workspace", "portal", "patch"):
        return None
    if schema.startswith("git") or schema in ("github", "gitlab", "bitbucket") or host == "codeload.github.com":
        return "git"
    if schema == "http":
        return "http"
    if schema == "https" and host and host not in ufficiali:
        return host
    return None


def _di_prova(ctx: ProjectContext, rel: str) -> bool:
    """Un lockfile dei collaudi o degli esempi: non e' quello che il progetto installa."""
    return ctx.is_test_path(rel) or ctx.is_example_path(rel)


def _riga_di(testo: str, pezzo: str) -> int | None:
    i = testo.find(pezzo)
    return testo.count("\n", 0, i) + 1 if i >= 0 else None


_PERCHE_ORIGINE = {
    "http": (M_("da un indirizzo http senza cifratura: chi sta sulla rete puo' sostituire il pacchetto con uno "
                "malevolo"), Severity.HIGH),
    "git": (M_("da un repository git invece che dal registro: non passa dai controlli del registro e chi controlla "
               "il repository decide il codice; va bene se e' voluto e fissato a un commit"), Severity.LOW),
}


def _nomi_esempi(esempi: list[tuple[str, str]]):
    """I primi tre nomi, e quanti altri ce ne sono."""
    return ", ".join(n for n, _ in esempi[:3]) + (M_(" e altri {n}", n=len(esempi) - 3) if len(esempi) > 3 else "")


def _avviso_origine(rel: str, testo: str, origine: str, esempi: list[tuple[str, str]]) -> Finding:
    perche, sev = _PERCHE_ORIGINE.get(origine, (
        M_("dal sito {sito} invece che dal registro ufficiale: va bene solo se e' un registro privato voluto; un "
           "lockfile modificato per scaricare da un altro sito e' un modo di infilare codice malevolo", sito=origine),
        Severity.MEDIUM))
    nomi = _nomi_esempi(esempi)
    messaggio = (M_("{file}: 1 pacchetto ({nomi}) scaricato {perche}", file=rel, nomi=nomi, perche=perche)
                 if len(esempi) == 1 else
                 M_("{file}: {n} pacchetti ({nomi}) scaricati {perche}", file=rel, n=len(esempi), nomi=nomi,
                    perche=perche))
    return Finding(
        tool="supplychain", rule_id="lockfile-fuori-registro", severity=sev, category=Category.SUPPLY_CHAIN,
        path=rel, line=_riga_di(testo, esempi[0][1]), cwe=["CWE-494", "CWE-829"], message=messaggio)


def _avviso_integrita(rel: str, testo: str, senza: list[tuple[str, str]], totale: int) -> Finding:
    nomi = _nomi_esempi(senza)
    messaggio = (M_("{file}: 1 pacchetto su {totale} ({nomi}) senza impronta di integrita' valida, mentre gli altri "
                    "ce l'hanno: il gestore non puo' controllare che il file scaricato sia quello di quando il "
                    "lockfile e' stato scritto (puo' essere un lockfile ritoccato)", file=rel, totale=totale,
                    nomi=nomi) if len(senza) == 1 else
                 M_("{file}: {n} pacchetti su {totale} ({nomi}) senza impronta di integrita' valida, mentre gli "
                    "altri ce l'hanno: il gestore non puo' controllare che il file scaricato sia quello di quando il "
                    "lockfile e' stato scritto (puo' essere un lockfile ritoccato)", file=rel, n=len(senza),
                    totale=totale, nomi=nomi))
    return Finding(
        tool="supplychain", rule_id="lockfile-senza-integrita", severity=Severity.MEDIUM,
        category=Category.SUPPLY_CHAIN, path=rel, line=_riga_di(testo, senza[0][1]), cwe=["CWE-353", "CWE-494"],
        message=messaggio)


def _voci_v1(d: dict, base: str = ""):
    """Le voci di un package-lock con lockfileVersion 1 (dipendenze annidate), come le scrive la versione 2."""
    for nome, info in d.items():
        if isinstance(info, dict):
            yield f"{base}node_modules/{nome}", info
            yield from _voci_v1(info.get("dependencies") or {}, f"{base}node_modules/{nome}/")


def _voci_package_lock(dati: dict) -> dict:
    voci = dati.get("packages") or {}
    if not voci and isinstance(dati.get("dependencies"), dict):  # lockfileVersion 1
        voci = dict(_voci_v1(dati["dependencies"]))
    return voci


def _voce_esclusa(percorso: str, info) -> bool:
    """La radice, i collegamenti e i pacchetti inclusi in un altro: non vengono scaricati da soli."""
    return (not percorso or not isinstance(info, dict) or bool(info.get("link") or info.get("bundled")
                                                                or info.get("inBundle")))


def _integrita_valida(integrita: str) -> bool:
    return bool(integrita) and all(_INTEGRITA.match(x) for x in integrita.split())


def _da_package_lock(testo: str) -> tuple[list[tuple[str, str, str]], list[tuple[str, str]], int]:
    """(voci fuori dal registro (nome, origine, pezzo), voci senza integrita' (nome, pezzo), voci dal registro)."""
    dati = json.loads(testo)
    fuori, senza, dal_registro = [], [], 0
    for percorso, info in _voci_package_lock(dati).items():
        if _voce_esclusa(percorso, info):
            continue
        nome = percorso.rsplit("node_modules/", 1)[-1]
        resolved = str(info.get("resolved") or "")
        if not resolved:
            continue
        origine = _origine(resolved, _NPM_UFFICIALI)
        if origine:
            fuori.append((nome, origine, resolved))
            continue
        dal_registro += 1
        if not _integrita_valida(str(info.get("integrity") or "")):
            senza.append((nome, resolved))
    return fuori, senza, dal_registro


_PNPM_PACCHETTO = re.compile(r"^  '?(?P<nome>(?:@[^/@\s]+/)?[^@\s'/]+)@.+?'?:\s*$")


def _da_pnpm_lock(testo: str) -> tuple[list[tuple[str, str, str]], list[tuple[str, str]], int]:
    fuori, senza, dal_registro = [], [], 0
    sezione, nome = None, None
    for r in testo.splitlines():
        if r and not r.startswith(" "):
            sezione = r.rstrip(":").strip()
            continue
        if sezione != "packages":
            continue
        m = _PNPM_PACCHETTO.match(r)
        if m:
            nome = m.group("nome")
            continue
        s = re.match(r"^    resolution:\s*\{(?P<dentro>.*)\}\s*$", r)
        if not (s and nome):
            continue
        campi = dict(re.findall(r"(\w+):\s*([^,]+?)\s*(?:,|$)", s.group("dentro")))
        tarball, repo = campi.get("tarball", ""), campi.get("repo", "")
        if campi.get("type") == "git" or repo:
            fuori.append((nome, "git", r.strip()))
        elif tarball and (origine := _origine(tarball, _NPM_UFFICIALI)):
            fuori.append((nome, origine, r.strip()))
        elif "directory" in campi:
            continue
        else:
            dal_registro += 1
            if not _INTEGRITA.match(campi.get("integrity", "").strip("'\"")):
                senza.append((nome, r.strip()))
    return fuori, senza, dal_registro


def _da_yarn_lock(testo: str) -> tuple[list[tuple[str, str, str]], list[tuple[str, str]], int]:
    fuori, senza, dal_registro = [], [], 0
    for blocco in re.split(r"\n(?=\S)", testo):
        intestazione = blocco.split("\n", 1)[0].strip().rstrip(":").strip('"')
        if not intestazione or intestazione.startswith(("#", "__metadata")):
            continue
        nome = re.split(r"(?<!^)@", intestazione.split(",")[0].strip().strip('"'), maxsplit=1)[0]
        resolved = re.search(r'^\s+resolved "?([^"\s]+)"?', blocco, re.M)
        risoluzione = re.search(r'^\s+resolution: "?([^"\n]+)"?', blocco, re.M)  # yarn 2+
        if resolved:
            origine = _origine(resolved.group(1), _NPM_UFFICIALI)
            if origine:
                fuori.append((nome, origine, resolved.group(1)))
                continue
            dal_registro += 1
            integrita = re.search(r'^\s+integrity "?([^"\s]+)"?', blocco, re.M)
            if not integrita or not _INTEGRITA.match(integrita.group(1)):
                senza.append((nome, resolved.group(1)))
        elif risoluzione:
            dove = risoluzione.group(1).split("@", 2)[-1] if "@" in risoluzione.group(1) else ""
            if dove.startswith(("git", "https://github.com", "http")) or "#commit=" in dove:
                fuori.append((nome, "http" if dove.startswith("http:") else "git", risoluzione.group(1)))
    return fuori, senza, dal_registro


def _fuori_uv(nome: str, sorgente: dict) -> list[tuple[str, str, str]]:
    fuori = []
    if "git" in sorgente:
        fuori.append((nome, "git", str(sorgente["git"])))
    for chiave in ("registry", "url"):
        if sorgente.get(chiave) and (o := _origine(str(sorgente[chiave]), _PYPI_UFFICIALI)):
            fuori.append((nome, o, str(sorgente[chiave])))
    return fuori


def _fuori_poetry(nome: str, sorgente: dict) -> list[tuple[str, str, str]]:
    """poetry.lock: [package.source] type = legacy | git | url | file | directory"""
    tipo, url = str(sorgente.get("type") or ""), str(sorgente.get("url") or "")
    if tipo == "git":
        return [(nome, "git", url)]
    if tipo in ("legacy", "url", "") and url and (o := _origine(url, _PYPI_UFFICIALI)):
        return [(nome, o, url)]
    return []


def _da_lock_python(testo: str, rel: str) -> list[tuple[str, str, str]]:
    """uv.lock e poetry.lock: pacchetti presi da un indice diverso da PyPI, da git o da un indirizzo http."""
    import tomllib
    fuori = []
    leggi = _fuori_uv if rel.endswith("uv.lock") else _fuori_poetry
    for pkg in tomllib.loads(testo).get("package") or []:
        if not isinstance(pkg, dict):
            continue
        nome = str(pkg.get("name") or "?")
        sorgente = pkg.get("source") or {}
        if isinstance(sorgente, dict):
            fuori += leggi(nome, sorgente)
    return fuori


def controlla_lockfile(ctx: ProjectContext) -> list[Finding]:
    """Lockfile ritoccati: pacchetti scaricati da fuori del registro ufficiale (http, git, altri siti) o, quando gli
    altri ce l'hanno, senza impronta di integrita'. Un avviso per lockfile e per tipo di origine."""
    out: list[Finding] = []
    for rel in ctx.lockfiles:
        nome = PurePosixPath(rel).name
        if _di_prova(ctx, rel):
            continue
        try:
            testo = (ctx.root / rel).read_text(encoding="utf-8", errors="replace")
            if nome in ("package-lock.json", "npm-shrinkwrap.json"):
                fuori, senza, dal_registro = _da_package_lock(testo)
            elif nome == "pnpm-lock.yaml":
                fuori, senza, dal_registro = _da_pnpm_lock(testo)
            elif nome == "yarn.lock":
                fuori, senza, dal_registro = _da_yarn_lock(testo)
            elif nome in ("uv.lock", "poetry.lock"):
                fuori, senza, dal_registro = _da_lock_python(testo, rel), [], 0
            else:
                continue
        except (OSError, ValueError, AttributeError, TypeError):
            continue
        per_origine: dict[str, list[tuple[str, str]]] = {}
        for n, origine, pezzo in fuori:
            per_origine.setdefault(origine, []).append((n, pezzo))
        out += [_avviso_origine(rel, testo, o, esempi) for o, esempi in sorted(per_origine.items())]
        # integrita' assente: solo se la maggior parte delle voci ce l'ha (i lockfile molto vecchi non la scrivono)
        if senza and dal_registro - len(senza) >= max(len(senza), 1) * 4:
            out.append(_avviso_integrita(rel, testo, senza, dal_registro))
    return out


_PIP_INDICE = re.compile(r"(?P<opz>--extra-index-url|--index-url|-i)(?:\s+|=)(?P<url>['\"]?[^\s'\"]+)")
_PIP_CONF = re.compile(r"^\s*(?P<opz>extra-index-url|index-url)\s*[=:]\s*(?P<url>\S+)", re.M)
_ENV_INDICE = re.compile(r"(?P<opz>PIP_EXTRA_INDEX_URL|PIP_INDEX_URL|UV_EXTRA_INDEX_URL|UV_INDEX_URL)\s*[=:]\s*"
                         r"(?P<url>['\"]?[^\s'\"]+)")


def _avviso_indice(rel: str, riga: int, opzione: str, url: str) -> Finding | None:
    url = url.strip("'\"")
    origine: str | None = "variabile"  # una variabile: l'indirizzo vero non si vede qui
    if "$" not in url and "{" not in url:
        origine = _origine(url, _PYPI_UFFICIALI)
        if origine is None and not url.startswith(("http", "git")):
            return None
    extra = "extra" in opzione.lower()
    if origine is None:
        return None
    if origine == "http":
        sev, perche = Severity.HIGH, M_("senza cifratura (http): chi sta sulla rete puo' sostituire i pacchetti")
    elif extra:
        sev, perche = Severity.MEDIUM, M_("aggiunto a PyPI: pip prende la versione piu' alta fra i due indici, quindi "
                                          "chiunque pubblichi su PyPI un pacchetto con lo stesso nome di uno privato "
                                          "e una versione piu' alta lo fa installare al posto suo (dependency "
                                          "confusion)")
    else:
        sev, perche = Severity.LOW, M_("al posto di PyPI: va bene se e' un indice voluto; i pacchetti arrivano da "
                                       "li' e non dal registro ufficiale")
    messaggio = M_("Indice di pacchetti Python non ufficiale ({opzione} {url}) {perche}", opzione=opzione, url=url,
                   perche=perche)
    if extra and origine != "http":
        return _indice("indice-extra", sev, rel, riga, messaggio)
    return _indice("indice-non-ufficiale", sev, rel, riga, messaggio)


def _indice(regola: str, sev: Severity, rel: str, riga: int, messaggio: str) -> Finding:
    return Finding(tool="supplychain", rule_id=regola, severity=sev, category=Category.SUPPLY_CHAIN, path=rel,
                   line=riga, cwe=["CWE-427", "CWE-829"], message=messaggio)


def _file_con_indici(rel: str) -> tuple[bool, bool] | None:
    """(requirements, pip.conf) se il file puo' nominare un indice di pacchetti Python, altrimenti None."""
    nome = PurePosixPath(rel).name
    requisiti = nome.startswith("requirements") and nome.endswith((".txt", ".in"))
    conf = nome in ("pip.conf", "pip.ini")
    docker = nome == "Dockerfile" or nome.endswith(".Dockerfile") or nome.startswith("Dockerfile.")
    if not (requisiti or conf or docker or is_workflow(rel)):
        return None
    return requisiti, conf


def _avvisi_indici(rel: str, testo: str, requisiti: bool, conf: bool) -> list[Finding]:
    out: list[Finding] = []
    schemi = [_PIP_CONF] if conf else [_PIP_INDICE, _ENV_INDICE]
    visti = set()
    for schema in schemi:
        for m in schema.finditer(testo):
            riga_testo = testo[testo.rfind("\n", 0, m.start()) + 1:testo.find("\n", m.start()) % (len(testo) + 1)]
            if m.group("opz") == "-i" and not (requisiti or "pip" in riga_testo):
                continue
            riga = testo.count("\n", 0, m.start()) + 1
            f = _avviso_indice(rel, riga, m.group("opz"), m.group("url"))
            if f and (riga, f.rule_id) not in visti:
                visti.add((riga, f.rule_id))
                out.append(f)
    return out


def controlla_indici(ctx: ProjectContext) -> list[Finding]:
    """--extra-index-url / --index-url in requirements, pip.conf, Dockerfile, workflow: pacchetti da indici non
    ufficiali, con il rischio di dependency confusion per gli indici aggiunti."""
    out: list[Finding] = []
    for rel in ctx.scan_files:
        tipo = _file_con_indici(rel)
        if tipo is None:
            continue
        try:
            testo = (ctx.root / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        out += _avvisi_indici(rel, testo, *tipo)
    return out


# ------------------------------------------------------- tempo d'attesa per le versioni nuove
GIORNI_ATTESA = 7


def _leggi(ctx: ProjectContext, rel: str) -> str | None:
    try:
        return (ctx.root / rel).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _versione_pnpm(ctx: ProjectContext, cartella: str) -> int | None:
    """La versione principale di pnpm dichiarata in package.json (packageManager: pnpm@10.18.0)."""
    testo = _leggi(ctx, f"{cartella}/package.json" if cartella else "package.json") or ""
    m = re.search(r'"packageManager"\s*:\s*"pnpm@(\d+)', testo)
    return int(m.group(1)) if m else None


def _attesa(rel: str, messaggio: str, sev: Severity = Severity.LOW, riga: int | None = None) -> Finding:
    return Finding(tool="supplychain", rule_id="dipendenze-senza-attesa", severity=sev, category=Category.SUPPLY_CHAIN,
                   path=rel, line=riga, cwe=["CWE-1357"], message=messaggio)


_PERCHE_ATTESA = M_("i pacchetti compromessi di solito vengono scoperti e ritirati nei primi giorni: aspettare "
                    "{giorni} giorni prima di installare una versione appena uscita evita la maggior parte degli "
                    "attacchi; tcv fix aggiunge la riga", giorni=GIORNI_ATTESA)


def _vicino(cartella: str, n: str) -> str:
    return f"{cartella}/{n}" if cartella else n


def _attesa_pnpm(ctx: ProjectContext, lock: str, cartella: str, file: set[str]) -> Finding | None:
    ws = _leggi(ctx, _vicino(cartella, "pnpm-workspace.yaml")) or ""
    npmrc = _leggi(ctx, _vicino(cartella, ".npmrc")) or ""
    if re.search(r"^minimumReleaseAge\s*:", ws, re.M) or re.search(r"^\s*minimum-release-age\s*=", npmrc, re.M):
        return None
    dove = _vicino(cartella, "pnpm-workspace.yaml") if ws else lock
    versione = _versione_pnpm(ctx, cartella)
    if versione is not None and versione >= 11:
        return _attesa(dove, M_("pnpm {versione} aspetta gia' un giorno prima di installare una versione nuova; con "
                                "minimumReleaseAge: {minuti} in pnpm-workspace.yaml aspetta {giorni} giorni: {perche}",
                                versione=versione, minuti=GIORNI_ATTESA * 1440, giorni=GIORNI_ATTESA,
                                perche=_PERCHE_ATTESA), Severity.INFO)
    return _attesa(dove, M_("pnpm senza minimumReleaseAge in pnpm-workspace.yaml installa anche le versioni uscite "
                            "un minuto fa: {perche}", perche=_PERCHE_ATTESA))


def _attesa_npm(ctx: ProjectContext, lock: str, cartella: str, file: set[str]) -> Finding | None:
    npmrc = _leggi(ctx, _vicino(cartella, ".npmrc")) or ""
    if re.search(r"^\s*(min-release-age|before)\s*=", npmrc, re.M):
        return None
    return _attesa(_vicino(cartella, ".npmrc") if _vicino(cartella, ".npmrc") in file else lock,
                   M_("npm senza min-release-age in .npmrc installa anche le versioni uscite un minuto fa "
                      "(min-release-age={giorni}, nelle versioni recenti di npm): {perche}", giorni=GIORNI_ATTESA,
                      perche=_PERCHE_ATTESA))


def _attesa_bun(ctx: ProjectContext, lock: str, cartella: str, file: set[str]) -> Finding | None:
    bunfig = _leggi(ctx, _vicino(cartella, "bunfig.toml")) or ""
    if re.search(r"^\s*minimumReleaseAge\s*=", bunfig, re.M):
        return None
    return _attesa(_vicino(cartella, "bunfig.toml") if bunfig else lock,
                   M_("bun senza minimumReleaseAge in bunfig.toml ([install], in secondi: {secondi}) installa anche "
                      "le versioni uscite un minuto fa: {perche}", secondi=GIORNI_ATTESA * 86400,
                      perche=_PERCHE_ATTESA))


def _attesa_uv(ctx: ProjectContext, lock: str, cartella: str, file: set[str]) -> Finding | None:
    testi = [_leggi(ctx, _vicino(cartella, "pyproject.toml")) or "", _leggi(ctx, _vicino(cartella, "uv.toml")) or ""]
    if any(re.search(r"^\s*exclude-newer\s*=", x, re.M) for x in testi):
        return None
    return _attesa(_vicino(cartella, "pyproject.toml") if testi[0] else lock,
                   M_("uv senza exclude-newer in [tool.uv] installa anche le versioni uscite un minuto fa "
                      "(exclude-newer = \"{giorni} days\"): {perche}", giorni=GIORNI_ATTESA, perche=_PERCHE_ATTESA))


# lockfile -> chi controlla se il suo gestore aspetta prima di installare le versioni nuove
_ATTESA_PER_LOCK = {"pnpm-lock.yaml": _attesa_pnpm, "package-lock.json": _attesa_npm,
                    "npm-shrinkwrap.json": _attesa_npm, "bun.lock": _attesa_bun, "bun.lockb": _attesa_bun,
                    "uv.lock": _attesa_uv}


def _attesa_dependabot(ctx: ProjectContext, rel: str, file: set[str]) -> Finding | None:
    testo = _leggi(ctx, rel) if rel in file else None
    if not testo:
        return None
    senza = []
    for m in re.finditer(r"^(\s*)-\s*package-ecosystem:\s*['\"]?([\w-]+)", testo, re.M):
        fine = re.search(r"^\s*-\s*package-ecosystem:", testo[m.end():], re.M)
        blocco = testo[m.end():m.end() + fine.start()] if fine else testo[m.end():]
        if not re.search(r"^\s+cooldown\s*:", blocco, re.M):
            senza.append((m.group(2), testo.count("\n", 0, m.start()) + 1))
    if not senza:
        return None
    return _attesa(rel, M_("Dependabot propone le versioni nuove appena escono ({ecosistemi} senza cooldown): con "
                           "cooldown: default-days: {giorni} aspetta {giorni} giorni (gli aggiornamenti di sicurezza "
                           "arrivano subito lo stesso)", ecosistemi=", ".join(e for e, _ in senza),
                           giorni=GIORNI_ATTESA), riga=senza[0][1])


def controlla_attesa(ctx: ProjectContext) -> list[Finding]:
    """Regola dipendenze-senza-attesa: il gestore di pacchetti installa anche le versioni uscite un minuto fa."""
    out: list[Finding] = []
    file = set(ctx.files)
    for lock in ctx.lockfiles:
        p = PurePosixPath(lock)
        controlla = _ATTESA_PER_LOCK.get(p.name)
        if controlla is None or _di_prova(ctx, lock):
            continue
        f = controlla(ctx, lock, "" if str(p.parent) == "." else str(p.parent), file)
        if f is not None:
            out.append(f)
    for rel in (".github/dependabot.yml", ".github/dependabot.yaml"):
        f = _attesa_dependabot(ctx, rel, file)
        if f is not None:
            out.append(f)
    return out
