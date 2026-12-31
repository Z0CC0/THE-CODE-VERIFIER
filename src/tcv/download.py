"""Strumenti scaricati da THE CODE VERIFIER stesso.

Per i programmi che pubblicano un eseguibile su GitHub, `tcv setup` puo'
scaricare l'ultima versione ufficiale in una cartella di THE CODE VERIFIER,
senza gestori di pacchetti e senza permessi di amministratore:

- solo dai repository scritti qui sotto (mai da un indirizzo letto altrove);
- solo file che GitHub accompagna con l'impronta SHA-256 (`digest`), che viene
  ricontrollata dopo lo scaricamento: un file diverso viene buttato;
- gli archivi si estraggono senza uscire dalla cartella dello strumento.

La cartella: TCV_TOOLS_DIR se impostata, altrimenti
%USERPROFILE%\\.the-code-verifier\\strumenti (Windows),
~/Library/Application Support/THE-CODE-VERIFIER/strumenti (macOS),
~/.local/share/the-code-verifier/strumenti (Linux).
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import platform
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from tcv import __version__
from tcv.lingua import N_, tr

API = "https://api.github.com/repos/{repo}/releases/latest"
MAX_BYTES = 400 * 1024 * 1024
MANIFEST = "strumenti.json"


@dataclass(frozen=True)
class Source:
    repo: str
    assets: dict[tuple[str, str], str]   # (sistema, architettura) -> regex del nome del file
    binary: str                           # nome dell'eseguibile, senza .exe
    needs: str | None = None              # programma che serve per farlo girare (java, php)
    prerelease: bool = False              # anche le versioni di prova (detekt: la stabile non ha l'impronta)
    galleria: str | None = None           # modulo del PowerShell Gallery (impronta SHA-512 nel feed)


SYSTEMS = [(o, a) for o in ("windows", "linux", "macos") for a in ("x64", "arm64")]


def _everywhere(pattern: str, systems=SYSTEMS) -> dict[tuple[str, str], str]:
    return {s: pattern for s in systems}


CATALOG: dict[str, Source] = {
    "gitleaks": Source("gitleaks/gitleaks", {
        ("windows", "x64"): r"gitleaks_[\d.]+_windows_x64\.zip",
        ("linux", "x64"): r"gitleaks_[\d.]+_linux_x64\.tar\.gz",
        ("linux", "arm64"): r"gitleaks_[\d.]+_linux_arm64\.tar\.gz",
        ("macos", "x64"): r"gitleaks_[\d.]+_darwin_x64\.tar\.gz",
        ("macos", "arm64"): r"gitleaks_[\d.]+_darwin_arm64\.tar\.gz",
    }, "gitleaks"),
    "trivy": Source("aquasecurity/trivy", {
        ("windows", "x64"): r"trivy_[\d.]+_windows-64bit\.zip",
        ("linux", "x64"): r"trivy_[\d.]+_Linux-64bit\.tar\.gz",
        ("linux", "arm64"): r"trivy_[\d.]+_Linux-ARM64\.tar\.gz",
        ("macos", "x64"): r"trivy_[\d.]+_macOS-64bit\.tar\.gz",
        ("macos", "arm64"): r"trivy_[\d.]+_macOS-ARM64\.tar\.gz",
    }, "trivy"),
    "osv-scanner": Source("google/osv-scanner", {
        ("windows", "x64"): r"osv-scanner_windows_amd64\.exe",
        ("linux", "x64"): r"osv-scanner_linux_amd64",
        ("linux", "arm64"): r"osv-scanner_linux_arm64",
        ("macos", "x64"): r"osv-scanner_darwin_amd64",
        ("macos", "arm64"): r"osv-scanner_darwin_arm64",
    }, "osv-scanner"),
    "hadolint": Source("hadolint/hadolint", {
        ("windows", "x64"): r"hadolint-[Ww]indows-x86_64\.exe",
        ("linux", "x64"): r"hadolint-[Ll]inux-x86_64",
        ("linux", "arm64"): r"hadolint-[Ll]inux-arm64",
        ("macos", "x64"): r"hadolint-(?:[Mm]ac[Oo][Ss]|[Dd]arwin)-x86_64",
        ("macos", "arm64"): r"hadolint-(?:[Mm]ac[Oo][Ss]|[Dd]arwin)-arm64",
    }, "hadolint"),
    "opengrep": Source("opengrep/opengrep", {
        ("windows", "x64"): r"opengrep_windows_x86\.zip",
        ("linux", "x64"): r"opengrep_linux_x86",
        ("linux", "arm64"): r"opengrep_linux_aarch64",
        ("macos", "x64"): r"opengrep_osx_x86",
        ("macos", "arm64"): r"opengrep_osx_arm64",
    }, "opengrep"),
    "shellcheck": Source("koalaman/shellcheck", {
        ("windows", "x64"): r"shellcheck-v[\d.]+\.zip",
        ("linux", "x64"): r"shellcheck-v[\d.]+\.linux\.x86_64\.tar\.gz",
        ("linux", "arm64"): r"shellcheck-v[\d.]+\.linux\.aarch64\.tar\.gz",
        ("macos", "x64"): r"shellcheck-v[\d.]+\.darwin\.x86_64\.tar\.gz",
        ("macos", "arm64"): r"shellcheck-v[\d.]+\.darwin\.aarch64\.tar\.gz",
    }, "shellcheck"),
    "golangci-lint": Source("golangci/golangci-lint", {
        ("windows", "x64"): r"golangci-lint-[\d.]+-windows-amd64\.zip",
        ("linux", "x64"): r"golangci-lint-[\d.]+-linux-amd64\.tar\.gz",
        ("linux", "arm64"): r"golangci-lint-[\d.]+-linux-arm64\.tar\.gz",
        ("macos", "x64"): r"golangci-lint-[\d.]+-darwin-amd64\.tar\.gz",
        ("macos", "arm64"): r"golangci-lint-[\d.]+-darwin-arm64\.tar\.gz",
    }, "golangci-lint", needs="go"),
    # Programmi Java e PHP: lo stesso file per ogni sistema, servono Java o PHP installati.
    "pmd": Source("pmd/pmd", _everywhere(r"pmd-dist-[\d.]+-bin\.zip"), "pmd", needs="java"),
    "spotbugs": Source("spotbugs/spotbugs", {
        **_everywhere(r"spotbugs-[\d.]+\.tgz"),
        **_everywhere(r"spotbugs-[\d.]+\.zip", [("windows", "x64"), ("windows", "arm64")]),
    }, "spotbugs", needs="java"),
    "phpstan": Source("phpstan/phpstan", _everywhere(r"phpstan\.phar", [s for s in SYSTEMS if s[0] != "windows"]),
                      "phpstan.phar", needs="php"),
    "psalm": Source("vimeo/psalm", _everywhere(r"psalm\.phar", [s for s in SYSTEMS if s[0] != "windows"]),
                    "psalm.phar", needs="php"),
    # cppcheck pubblica per Windows solo l'installatore .msi: TCV ne estrae i file (msiexec /a), senza installarlo
    "cppcheck": Source("cppcheck-opensource/cppcheck", {("windows", "x64"): r"cppcheck-[\d.]+-x64-Setup\.msi"}, "cppcheck"),
    "capa": Source("mandiant/capa", {
        ("windows", "x64"): r"capa-v[\d.]+-windows\.zip",
        ("linux", "x64"): r"capa-v[\d.]+-linux\.zip",
        ("linux", "arm64"): r"capa-v[\d.]+-linux-arm64\.zip",
        ("macos", "x64"): r"capa-v[\d.]+-macos\.zip",
        ("macos", "arm64"): r"capa-v[\d.]+-macos-arm64\.zip",
    }, "capa"),
    "zizmor": Source("zizmorcore/zizmor", {
        ("windows", "x64"): r"zizmor-x86_64-pc-windows-msvc\.zip",
        ("linux", "x64"): r"zizmor-x86_64-unknown-linux-gnu\.tar\.gz",
        ("linux", "arm64"): r"zizmor-aarch64-unknown-linux-gnu\.tar\.gz",
        ("macos", "x64"): r"zizmor-x86_64-apple-darwin\.tar\.gz",
        ("macos", "arm64"): r"zizmor-aarch64-apple-darwin\.tar\.gz",
    }, "zizmor"),
    "actionlint": Source("rhysd/actionlint", {
        ("windows", "x64"): r"actionlint_[\d.]+_windows_amd64\.zip",
        ("windows", "arm64"): r"actionlint_[\d.]+_windows_arm64\.zip",
        ("linux", "x64"): r"actionlint_[\d.]+_linux_amd64\.tar\.gz",
        ("linux", "arm64"): r"actionlint_[\d.]+_linux_arm64\.tar\.gz",
        ("macos", "x64"): r"actionlint_[\d.]+_darwin_amd64\.tar\.gz",
        ("macos", "arm64"): r"actionlint_[\d.]+_darwin_arm64\.tar\.gz",
    }, "actionlint"),
    "psscriptanalyzer": Source("PowerShell/PSScriptAnalyzer", _everywhere(r".*"), "PSScriptAnalyzer.psd1",
                               galleria="PSScriptAnalyzer"),
    # su Windows lo zip ufficiale ha solo swiftlint.exe, senza la toolchain di Swift (sourcekitdInProc.dll): TCV lo
    # lancia con --disable-sourcekit, e le sue regole (tools/mobile.py) non usano SourceKit
    "swiftlint": Source("realm/SwiftLint", {
        ("windows", "x64"): r"SwiftLint\.amd64\.zip",
        ("windows", "arm64"): r"SwiftLint\.arm64\.zip",
        ("linux", "x64"): r"swiftlint_linux_amd64\.zip",
        ("linux", "arm64"): r"swiftlint_linux_arm64\.zip",
        ("macos", "x64"): r"portable_swiftlint\.zip",
        ("macos", "arm64"): r"portable_swiftlint\.zip",
    }, "swiftlint"),
    # migrazioni SQL di PostgreSQL che bloccano il database (per macOS solo arm64)
    "squawk": Source("sbdchd/squawk", {
        ("windows", "x64"): r"squawk-windows-x64\.exe",
        ("linux", "x64"): r"squawk-linux-x64",
        ("linux", "arm64"): r"squawk-linux-arm64",
        ("macos", "arm64"): r"squawk-darwin-arm64",
    }, "squawk"),
    # link rotti nella documentazione
    "lychee": Source("lycheeverse/lychee", {
        ("windows", "x64"): r"lychee-x86_64-pc-windows-msvc\.zip",
        ("linux", "x64"): r"lychee-x86_64-unknown-linux-gnu\.tar\.gz",
        ("linux", "arm64"): r"lychee-aarch64-unknown-linux-gnu\.tar\.gz",
        ("macos", "x64"): r"lychee-x86_64-apple-darwin\.tar\.gz",
        ("macos", "arm64"): r"lychee-aarch64-apple-darwin\.tar\.gz",
    }, "lychee"),
    # la 1.23 (stabile) e' stata pubblicata senza impronta: si usa la 2.x, che ce l'ha
    "detekt": Source("detekt/detekt", _everywhere(r"detekt-cli-[\d.]+(?:-[a-z]+\.\d+)?-all\.jar"), "detekt",
                     needs="java", prerelease=True),
    # segreti verificati: chiede ai servizi se funzionano ancora (solo su richiesta, mai con --untrusted)
    "trufflehog": Source("trufflesecurity/trufflehog", {
        ("windows", "x64"): r"trufflehog_[\d.]+_windows_amd64\.tar\.gz",
        ("windows", "arm64"): r"trufflehog_[\d.]+_windows_arm64\.tar\.gz",
        ("linux", "x64"): r"trufflehog_[\d.]+_linux_amd64\.tar\.gz",
        ("linux", "arm64"): r"trufflehog_[\d.]+_linux_arm64\.tar\.gz",
        ("macos", "x64"): r"trufflehog_[\d.]+_darwin_amd64\.tar\.gz",
        ("macos", "arm64"): r"trufflehog_[\d.]+_darwin_arm64\.tar\.gz",
    }, "trufflehog"),
    "kube-linter": Source("stackrox/kube-linter", {
        ("windows", "x64"): r"kube-linter-windows\.tar\.gz",
        ("windows", "arm64"): r"kube-linter-windows_arm64\.tar\.gz",
        ("linux", "x64"): r"kube-linter-linux\.tar\.gz",
        ("linux", "arm64"): r"kube-linter-linux_arm64\.tar\.gz",
        ("macos", "x64"): r"kube-linter-darwin\.tar\.gz",
        ("macos", "arm64"): r"kube-linter-darwin_arm64\.tar\.gz",
    }, "kube-linter"),
}


class DownloadError(Exception):
    """Lo strumento non si puo' scaricare (rete, file mancante, impronta diversa)."""


def system() -> tuple[str, str]:
    if sys.platform.startswith("win"):
        os_name = "windows"
    elif sys.platform == "darwin":
        os_name = "macos"
    else:
        os_name = "linux"
    machine = platform.machine().lower()
    arch = "arm64" if machine in ("arm64", "aarch64") else "x64" if machine in ("x86_64", "amd64", "x64") else machine
    return os_name, arch


def tools_dir() -> Path:
    from tcv import luoghi
    return luoghi.strumenti()


def available(tool: str) -> bool:
    """Lo strumento si puo' scaricare per questo computer (e il programma che lo fa girare c'e')."""
    source = CATALOG.get(tool)
    return bool(source and system() in source.assets and (not source.needs or shutil.which(source.needs)))


def _manifest(root: Path | None = None) -> dict:
    """strumenti.json con i percorsi assoluti (nel file sono relativi alla cartella degli strumenti; quelli assoluti
    scritti fino alla 1.1.2 si ribasano se la cartella si e' spostata). `root`: un'altra cartella di strumenti, solo
    da leggere (luoghi.strumenti_in_lettura)."""
    from tcv import luoghi
    root = tools_dir() if root is None else root
    try:
        dati = json.loads((root / MANIFEST).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(dati, dict):
        return {}
    for tool, info in dati.items():
        if isinstance(info, dict) and isinstance(info.get("percorso"), str) and info["percorso"]:
            info["percorso"] = str(luoghi.assoluto(info["percorso"], root, segmento=tool))
    return dati


def _scrivi_manifest(manifest: dict) -> None:
    """Scrive strumenti.json con i percorsi relativi alla cartella degli strumenti, senza lasciarlo mai a meta'."""
    from tcv import luoghi
    root = tools_dir()
    su_disco = {tool: {**info, "percorso": luoghi.relativo(info["percorso"], root)}
                if isinstance(info, dict) and isinstance(info.get("percorso"), str) else info
                for tool, info in manifest.items()}
    root.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=root, prefix=f".{MANIFEST}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(su_disco, indent=2, ensure_ascii=False) + "\n")
        os.replace(tmp, root / MANIFEST)
    except OSError:
        Path(tmp).unlink(missing_ok=True)
        raise


def installed(root: Path | None = None) -> dict:
    """Strumento -> {versione, percorso, ...} di quelli scaricati e ancora presenti (nella cartella di lavoro, o in
    `root`)."""
    return {k: v for k, v in _manifest(root).items()
            if isinstance(v, dict) and Path(v.get("percorso", "")).is_file()}


def find(name: str) -> str | None:
    """Il percorso di un eseguibile scaricato (es. 'gitleaks') o installato da `tcv setup` in un
    ambiente virtuale solo suo (es. 'checkov', in <strumenti>/checkov/venv): prima nella cartella degli strumenti,
    poi in quella solo da leggere (TCV_TOOLS_READONLY_DIR), se c'e'."""
    from tcv import luoghi
    if name.lower().startswith("python"):
        return None  # mai il Python di un ambiente di uno strumento
    for root in (tools_dir(), luoghi.strumenti_in_lettura()):
        found = _find_in(root, name) if root is not None else None
        if found:
            return found
    return None


def _find_in(root: Path, name: str) -> str | None:
    for tool, info in installed(root).items():
        if name in (tool, CATALOG[tool].binary if tool in CATALOG else tool):
            return info["percorso"]
    for venv in sorted(root.glob("*/venv")) if root.is_dir() else []:
        for folder in ("Scripts", "bin"):
            found = shutil.which(name, path=str(venv / folder))
            if found:
                return found
    for bin_dir in sorted(root.glob("*/node/node_modules/.bin")) if root.is_dir() else []:  # npm a parte
        found = shutil.which(name, path=str(bin_dir))
        if found:
            return found
    return None


# ------------------------------------------------------------------ rete
def _get(url: str, accept: str = "application/octet-stream", timeout: int = 120) -> bytes:
    headers = {"User-Agent": f"the-code-verifier/{__version__}", "Accept": accept}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
    if not url.startswith("https://"):
        raise DownloadError(tr("indirizzo non https rifiutato: {url}", url=url))
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # tcv: ignore[B310] solo https, indirizzi fissi
            data = resp.read(MAX_BYTES + 1)
    except OSError as exc:
        raise DownloadError(tr("rete: {exc}", exc=exc)) from None
    if len(data) > MAX_BYTES:
        raise DownloadError(tr("file troppo grande"))
    return data


GALLERIA = "https://www.powershellgallery.com/api/v2/"


def _da_galleria(tool: str, modulo: str) -> dict:
    """L'ultima versione di un modulo del PowerShell Gallery, con l'impronta SHA-512 che il feed pubblica."""
    import xml.etree.ElementTree as ET  # tcv: ignore[B405] il feed viene da un indirizzo https fisso
    if not re.fullmatch(r"[A-Za-z0-9._-]+", modulo):
        raise DownloadError(tr("{tool}: nome di modulo non valido", tool=tool))
    testo = _get(f"{GALLERIA}FindPackagesById()?id='{modulo}'", "application/atom+xml")
    try:
        radice = ET.fromstring(testo)  # tcv: ignore[B314] XML del feed ufficiale; il parser non risolve entita' esterne
    except ET.ParseError:
        raise DownloadError(tr("{tool}: risposta del PowerShell Gallery non valida", tool=tool)) from None
    ns = {"a": "http://www.w3.org/2005/Atom",
          "m": "http://schemas.microsoft.com/ado/2007/08/dataservices/metadata",
          "d": "http://schemas.microsoft.com/ado/2007/08/dataservices"}
    for voce in radice.findall("a:entry", ns):
        prop = voce.find("m:properties", ns)
        if prop is None or (prop.findtext("d:IsLatestVersion", "", ns) or "").lower() != "true":
            continue
        contenuto = voce.find("a:content", ns)
        url = contenuto.get("src", "") if contenuto is not None else ""
        versione = prop.findtext("d:Version", "", ns)
        algoritmo = (prop.findtext("d:PackageHashAlgorithm", "", ns) or "").upper()
        impronta = prop.findtext("d:PackageHash", "", ns) or ""
        if not url.startswith(f"{GALLERIA}package/") or algoritmo != "SHA512" or not impronta:
            raise DownloadError(tr("{tool}: il PowerShell Gallery non da' indirizzo e impronta SHA-512 attesi", tool=tool))
        return {"versione": versione, "file": f"{modulo}.{versione}.nupkg", "url": url, "impronta": impronta,
                "algoritmo": "sha512-base64"}
    raise DownloadError(tr("{tool}: nessuna versione pubblicata di {modulo}", tool=tool, modulo=modulo))


def _ha_il_file(release: dict, pattern: str) -> bool:
    return any(re.fullmatch(pattern, str(a.get("name", ""))) for a in release.get("assets", []))


def latest(tool: str) -> dict:
    """L'ultima versione pubblicata che ha il file per questo sistema: {versione, file, url, impronta}."""
    source = CATALOG[tool]
    if source.galleria:
        return _da_galleria(tool, source.galleria)
    pattern = source.assets.get(system())
    if pattern is None:
        raise DownloadError(tr("{tool}: nessun file ufficiale per {join}", tool=tool, join='/'.join(system())))
    try:
        release = {} if source.prerelease else json.loads(_get(API.format(repo=source.repo), "application/vnd.github+json"))
        if not _ha_il_file(release, pattern):   # a volte l'ultima esce senza il file di un sistema: la piu' recente che ce l'ha
            elenco = json.loads(_get(API.format(repo=source.repo).replace("/latest", "?per_page=10"),
                                     "application/vnd.github+json"))
            release = next((r for r in (elenco if isinstance(elenco, list) else []) if not r.get("draft")
                            and (source.prerelease or not r.get("prerelease")) and _ha_il_file(r, pattern)), {})
    except ValueError:
        raise DownloadError(tr("{tool}: risposta di GitHub non valida", tool=tool)) from None
    for asset in release.get("assets", []):
        if re.fullmatch(pattern, str(asset.get("name", ""))):
            digest = str(asset.get("digest") or "")
            if not digest.startswith("sha256:"):
                raise DownloadError(tr("{tool}: GitHub non fornisce l'impronta di {name}: non scaricato", tool=tool, name=asset['name']))
            url = str(asset.get("browser_download_url", ""))
            if not url.startswith(f"https://github.com/{source.repo}/releases/download/"):
                raise DownloadError(tr("{tool}: indirizzo inatteso {url}", tool=tool, url=url))
            return {"versione": release.get("tag_name", "?"), "file": asset["name"], "url": url,
                    "impronta": digest.removeprefix("sha256:")}
    raise DownloadError(tr("{tool}: nessun file {pattern} nelle ultime versioni di {repo}", tool=tool, pattern=pattern, repo=source.repo))


# ------------------------------------------------------------- archivi
def _inside(base: Path, target: Path) -> bool:
    base, target = base.resolve(), target.resolve()
    return target == base or base in target.parents


def _extract(data: bytes, name: str, dest: Path) -> None:
    if name.endswith((".zip", ".nupkg")):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for member in z.namelist():
                if not _inside(dest, dest / member):
                    raise DownloadError(tr("archivio con un percorso fuori posto: {member}", member=member))
            z.extractall(dest)  # tcv: ignore[B202] percorsi controllati sopra
    elif name.endswith((".tar.gz", ".tgz", ".tar.xz")):
        # tcv: ignore[B202] ogni membro e' controllato qui sotto (niente percorsi fuori ne' collegamenti), poi filter="data"
        with tarfile.open(fileobj=io.BytesIO(data)) as t:
            for voce in t.getmembers():
                if not _inside(dest, dest / voce.name) or voce.issym() or voce.islnk():
                    raise DownloadError(tr("archivio con un elemento non ammesso: {name}", name=voce.name))
            if hasattr(tarfile, "data_filter"):  # Python 3.11.4+: il filtro della libreria in piu' al controllo
                t.extractall(dest, filter="data")  # tcv: ignore[B202] membri controllati sopra
            else:
                t.extractall(dest)  # tcv: ignore[B202] membri controllati sopra: niente percorsi fuori ne' collegamenti
    elif name.endswith(".msi"):
        _estrai_msi(data, dest)
    else:  # eseguibile semplice
        (dest / PurePosixPath(name).name).write_bytes(data)


def _estrai_msi(data: bytes, dest: Path) -> None:
    """Un installatore Windows: msiexec /a ne copia i file in una cartella (installazione amministrativa),
    senza installare il programma, senza registro e senza permessi di amministratore."""
    import subprocess  # tcv: ignore[B404] solo msiexec, con argomenti fissi

    msiexec = shutil.which("msiexec")
    if not msiexec:
        raise DownloadError(tr("per estrarre un .msi serve msiexec (Windows)"))
    # Tutto nella cartella temporanea di sistema: msiexec e' un servizio di Windows e non vede le cartelle che
    # un'app impacchettata (MSIX) virtualizza, come AppData\Local; e non estrae nella cartella del pacchetto.
    cartella = Path(tempfile.mkdtemp(prefix="tcv-msi-"))
    pacchetto, uscita = cartella / "pacchetto.msi", cartella / "file"
    uscita.mkdir()
    pacchetto.write_bytes(data)
    try:
        try:
            res = subprocess.run([msiexec, "/a", str(pacchetto), "/qn", f"TARGETDIR={uscita}"],  # tcv: ignore[B603] lista, senza shell
                                 capture_output=True, timeout=600, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            raise DownloadError(tr("msiexec: {exc}", exc=exc)) from None
        if res.returncode != 0:
            raise DownloadError(tr("msiexec /a non riuscito (codice {returncode})", returncode=res.returncode))
        for p in uscita.rglob("*"):  # nessun file fuori dalla cartella (collegamenti compresi)
            if p.is_symlink() or not _inside(uscita, p):
                raise DownloadError(tr("archivio con un percorso fuori posto: {p}", p=p))
        shutil.copytree(uscita, dest, dirs_exist_ok=True)
    finally:
        shutil.rmtree(cartella, ignore_errors=True)


def _executable(dest: Path, binary: str, asset: str) -> Path:
    """L'eseguibile nell'archivio; su Windows prima .exe, .bat e .cmd, altrove il nome senza estensione."""
    windows = [f"{binary}.exe", f"{binary}.bat", f"{binary}.cmd"]
    names = [*windows, binary] if sys.platform.startswith("win") else [binary, *windows]
    names.append(PurePosixPath(asset).name)
    files = [p for p in dest.rglob("*") if p.is_file()]
    exe = next((min(found, key=lambda p: len(p.parts)) for name in names
                if (found := [p for p in files if p.name == name])), None)
    if exe is None:
        raise DownloadError(tr("nell'archivio non c'e' {binary}", binary=binary))
    if not sys.platform.startswith("win"):
        exe.chmod(exe.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return exe


def fetch(tool: str) -> tuple[dict, Path]:
    """Scarica, controlla l'impronta ed estrae in una cartella provvisoria (nulla e' ancora installato)."""
    if tool not in CATALOG:
        raise DownloadError(tr("{tool}: non e' tra gli strumenti che TCV sa scaricare", tool=tool))
    info = latest(tool)
    data = _get(info["url"])
    if info.get("algoritmo") == "sha512-base64":
        import base64
        found = base64.b64encode(hashlib.sha512(data).digest()).decode()
    else:
        found = hashlib.sha256(data).hexdigest()
    if found != info["impronta"]:
        raise DownloadError(tr("{tool}: impronta diversa da quella pubblicata (atteso {impronta}, scaricato {found}): file scartato", tool=tool, impronta=info['impronta'][:12], found=found[:12]))
    root = tools_dir()
    root.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix=f".{tool}-", dir=root))
    try:
        _extract(data, info["file"], tmp)
        _executable(tmp, CATALOG[tool].binary, info["file"])
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return info, tmp


def discard(staging: Path) -> None:
    shutil.rmtree(staging, ignore_errors=True)


def install(tool: str) -> dict:
    """Scarica e installa. Restituisce cio' che e' stato scritto nel manifesto."""
    info, staging = fetch(tool)
    return place(tool, info, staging)


def place(tool: str, info: dict, staging: Path) -> dict:
    """Mette al suo posto cio' che fetch() ha preparato e aggiorna il manifesto."""
    if tool not in CATALOG:
        raise ValueError(f"{tool}: non e' nel catalogo")
    root = tools_dir()
    final = root / tool
    if final.exists():
        shutil.rmtree(final)
    staging.rename(final)
    exe = _executable(final, CATALOG[tool].binary, info["file"])
    manifest = _manifest()
    manifest[tool] = {**info, "percorso": str(exe), "impronta_eseguibile": _impronta(exe)}
    _scrivi_manifest(manifest)
    return manifest[tool]


def _impronta(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for blocco in iter(lambda: fh.read(1 << 20), b""):
            h.update(blocco)
    return h.hexdigest()


# gli stati di verifica_integrita() (valori macchina; `tcv dottore` li mostra con tr())
STATI_INTEGRITA = (N_("integro"), N_("alterato"), N_("mancante"), N_("senza impronta"))


def verifica_integrita() -> dict[str, str]:
    """Strumento -> "integro", "alterato" (l'eseguibile non e' piu' quello installato), "mancante" o
    "senza impronta" (installato prima che TCV la registrasse: tcv setup --aggiorna la registra senza
    riscaricare, vedi registra_impronte)."""
    out = {}
    for tool, info in _manifest().items():
        if not isinstance(info, dict):
            continue
        exe = Path(info.get("percorso", ""))
        if not exe.is_file():
            out[tool] = "mancante"
        elif not info.get("impronta_eseguibile"):
            out[tool] = "senza impronta"
        else:
            out[tool] = "integro" if _impronta(exe) == info["impronta_eseguibile"] else "alterato"
    return out


def aggiornamenti() -> dict[str, tuple[str, str]]:
    """Strumento scaricato -> (versione installata, ultima pubblicata), solo quelli con una versione nuova (chi e'
    solo senza impronta la registra con registra_impronte(), senza riscaricare)."""
    out = {}
    for tool, info in installed().items():
        if tool not in CATALOG:
            continue
        try:
            ultima = latest(tool)["versione"]
        except DownloadError:
            continue
        if ultima != info.get("versione"):
            out[tool] = (str(info.get("versione")), str(ultima))
    return out


ARCHIVI = (".zip", ".nupkg", ".tar.gz", ".tgz", ".tar.xz", ".msi")


def registra_impronte(solo: list[str] | None = None, scrivi: bool = True) -> dict[str, str]:
    """Registra l'impronta dell'eseguibile degli strumenti scaricati prima che TCV la tenesse («senza impronta»),
    senza riscaricarli. Strumento -> esito (valori macchina; tcv setup --aggiorna li spiega, setup._impronta_detta):
    - "uguale alla release": la release pubblica l'eseguibile cosi' com'e' (osv-scanner, hadolint): la sua impronta
      e' quella della release, controllata allo scaricamento e scritta nel manifesto, e il file e' ancora quello;
    - "dal file installato": la release pubblica solo l'impronta dell'archivio (zip, tar.gz, msi, nupkg), che
      senza riscaricarlo non dice niente sul file estratto: si registra il file com'e' (da qui in poi ogni
      modifica si vede; per confrontarlo con la release lo si riscarica, `tools.download`);
    - "diverso dalla release": l'eseguibile non e' quello pubblicato: niente impronta, va riscaricato.
    Con `scrivi=False` (--dry-run) dice solo cosa farebbe."""
    presenti = installed()
    manifesto = _manifest()
    esiti: dict[str, str] = {}
    for tool, info in presenti.items():
        if (solo and tool not in solo) or info.get("impronta_eseguibile") or tool not in manifesto:
            continue
        impronta = _impronta(Path(info["percorso"]))
        archivio = str(info.get("file", "")).lower().endswith(ARCHIVI) or info.get("algoritmo") == "sha512-base64"
        if not archivio and impronta != info.get("impronta"):
            esiti[tool] = "diverso dalla release"
            continue
        esiti[tool] = "dal file installato" if archivio else "uguale alla release"
        manifesto[tool]["impronta_eseguibile"] = impronta
        manifesto[tool]["impronta_eseguibile_da"] = "file" if archivio else "release"
    if scrivi and any(e != "diverso dalla release" for e in esiti.values()):
        _scrivi_manifest(manifesto)  # percorsi relativi, mai a meta'
    return esiti


def remove(tool: str) -> bool:
    manifest = _manifest()
    if tool not in manifest:
        return False
    shutil.rmtree(tools_dir() / tool, ignore_errors=True)
    del manifest[tool]
    _scrivi_manifest(manifest)
    return True
