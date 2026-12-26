"""Cross-platform subprocess helpers."""

from __future__ import annotations

import os
import re
import shutil
import subprocess  # tcv: ignore[B404] serve a lanciare gli scanner; mai con shell=True
import sys
import sysconfig
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from tcv.lingua import tr


# ---------------------------------------------------------------- ambiente degli strumenti lanciati
# Gli strumenti lanciati da TCV (e cio' che eseguono: collaudi del progetto, build.rs, configurazioni ESLint,
# plugin) non ricevono le variabili d'ambiente con nomi da segreto: un collaudo o un build.rs ostile potrebbe
# leggerle e mandarle fuori. Chi ne ha bisogno le chiede per nome (`segreti=` in run), la persona puo' farne
# passare altre con [ambiente] passa in .tcv.toml (solo progetti fidati).
_PEZZO_SEGRETO = re.compile(
    r"(?:TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|CREDENTIAL|APIKEY|COOKIE|WEBHOOK|AUTHORIZATION)S?$")
_NOME_SEGRETO = re.compile(
    r"API_?KEY|ACCESS_?KEY|SECRET_?KEY|PRIVATE_?KEY|CLIENT_?KEY|SESSION_?KEY|SIGNING_?KEY"
    r"|(?:_KEY|_PASS|_PWD|_DSN|_AUTH|_HEADERS)$|(?:^|_)PAT$|(?:^|_)DATABASE_UR[LI]$|(?:^|_)DB_UR[LI]$|^AWS_")
# Un indirizzo con utente e password (postgres://utente:password@host, https://x:token@registro) e' un segreto
# qualunque sia il nome della variabile.
_URL_CON_PASSWORD = re.compile(r"^[a-z][a-z0-9+.\-]*://[^/\s:@]*:[^/\s@]+@", re.IGNORECASE)
# Servono a far funzionare gli strumenti e non si tolgono mai, anche quando il valore ha una password (proxy).
SEMPRE = frozenset({
    "PATH", "PATHEXT", "HOME", "USERPROFILE", "USERNAME", "USER", "LOGNAME", "TEMP", "TMP", "TMPDIR", "SYSTEMROOT",
    "SYSTEMDRIVE", "WINDIR", "COMSPEC", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)",
    "PROGRAMW6432", "COMMONPROGRAMFILES", "HOMEDRIVE", "HOMEPATH", "PWD", "OLDPWD", "LANG", "LANGUAGE", "TERM",
    "SHELL", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "PIP_CERT", "SSH_AUTH_SOCK", "GIT_ASKPASS",
    "SSH_ASKPASS", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "PYTHONIOENCODING",
    "NO_COLOR",
})
SEGRETI_GITHUB = ("GH_TOKEN", "GITHUB_TOKEN")  # per gh, per git con l'aiuto delle credenziali di gh, per zizmor online
_passa_sempre: frozenset[str] = frozenset()  # [ambiente] passa del progetto, impostato da imposta_passa


def nome_da_segreto(nome: str) -> bool:
    """La variabile, dal nome, contiene probabilmente un segreto (token, password, chiave, indirizzo di database)?"""
    n = nome.upper()
    if n in SEMPRE:
        return False
    return bool(_NOME_SEGRETO.search(n) or any(_PEZZO_SEGRETO.search(p) for p in n.split("_") if p))


def valore_da_segreto(valore: str) -> bool:
    """Il valore ha la forma di un segreto noto (token GitHub, chiave AWS...) o di un indirizzo con password?"""
    if not valore or len(valore) > 4096:
        return False
    if _URL_CON_PASSWORD.match(valore.strip()):
        return True
    from tcv.tools.secrets import (
        check_line,  # qui: secrets usa run, importarlo in cima farebbe un giro
    )
    trovato = check_line(valore)
    return bool(trovato and trovato[0] != "generic-secret")


_gia_viste: dict[frozenset, list[str]] = {}


def segrete(ambiente: Mapping[str, str] | None = None) -> list[str]:
    """I nomi delle variabili che run toglie all'ambiente degli strumenti."""
    ambiente = os.environ if ambiente is None else ambiente
    chiave = frozenset(ambiente.items())
    if chiave not in _gia_viste:  # run si chiama centinaia di volte per scansione con lo stesso ambiente
        if len(_gia_viste) > 32:
            _gia_viste.clear()
        _gia_viste[chiave] = sorted(k for k, v in ambiente.items()
                                    if k.upper() not in SEMPRE and (nome_da_segreto(k) or valore_da_segreto(v)))
    return _gia_viste[chiave]


def imposta_passa(nomi: Iterable[str]) -> None:
    """Le variabili che la persona fa passare a tutti gli strumenti ([ambiente] passa in .tcv.toml)."""
    global _passa_sempre
    _passa_sempre = frozenset(n.upper() for n in nomi)


def chiesti(nomi: Iterable[str]) -> dict[str, str]:
    """Le variabili `nomi` che ci sono, con il loro valore: da dare a `run(env=...)` a un programma che ne ha
    bisogno (stesso effetto di `segreti=`)."""
    return {n: os.environ[n] for n in nomi if n in os.environ}


def ambiente_pulito(segreti: Iterable[str] = (), base: Mapping[str, str] | None = None) -> dict[str, str]:
    """L'ambiente di TCV senza le variabili segrete, tranne quelle chieste per nome (`segreti`) e quelle di
    [ambiente] passa."""
    base = os.environ if base is None else base
    lasciate = {n.upper() for n in segreti} | _passa_sempre
    togli = {k for k in segrete(base) if k.upper() not in lasciate}
    return {k: v for k, v in base.items() if k not in togli}


@dataclass
class ProcResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


def python_script_dirs() -> list[str]:
    """Folders where pip puts executables for the running Python.

    They are often not on PATH: virtual environment not activated, or Python
    installed on Windows without "Add Python to PATH".
    """
    dirs = [sysconfig.get_path("scripts")]
    try:
        dirs.append(sysconfig.get_path("scripts", sysconfig.get_preferred_scheme("user")))
    except (AttributeError, KeyError):  # senza cartella dell'utente (HOME assente): sysconfig non sa calcolarla
        pass
    return [d for d in dict.fromkeys(dirs) if d and os.path.isdir(d)]


def _cartella_corrente() -> str | None:
    try:
        return os.path.normcase(os.path.abspath(os.getcwd()))
    except OSError:  # cartella corrente cancellata
        return None


def nella_cartella_corrente(percorso: str) -> bool:
    """Il programma sta nella cartella da cui e' partito TCV (spesso il progetto analizzato)?"""
    qui = _cartella_corrente()
    return qui is not None and os.path.normcase(os.path.dirname(os.path.abspath(percorso))) == qui


def cerca(nome: str, cartelle: Iterable[str] | None = None) -> str | None:
    """Come shutil.which (estensioni di Windows comprese: .exe, .cmd, .bat), ma mai nella cartella corrente.

    Su Windows shutil.which guarda la cartella corrente prima del PATH, anche con `path=` (dal Python 3.12 solo
    se manca NoDefaultCurrentDirectoryInExePath): lanciato da dentro un progetto, TCV eseguirebbe il git.bat
    del progetto al posto di git. Qui si guarda cartella per cartella, solo nelle cartelle assolute del PATH (o di
    `cartelle`) diverse dalla cartella corrente: "" e "." del PATH vogliono dire proprio la cartella corrente."""
    if os.path.dirname(nome):
        return shutil.which(nome)  # percorso dato da chi chiama: nessuna ricerca
    if cartelle is None:
        cartelle = os.environ.get("PATH", os.defpath).split(os.pathsep)
    qui = _cartella_corrente()
    for cartella in cartelle:
        cartella = cartella.strip().strip('"')
        if not cartella or not os.path.isabs(cartella):
            continue
        if qui is not None and os.path.normcase(os.path.abspath(cartella)) == qui:
            continue
        # con una cartella nel nome shutil.which guarda solo li' (niente cartella corrente)
        trovato = shutil.which(os.path.join(cartella, nome))
        if trovato:
            return trovato
    return None


def which(*names: str) -> str | None:
    """Il primo dei programmi `names` che c'e', in ordine di preferenza: per ogni nome il PATH, le cartelle degli
    script di pip e i programmi scaricati da TCV (tcv setup), prima di passare al nome dopo. Cosi' opengrep
    scaricato passa davanti a semgrep installato con pip.

    Mai un programma nella cartella corrente (vedi cerca)."""
    from tcv.download import find  # strumenti scaricati da TCV stesso (tcv setup)

    for name in names:
        found = cerca(name) or cerca(name, python_script_dirs()) or find(name)
        if found and not nella_cartella_corrente(found):
            return found
    return None


# ---------------------------------------------------------------- ambiente protetto dei programmi lanciati
# Valori di configurazione di git che valgono per ogni git lanciato da TCV o da un suo strumento (gitleaks,
# trivy, opengrep...), sopra la configurazione del repository: un .git/config di un progetto non fidato (per
# esempio da uno zip con dentro .git) puo' far eseguire un programma a ogni `git status` o `git diff` con
# core.fsmonitor, e uno dei suoi hook a un `git switch` o `git commit`.
# Gli hook si spengono sempre tranne quando TCV fa un commit in un progetto fidato su richiesta della persona
# (`tcv fix --pr`): li' girano come se il commit lo facesse lei (run(..., hook_git=True)). fsmonitor resta spento.
NUL = "NUL" if sys.platform == "win32" else "/dev/null"
GIT_SEMPRE = (("core.fsmonitor", "false"),)
GIT_SENZA_HOOK = (("core.hooksPath", NUL),)
GIT_PROTETTO = GIT_SEMPRE + GIT_SENZA_HOOK


def _git_protetto(hook_git: bool) -> tuple[tuple[str, str], ...]:
    return GIT_SEMPRE if hook_git else GIT_PROTETTO


def ambiente_protetto(ambiente: Mapping[str, str], hook_git: bool = False) -> dict[str, str]:
    """L'ambiente con le protezioni che valgono per ogni programma lanciato: i valori di GIT_PROTETTO (con
    GIT_CONFIG_COUNT, dopo quelli che ci sono gia'; con `hook_git` solo GIT_SEMPRE) e, su Windows,
    NoDefaultCurrentDirectoryInExePath (i programmi non si cercano nella cartella corrente)."""
    env = dict(ambiente)
    if sys.platform == "win32":
        env["NoDefaultCurrentDirectoryInExePath"] = "1"
    try:
        n = int(env.get("GIT_CONFIG_COUNT") or 0)
    except ValueError:
        n = -1
    if n < 0:  # un numero sbagliato fa fallire git: si ricomincia da zero
        for k in [k for k in env if k.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))]:
            del env[k]
        n = 0
    for chiave, valore in _git_protetto(hook_git):
        env[f"GIT_CONFIG_KEY_{n}"], env[f"GIT_CONFIG_VALUE_{n}"] = chiave, valore
        n += 1
    env["GIT_CONFIG_COUNT"] = str(n)
    return env


def comando_protetto(cmd: list[str], hook_git: bool = False) -> list[str]:
    """Per git, i valori di GIT_PROTETTO anche come -c (valgono anche con un git piu' vecchio della 2.31, che non
    legge GIT_CONFIG_COUNT)."""
    if cmd and os.path.splitext(os.path.basename(str(cmd[0])))[0].lower() == "git":
        protezioni = [x for chiave, valore in _git_protetto(hook_git) for x in ("-c", f"{chiave}={valore}")]
        return [cmd[0], *protezioni, *cmd[1:]]
    return cmd


def run(cmd: list[str], cwd: Path | None = None, timeout: int = 900,
        env: dict | None = None, segreti: Iterable[str] = (), hook_git: bool = False) -> ProcResult:
    """Lancia un programma e ne raccoglie l'uscita. L'ambiente e' quello di TCV senza le variabili con nomi da
    segreto (vedi ambiente_pulito): `segreti` dice quali di quelle servono a questo programma; `env` aggiunge o
    cambia variabili. `hook_git`: gli hook git del repository girano (solo per i commit che la persona chiede in un
    progetto fidato)."""
    full_env = ambiente_pulito(segreti)
    # Make tools print UTF-8 on Windows consoles too.
    full_env.setdefault("PYTHONIOENCODING", "utf-8")
    full_env.setdefault("NO_COLOR", "1")
    if env:
        full_env.update(env)
    full_env = ambiente_protetto(full_env, hook_git)
    try:
        # tcv: ignore[B603] comando come lista di argomenti, senza shell
        proc = subprocess.Popen(
            comando_protetto(cmd, hook_git),
            cwd=str(cwd) if cwd else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=full_env,
            stdin=subprocess.DEVNULL,
            start_new_session=os.name != "nt",  # un gruppo di processi suo: allo scadere si ferma tutto
        )
    except OSError as exc:
        return ProcResult(-1, "", str(exc))
    try:
        out, err = proc.communicate(timeout=timeout)
        return ProcResult(proc.returncode, out or "", err or "")
    except subprocess.TimeoutExpired:
        _ferma_tutto(proc)
        try:
            out, err = proc.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            out = err = ""
        return ProcResult(-1, out or "", err or "", timed_out=True)
    except BaseException:  # Ctrl+C o un errore: nessun processo resta acceso
        _ferma_tutto(proc)
        raise


def _ferma_tutto(proc: subprocess.Popen) -> None:
    """Ferma il processo e i suoi figli. Serve per i programmi che ne lanciano altri (gli eseguibili PyInstaller
    come capa ripartono in un processo figlio): fermare solo il primo lascerebbe acceso il figlio, che tiene
    aperte le uscite e fa aspettare TCV per sempre."""
    if proc.poll() is not None:
        return
    if sys.platform == "win32":
        taskkill = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "taskkill.exe")
        # tcv: ignore[B603] percorso e argomenti fissi
        subprocess.run([taskkill, "/T", "/F", "/PID", str(proc.pid)], capture_output=True, timeout=60, check=False)
    else:
        import signal
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
    if proc.poll() is None:
        proc.kill()


def safe_arg(value: object, what: str = "valore") -> str:
    """Check a value from the configuration before it becomes a command-line
    argument: a value starting with '-' would be read by the tool as an option."""
    s = str(value)
    if not s or "\x00" in s:
        raise ValueError(tr("{cosa}: valore vuoto o con caratteri non validi", cosa=what))
    if s.startswith("-"):
        raise ValueError(tr("{cosa}: {valore!r} non puo' cominciare con '-'", cosa=what, valore=s))
    return s


def first_line(text: str, limit: int = 300) -> str:
    """La riga che spiega l'errore: la prima non vuota, ma per un errore Python (Traceback) l'ultima riga
    dell'eccezione, quella che dice cosa e' successo ("PermissionError: ..."), non "Traceback (most recent...)"."""
    righe = text.splitlines()
    inizi = [i for i, r in enumerate(righe) if r.strip().startswith("Traceback (most recent call last)")]
    if inizi:
        eccezione = [r.strip() for r in righe[inizi[-1] + 1:] if r.strip() and not r[:1].isspace()]
        if eccezione:
            return eccezione[-1][:limit]
    for line in righe:
        line = line.strip()
        if line:
            return line[:limit]
    return ""
