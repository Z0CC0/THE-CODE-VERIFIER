"""Git pre-commit hook: block a commit when new security problems appear.

`tcv hook install` (command `settings.install_hook`) writes `.git/hooks/pre-commit`; the pre-commit framework uses
`.pre-commit-hooks.yaml` in the root of this repository. Both run the same command, `tcv hook run`: the fast tools
(FAST_TOOLS, `secrets` included) on the files in the staging area, gitleaks on what is staged (`gitleaks git
--staged`), the rules shipped with TCV only (TCV_REGOLE_INCLUSE=1, no download at every commit), compared with the
last saved report (tcv-report/report.json) so that it blocks only on problems introduced by the commit.

When it blocks it prints one line per problem (file:line severity rule message); it writes only
`.git/tcv-hook/report.json`, no PDF or TXT. The installed script exports PYTHONPATH to the folder of the package
(as `tcv.cmd` does), starts Python with -P (the root of the repository does not enter sys.path: a `tcv/` there is
not imported in place of TCV) and checks that TCV starts before running it.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from tcv.lingua import N_, tr, tr_n

MARKER = "# installed by the-code-verifier"
FAST_TOOLS = "opengrep,bandit,ruff,gitleaks,secrets,flow,supplychain,logic,supabase,web,crittografia,tauri,discord"
REPORT_HOOK = ".git/tcv-hook/report.json"
RIGHE_MOSTRATE = 20


def cartella_pacchetto() -> str:
    """La cartella che contiene il pacchetto `tcv` (src/ in una copia del repository, site-packages se installato
    con pip): va in PYTHONPATH, come fa tcv.cmd."""
    import tcv
    return str(Path(tcv.__file__).resolve().parent.parent)


def comando_hook(fail_on: str) -> list[str]:
    """Gli argomenti di `tcv` per l'hook: gli stessi nello script installato e in .pre-commit-hooks.yaml."""
    return ["hook", "run", "--fail-on", fail_on]


def hook_script(fail_on: str, tools: str = FAST_TOOLS) -> str:
    """Lo script .git/hooks/pre-commit. `tools` resta per compatibilita': gli strumenti sono quelli di
    `tcv hook run` (FAST_TOOLS)."""
    python = Path(sys.executable).as_posix()
    sorgenti = Path(cartella_pacchetto()).as_posix()
    blocca = tr("# Blocca il commit se compaiono nuovi problemi di sicurezza >= {soglia}.", soglia=fail_on)
    salta = tr("# Saltare una volta: git commit --no-verify")
    non_parte = tr("THE CODE VERIFIER: TCV non parte: rilanciare tcv hook install")
    return f"""#!/bin/sh
{MARKER}
{blocca}
{salta}
PYTHONPATH="{sorgenti}${{PYTHONPATH:+{os.pathsep}$PYTHONPATH}}"
export PYTHONPATH
if ! "{python}" -P -c "import tcv" >/dev/null 2>&1; then
  echo "{non_parte}" >&2
  exit 3
fi
"{python}" -P -m tcv {" ".join(comando_hook(fail_on))}
status=$?
if [ $status -ne 0 ] && [ $status -ne 1 ]; then
  echo "{non_parte}" >&2
fi
exit $status
"""


def escludi_da_git(root: Path, voci: list[str]) -> Path | None:
    """Mette `voci` (file di stato di TCV, es. events.jsonl) in `.git/info/exclude` del repository in `root`, se
    mancano: git non li propone piu' fra i file nuovi, e il `.gitignore` della persona resta com'era. Solo se `root`
    e' la radice di un repository (con la cartella .git). Il file scritto, o None."""
    git = Path(root) / ".git"
    if not git.is_dir():
        return None
    path = git / "info" / "exclude"
    try:
        testo = path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""
    except OSError:
        return None
    presenti = {r.strip() for r in testo.splitlines()}
    nuove = [v for v in voci if v not in presenti and "/" + v not in presenti]
    if not nuove:
        return None
    a_capo = "" if not testo or testo.endswith("\n") else "\n"
    titolo = "" if "# THE CODE VERIFIER" in presenti else "# THE CODE VERIFIER\n"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(a_capo + titolo + "".join(v + "\n" for v in nuove))
    except OSError:
        return None
    return path


def prova_avvio(cartella: Path) -> str | None:
    """Prima di scrivere l'hook: `python -P -m tcv --version` con il PYTHONPATH dello script, dalla cartella del
    repository. None se parte, altrimenti cosa e' andato storto."""
    import subprocess
    env = {**os.environ, "PYTHONPATH": cartella_pacchetto() + (os.pathsep + os.environ["PYTHONPATH"]
                                                               if os.environ.get("PYTHONPATH") else "")}
    try:
        res = subprocess.run([sys.executable, "-P", "-m", "tcv", "--version"], cwd=cartella, env=env,  # nosec B603
                             capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as exc:
        return str(exc)
    if res.returncode != 0:
        righe = (res.stderr or res.stdout or "").strip().splitlines()
        return righe[-1] if righe else f"exit code {res.returncode}"
    return None


def esegui(root: Path, fail_on: str = "high", stampa=print) -> int:
    """`tcv hook run`: 0 il commit passa, 1 bloccato (con le righe dei problemi), 3 la verifica non si e' fatta."""
    from tcv.engine import gate_failures, scan
    from tcv.report import write_json
    root = Path(root).resolve()
    base = root / "tcv-report" / "report.json"
    prima = os.environ.get("TCV_REGOLE_INCLUSE")
    os.environ["TCV_REGOLE_INCLUSE"] = "1"  # solo le regole di Opengrep incluse in TCV: niente download
    try:
        result = scan(root, only=FAST_TOOLS.split(","), staged=True, baseline_path=base if base.is_file() else None)
    except (ValueError, OSError) as exc:
        stampa(tr("THE CODE VERIFIER: verifica non fatta: {errore}", errore=exc), file=sys.stderr)
        return 3
    finally:
        if prima is None:
            os.environ.pop("TCV_REGOLE_INCLUSE", None)
        else:
            os.environ["TCV_REGOLE_INCLUSE"] = prima
    if (root / ".git").is_dir():
        (root / REPORT_HOOK).parent.mkdir(parents=True, exist_ok=True)
        write_json(result, root / REPORT_HOOK)
    falliti = [r.name for r in result.failed_tools()]
    if falliti:
        stampa(tr("THE CODE VERIFIER: strumenti falliti, controllo incompleto: {nomi}", nomi=", ".join(falliti)),
               file=sys.stderr)
    hits = gate_failures(result, fail_on, only_new=base.is_file())
    if not hits:
        return 0
    stampa(tr_n(N_("THE CODE VERIFIER: commit bloccato, {n} problema di sicurezza nuovo >= {soglia}:"),
                N_("THE CODE VERIFIER: commit bloccato, {n} problemi di sicurezza nuovi >= {soglia}:"), n=len(hits),
              soglia=fail_on))
    for f in hits[:RIGHE_MOSTRATE]:
        stampa("  " + riga(f))
    if len(hits) > RIGHE_MOSTRATE:
        stampa(tr("  ... e altri {n}", n=len(hits) - RIGHE_MOSTRATE))
    stampa(tr("Dettagli in {file}. Saltare una volta: git commit --no-verify", file=REPORT_HOOK))
    return 1


def riga(f) -> str:
    """Un problema in una riga: file:riga gravita' regola messaggio (come in tcv osserva)."""
    from tcv.lingua import messaggio_di
    dove = f"{f.path or '-'}:{f.line}" if f.line else (f.path or "-")
    msg = " ".join(messaggio_di(f).split())
    return f"{dove}  {f.severity.value}  {f.tool}/{f.rule_id}  {msg[:120]}"
