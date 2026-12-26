"""Hook di Claude Code: TCV controlla i file che Claude modifica, mentre lavora.

`tcv claude hook install` (comando `settings.install_claude_hook`) aggiunge alle impostazioni di Claude Code
(`<progetto>/.claude/settings.local.json`, oppure `~/.claude/settings.json` con `--scope user`) tre gestori, in forma
exec (`command` = il Python di TCV, `args` = il lanciatore `claude_hook_avvio.py` e l'evento: niente shell, niente
virgolette, va anche dove non c'e' Git Bash):

- PreToolUse su Edit|Write|MultiEdit|NotebookEdit (`pre`): prima della prima modifica di un file in una sessione ne
  salva le falle, la linea di base, se il report del progetto (tcv-report/report.json) non e' piu' recente del file.
  Non stampa niente e non blocca mai la modifica;
- PostToolUse, stessi strumenti (`post`): controlla solo quel file con gli strumenti veloci (hooks.FAST_TOOLS) e, se
  trova falle nuove rispetto alla linea di base (o al report, se la linea di base manca) e non ancora dette in
  questa sessione, le rimanda a Claude in poche righe (JSON `decision: "block"` + `reason`: Claude le legge accanto
  al risultato della modifica, che resta fatta). Se non trova niente, silenzio;
- Stop (`stop`): ricontrolla insieme i file cambiati nella sessione e, se restano falle di sicurezza nuove >= high,
  lo dice a Claude una volta sola (`decision: "block"`); mai quando `stop_hook_active` e' vero, cosi' non c'e' giro
  infinito.

Ogni controllo ha un tetto di tempo (`--seconds`, 15 di default; Stop quattro volte tanto): oltre, lascia stare
senza dire niente. Un errore di TCV non blocca mai Claude (uscita 0, al massimo una riga su stderr). Lo stato di
una sessione (linee di base e falle gia' dette) sta nella cartella di TCV (`claude-hook/`), mai nel progetto.
Formato degli hook: https://code.claude.com/docs/en/hooks
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import sys
import threading
import time
from pathlib import Path

from tcv.lingua import N_, tr, tr_n

STRUMENTI_DI_MODIFICA = ("Edit", "Write", "MultiEdit", "NotebookEdit")
MATCHER = "|".join(STRUMENTI_DI_MODIFICA)
LANCIATORE = "claude_hook_avvio.py"
SEGNO = "tcv/" + LANCIATORE     # come si riconoscono i gestori di TCV nelle impostazioni di Claude Code
EVENTI = (("PreToolUse", "pre", True), ("PostToolUse", "post", True), ("Stop", "stop", False))
AMBITI = ("project", "user")
SECONDI = 15                    # tetto di un controllo; Stop ne ha STOP_PER volte tanto
STOP_PER = 4
MARGINE = 15                    # secondi in piu' per il timeout di Claude Code (avvio di Python, letture)
RIGHE = 8                       # falle mostrate al massimo in un messaggio
GRAVITA_POST = "medium"
GRAVITA_STOP = "high"
GIORNI_STATO = 7                # le sessioni piu' vecchie si cancellano
MESSAGGI_STATO = {"pre": N_("THE CODE VERIFIER: linea di base del file"),
                  "post": N_("THE CODE VERIFIER: controllo del file"),
                  "stop": N_("THE CODE VERIFIER: controllo dei file cambiati")}


# ------------------------------------------------------------------ impostazioni di Claude Code
def cartella_claude() -> Path:
    """La cartella di Claude Code dell'utente: $CLAUDE_CONFIG_DIR, altrimenti ~/.claude."""
    return Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude").expanduser()


def file_impostazioni(ambito: str, progetto: Path) -> Path:
    """`project`: <progetto>/.claude/settings.local.json (solo su questo computer, non va nel repository);
    `user`: ~/.claude/settings.json (tutti i progetti)."""
    if ambito == "user":
        return cartella_claude() / "settings.json"
    return Path(progetto) / ".claude" / "settings.local.json"


def lanciatore() -> Path:
    return Path(__file__).resolve().parent / LANCIATORE


def gestore(evento: str, secondi: int = SECONDI) -> dict:
    """Un gestore di Claude Code in forma exec: il Python che sta facendo girare TCV adesso e il lanciatore."""
    tetto = secondi * STOP_PER if evento == "stop" else secondi
    return {"type": "command", "command": str(Path(sys.executable)),
            "args": ["-P", str(lanciatore()), evento, "--seconds", str(secondi)],
            "timeout": tetto + MARGINE, "statusMessage": tr(MESSAGGI_STATO[evento])}


def e_nostro(voce) -> bool:
    """Un gestore scritto da TCV: il suo comando o i suoi argomenti nominano tcv/claude_hook_avvio.py."""
    if not isinstance(voce, dict):
        return False
    pezzi = [voce.get("command")] + (voce.get("args") if isinstance(voce.get("args"), list) else [])
    return any(isinstance(p, str) and SEGNO in p.replace("\\", "/").lower() for p in pezzi)


def leggi_impostazioni(path: Path) -> dict:
    """Le impostazioni di Claude Code in un file; {} se non c'e' o e' vuoto. ValueError se non e' un oggetto JSON
    (allora non si tocca)."""
    try:
        testo = Path(path).read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise ValueError(str(exc)) from None
    if not testo.strip():
        return {}
    try:
        dati = json.loads(testo)
    except json.JSONDecodeError as exc:
        raise ValueError(tr("non e' un JSON valido ({errore})", errore=exc)) from None
    if not isinstance(dati, dict):
        raise ValueError(tr("non e' un oggetto JSON"))
    if "hooks" in dati and not isinstance(dati["hooks"], dict):
        raise ValueError(tr("la chiave hooks non e' un oggetto"))
    return dati


def nostri(dati: dict) -> list[tuple[str, dict]]:
    """(evento, gestore) dei gestori di TCV nelle impostazioni."""
    out = []
    for evento, gruppi in (dati.get("hooks") or {}).items():
        for gruppo in gruppi if isinstance(gruppi, list) else []:
            if isinstance(gruppo, dict) and isinstance(gruppo.get("hooks"), list):
                out += [(evento, h) for h in gruppo["hooks"] if e_nostro(h)]
    return out


def senza_hook(dati: dict) -> tuple[dict, int]:
    """Le impostazioni senza i gestori di TCV, e quanti ne ha tolti. Il resto (altri hook, permessi, ogni altra
    chiave) resta com'e' e nello stesso ordine; un gruppo o un evento rimasto vuoto per colpa nostra se ne va."""
    dati = copy.deepcopy(dati)
    hooks = dati.get("hooks")
    if not isinstance(hooks, dict):
        return dati, 0
    tolti = 0
    for evento in list(hooks):
        gruppi = hooks[evento]
        if not isinstance(gruppi, list):
            continue
        restano, tolti_qui = [], 0
        for gruppo in gruppi:
            if isinstance(gruppo, dict) and isinstance(gruppo.get("hooks"), list):
                altri = [h for h in gruppo["hooks"] if not e_nostro(h)]
                if len(altri) != len(gruppo["hooks"]):
                    tolti_qui += len(gruppo["hooks"]) - len(altri)
                    if not altri:
                        continue
                    gruppo = {**gruppo, "hooks": altri}
            restano.append(gruppo)
        tolti += tolti_qui
        if tolti_qui and not restano:
            del hooks[evento]
        else:
            hooks[evento] = restano
    if tolti and not hooks:
        del dati["hooks"]
    return dati, tolti


def con_hook(dati: dict, secondi: int = SECONDI) -> dict:
    """Le impostazioni con i tre gestori di TCV (quelli di prima tolti: si aggiornano i percorsi, mai doppioni)."""
    dati, _ = senza_hook(dati)
    hooks = dati.setdefault("hooks", {})
    for evento, nome, con_matcher in EVENTI:
        gruppi = hooks.setdefault(evento, [])
        if not isinstance(gruppi, list):
            raise ValueError(tr("la chiave hooks.{evento} non e' una lista", evento=evento))
        gruppo = {"matcher": MATCHER} if con_matcher else {}
        gruppo["hooks"] = [gestore(nome, secondi)]
        gruppi.append(gruppo)
    return dati


def testo_impostazioni(dati: dict) -> str:
    return json.dumps(dati, indent=2, ensure_ascii=False) + "\n"


def stato(progetto: Path) -> dict:
    """Per ogni ambito: installato, file, eventi, se Python e lanciatore scritti dentro esistono ancora, errore di
    lettura."""
    out = {}
    for ambito in AMBITI:
        path = file_impostazioni(ambito, progetto)
        voce = {"installed": False, "file": str(path), "events": [], "paths_ok": None, "error": None}
        try:
            trovati = nostri(leggi_impostazioni(path))
        except ValueError as exc:
            voce["error"] = str(exc)
            trovati = []
        if trovati:
            voce["installed"] = True
            voce["events"] = sorted({e for e, _ in trovati})
            percorsi = [h.get("command") for _, h in trovati] + [a for _, h in trovati for a in h.get("args") or []
                                                                 if isinstance(a, str) and a.endswith(".py")]
            voce["paths_ok"] = all(isinstance(p, str) and Path(p).is_file() for p in percorsi)
        out[ambito] = voce
    return out


# ------------------------------------------------------------------ lo stato di una sessione
def _cartella_sessione(root: Path, sessione: str) -> Path:
    from tcv import luoghi
    chiave = hashlib.sha1(os.path.normcase(str(root)).encode("utf-8"), usedforsecurity=False).hexdigest()[:16]
    nome = re.sub(r"[^A-Za-z0-9_-]", "_", sessione or "")[:80] or "senza-sessione"
    return luoghi.base() / "claude-hook" / chiave / nome


def _file_stato(cartella: Path, rel: str) -> Path:
    return cartella / (hashlib.sha1(rel.encode("utf-8"), usedforsecurity=False).hexdigest()[:20] + ".json")


def _leggi_json(path: Path) -> dict | None:
    try:
        dati = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return dati if isinstance(dati, dict) else None


def _scrivi_json(path: Path, dati: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(dati, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


def _stati_dei_file(cartella: Path) -> list[dict]:
    out = []
    for p in sorted(cartella.glob("*.json")) if cartella.is_dir() else []:
        if p.name != "stop.json":
            dati = _leggi_json(p)
            if dati and isinstance(dati.get("file"), str):
                out.append(dati)
    return out


def _pulisci_vecchie(cartella_progetto: Path, adesso: float) -> None:
    """Le sessioni non toccate da GIORNI_STATO giorni."""
    import shutil
    for d in cartella_progetto.iterdir() if cartella_progetto.is_dir() else []:
        try:
            if d.is_dir() and adesso - d.stat().st_mtime > GIORNI_STATO * 86400:
                shutil.rmtree(d, ignore_errors=True)
        except OSError:
            continue


# ------------------------------------------------------------------ la verifica
def _relativo(root: Path, ingresso: dict) -> str | None:
    """Il file della modifica, relativo alla radice del progetto; None se manca o sta fuori."""
    voce = ingresso.get("tool_input") if isinstance(ingresso.get("tool_input"), dict) else {}
    percorso = voce.get("file_path") or voce.get("notebook_path")
    if not isinstance(percorso, str) or not percorso.strip():
        return None
    p = Path(percorso)
    if not p.is_absolute():
        cwd = ingresso.get("cwd")
        p = (Path(cwd) if isinstance(cwd, str) and cwd else root) / p
    try:
        rel = Path(os.path.abspath(p)).relative_to(root)
    except ValueError:
        return None
    rel_posix = rel.as_posix()
    if rel_posix in ("", ".") or rel_posix.split("/")[0] == ".git":
        return None
    return rel_posix


def _dal_report(root: Path, rel: str) -> set[str] | None:
    """Le impronte delle falle di `rel` nell'ultimo report del progetto; None se il report non c'e' o non si legge."""
    try:
        dati = json.loads((root / "tcv-report" / "report.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(dati, dict) or not isinstance(dati.get("findings"), list):
        return None
    return {f["fingerprint"] for f in dati["findings"]
            if isinstance(f, dict) and f.get("path") == rel and isinstance(f.get("fingerprint"), str)}


def _report_aggiornato(root: Path, file: Path) -> bool:
    try:
        return (root / "tcv-report" / "report.json").stat().st_mtime >= file.stat().st_mtime
    except OSError:
        return False


def _scansiona(root: Path, rels: list[str], tetto: float, scansione):
    """La verifica veloce dei file, in un thread: se non finisce entro `tetto` secondi si lascia stare (None).
    Anche ogni strumento ha `tetto` come timeout, cosi' i processi non restano accesi a lungo."""
    from tcv.hooks import FAST_TOOLS
    esito: dict = {}

    def lavora() -> None:
        try:
            esito["r"] = scansione(root, only=FAST_TOOLS.split(","), files=rels, timeout=max(1, int(tetto) + 1))
        except Exception as exc:  # noqa: BLE001  un errore di TCV non deve mai fermare Claude
            esito["e"] = exc

    prima = os.environ.get("TCV_REGOLE_INCLUSE")
    os.environ["TCV_REGOLE_INCLUSE"] = "1"  # solo le regole di Opengrep incluse in TCV: niente download
    try:
        t = threading.Thread(target=lavora, name="tcv-claude-hook", daemon=True)
        t.start()
        t.join(tetto)
    finally:
        if prima is None:
            os.environ.pop("TCV_REGOLE_INCLUSE", None)
        else:
            os.environ["TCV_REGOLE_INCLUSE"] = prima
    if t.is_alive():
        return None
    if "e" in esito:
        print(tr("THE CODE VERIFIER: verifica non fatta: {errore}", errore=esito["e"]), file=sys.stderr)
        return None
    return esito.get("r")


def _da_dire(f, soglia: str, solo_sicurezza: bool) -> bool:
    from tcv.models import SECURITY_CATEGORIES, Category, Severity, Status
    if f.status is not Status.ACTIVE or f.in_test or f.esempio or f.category is Category.QUALITY:
        return False
    if solo_sicurezza and f.category not in SECURITY_CATEGORIES:
        return False
    return f.severity.rank >= Severity(soglia).rank


def _cosa_fare(f) -> str:
    """La prima frase di «Come correggerlo» della pagina della regola (fino al primo punto seguito da una maiuscola)."""
    from tcv import pagine
    try:
        pagina = pagine.trova(f.tool, f.rule_id)
    except (OSError, ValueError):
        pagina = None
    testo = " ".join(str((pagina or {}).get("correggi") or "").split())
    if not testo:
        return ""
    frase = re.split(r"(?<=\.)\s+(?=[A-Z])", testo, maxsplit=1)[0]
    return frase if len(frase) <= 220 else frase[:217].rstrip() + "..."


def riga(f) -> str:
    """file:riga  gravita'  strumento/regola  messaggio, e sotto cosa fare."""
    from tcv.lingua import messaggio_di
    dove = f"{f.path or '-'}:{f.line}" if f.line else (f.path or "-")
    msg = " ".join(messaggio_di(f).split())
    testo = f"- {dove}  {f.severity.value}  {f.tool}/{f.rule_id}  {msg[:160]}"
    cosa = _cosa_fare(f)
    return testo + ("\n  " + tr("cosa fare: {cosa}", cosa=cosa) if cosa else "")


def _elenco(trovate: list) -> list[str]:
    from tcv.scoring import by_priority
    ordinate = by_priority(trovate)
    righe = [riga(f) for f in ordinate[:RIGHE]]
    if len(ordinate) > RIGHE:
        righe.append(tr("- ... e altre {n}", n=len(ordinate) - RIGHE))
    return righe


def _falso_allarme() -> str:
    return tr("Se una e' un falso allarme: sulla riga un commento `tcv: ignore[<regola>] <motivo>` (il motivo e' "
              "obbligatorio); mai per zittire un problema vero.")


def _pre(root: Path, rel: str, cartella: Path, tetto: float, scansione) -> None:
    path_stato = _file_stato(cartella, rel)
    if path_stato.is_file():
        return  # linea di base gia' presa in questa sessione
    file = root / rel
    if not file.is_file():
        _scrivi_json(path_stato, {"file": rel, "base": "nuovo", "prima": [], "segnalati": []})
        return
    dal_report = _dal_report(root, rel) if _report_aggiornato(root, file) else None
    if dal_report is not None:
        _scrivi_json(path_stato, {"file": rel, "base": "report", "prima": sorted(dal_report), "segnalati": []})
        return
    r = _scansiona(root, [rel], tetto, scansione)
    if r is not None:
        _scrivi_json(path_stato, {"file": rel, "base": "prima", "segnalati": [],
                                  "prima": sorted({f.fingerprint for f in r.findings if f.fingerprint})})


def _post(root: Path, rel: str, cartella: Path, tetto: float, scansione) -> dict | None:
    if not (root / rel).is_file():
        return None
    path_stato = _file_stato(cartella, rel)
    st = _leggi_json(path_stato)
    if st is None:  # niente linea di base (hook pre assente o fermato dal tetto): il report, se c'e'
        dal_report = _dal_report(root, rel)
        st = {"file": rel, "base": "report" if dal_report is not None else "nessuna",
              "prima": sorted(dal_report or ()), "segnalati": []}
    r = _scansiona(root, [rel], tetto, scansione)
    if r is None:
        return None
    gia = set(st.get("prima") or []) | set(st.get("segnalati") or [])
    nuove = [f for f in r.findings if f.path == rel and _da_dire(f, GRAVITA_POST, False) and f.fingerprint not in gia]
    st["segnalati"] = sorted(set(st.get("segnalati") or []) | {f.fingerprint for f in nuove})
    _scrivi_json(path_stato, st)
    if not nuove:
        return None
    righe = [tr_n(N_("THE CODE VERIFIER: {n} falla nuova in {file} dopo questa modifica:"),
                  N_("THE CODE VERIFIER: {n} falle nuove in {file} dopo questa modifica:"), n=len(nuove), file=rel)]
    righe += _elenco(nuove)
    if st["base"] == "nessuna":
        righe.append(tr("(Nessun confronto possibile: niente report del progetto ne' linea di base, quindi possono "
                        "esserci anche falle che c'erano gia'.)"))
    righe.append(tr("Vanno corrette adesso, con modifiche piccole.") + " " + _falso_allarme())
    return {"decision": "block", "reason": "\n".join(righe)}


def _stop(root: Path, cartella: Path, tetto: float, scansione) -> dict | None:
    stati = [s for s in _stati_dei_file(cartella) if (root / s["file"]).is_file()]
    if not stati:
        return None
    r = _scansiona(root, sorted({s["file"] for s in stati}), tetto, scansione)
    if r is None:
        return None
    prima = {s["file"]: set(s.get("prima") or []) for s in stati}
    path_stop = cartella / "stop.json"
    detti = set((_leggi_json(path_stop) or {}).get("segnalati") or [])
    gravi = [f for f in r.findings if f.path in prima and _da_dire(f, GRAVITA_STOP, True)
             and f.fingerprint not in prima[f.path] and f.fingerprint not in detti]
    if not gravi:
        return None
    _scrivi_json(path_stop, {"segnalati": sorted(detti | {f.fingerprint for f in gravi})})
    righe = [tr_n(N_("THE CODE VERIFIER: alla fine del lavoro resta {n} falla di sicurezza grave nuova nei file "
                     "cambiati in questa sessione:"),
                  N_("THE CODE VERIFIER: alla fine del lavoro restano {n} falle di sicurezza gravi nuove nei file "
                     "cambiati in questa sessione:"), n=len(gravi))]
    righe += _elenco(gravi)
    righe.append(tr("Da correggere prima di chiudere, oppure da spiegare all'utente se restano.") + " "
                 + _falso_allarme() + " " + tr("Questo avviso non si ripete."))
    return {"decision": "block", "reason": "\n".join(righe)}


def esegui(evento: str, ingresso: str, secondi: int = SECONDI, scansione=None, stampa=print) -> int:
    """`tcv claude hook run <evento>`: legge il JSON che manda Claude Code e, se c'e' qualcosa da dire, stampa su
    stdout il JSON di risposta. Esce sempre con 0: un problema di TCV non ferma mai Claude."""
    if scansione is None:
        from tcv.engine import scan as scansione
    try:
        dati = json.loads(ingresso) if ingresso.strip() else {}
    except ValueError:
        dati = None
    if not isinstance(dati, dict):
        print(tr("THE CODE VERIFIER: l'ingresso dell'hook non e' un oggetto JSON"), file=sys.stderr)
        return 0
    if evento == "stop" and dati.get("stop_hook_active"):
        return 0  # Claude sta gia' continuando per un hook Stop: niente giro infinito
    radice = os.environ.get("CLAUDE_PROJECT_DIR") or dati.get("cwd") or os.getcwd()
    root = Path(os.path.abspath(str(radice)))
    if not root.is_dir():
        return 0
    cartella = _cartella_sessione(root, str(dati.get("session_id") or ""))
    tetto = float(secondi * STOP_PER if evento == "stop" else secondi)
    risposta = None
    try:
        if evento == "stop":
            risposta = _stop(root, cartella, tetto, scansione)
            _pulisci_vecchie(cartella.parent, time.time())
        else:
            rel = _relativo(root, dati)
            if rel is not None and evento == "pre":
                _pre(root, rel, cartella, tetto, scansione)
            elif rel is not None:
                risposta = _post(root, rel, cartella, tetto, scansione)
    except Exception as exc:  # noqa: BLE001  un errore di TCV non deve mai fermare Claude
        print(tr("THE CODE VERIFIER: verifica non fatta: {errore}", errore=exc), file=sys.stderr)
        return 0
    if risposta:
        stampa(json.dumps(risposta, ensure_ascii=True))
    return 0
