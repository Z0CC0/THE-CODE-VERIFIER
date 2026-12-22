"""Tutti i progetti in un posto: elenco, verifica di ognuno e cruscotto.

L'elenco sta nella cartella di THE CODE VERIFIER (non in un progetto):
%LOCALAPPDATA%\\THE-CODE-VERIFIER\\progetti\\progetti.json su Windows,
~/Library/Application Support/THE-CODE-VERIFIER/progetti su macOS,
~/.local/share/the-code-verifier/progetti su Linux; TCV_PROGETTI_DIR per sceglierla.

Un progetto e' una cartella del computer oppure un repository GitHub
(`github:proprietario/nome`): TCV lo clona nella sua cartella con il git del
computer (e le sue credenziali) e prima di ogni verifica lo aggiorna.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from html import escape
from pathlib import Path

from tcv import __version__
from tcv.context import ANALYZED_LANGUAGES
from tcv.runner import first_line, run, which

SCHEMA = 1
GITHUB = re.compile(r"^github:(?P<repo>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)$")


def cartella() -> Path:
    if os.environ.get("TCV_PROGETTI_DIR"):
        return Path(os.environ["TCV_PROGETTI_DIR"]).expanduser()
    if sys.platform.startswith("win"):
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
        return base / "THE-CODE-VERIFIER" / "progetti"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "THE-CODE-VERIFIER" / "progetti"
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "the-code-verifier" / "progetti"


def file_elenco() -> Path:
    return cartella() / "progetti.json"


def carica() -> tuple[list[dict], bool]:
    """(progetti, saltato): saltato se il file e' di una versione piu' nuova."""
    try:
        data = json.loads(file_elenco().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return [], False
    s = data.get("schema", 1) if isinstance(data, dict) else 1
    if isinstance(s, bool) or not isinstance(s, (int, float)) or s > SCHEMA:
        return [], True
    return [p for p in data.get("progetti", []) if isinstance(p, dict) and p.get("id")], False


def testo_elenco(progetti: list[dict]) -> str:
    return json.dumps({"schema": SCHEMA, "progetti": progetti}, indent=2, ensure_ascii=False) + "\n"


def scrivi_elenco(progetti: list[dict]) -> Path:
    path = file_elenco()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".progetti.", suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(testo_elenco(progetti))
    os.replace(tmp, path)
    return path


def nuovo(sorgente: str, nome: str | None = None, non_fidato: bool = False) -> dict:
    """Un progetto da aggiungere: cartella esistente o github:proprietario/nome."""
    m = GITHUB.match(sorgente.strip())
    if m:
        repo = m.group("repo")
        percorso = cartella() / "cloni" / repo.replace("/", "__")
        nome = nome or repo.split("/")[1]
        chiave = f"github:{repo.lower()}"
    else:
        p = Path(sorgente).expanduser().resolve()
        if not p.is_dir():
            raise ValueError("non e' una cartella che esiste ne' github:proprietario/nome")
        # Windows e macOS non distinguono le maiuscole nei percorsi, Linux si'
        chiave = str(p).lower() if sys.platform.startswith("win") or sys.platform == "darwin" else str(p)
        percorso, nome = p, nome or p.name
    return {"id": hashlib.sha1(chiave.encode(), usedforsecurity=False).hexdigest()[:12], "nome": nome,
            "sorgente": f"github:{m.group('repo')}" if m else str(percorso), "percorso": str(percorso),
            "non_fidato": bool(non_fidato), "aggiunto": datetime.now(timezone.utc).isoformat(timespec="seconds")}


def aggiorna_clone(progetto: dict) -> str:
    """Clona o aggiorna un progetto GitHub. Restituisce cosa e' successo."""
    m = GITHUB.match(progetto["sorgente"])
    if not m:
        return ""
    git = which("git")
    if not git:
        raise RuntimeError("serve git per i progetti su GitHub")
    dest = Path(progetto["percorso"])
    url = f"https://github.com/{m.group('repo')}.git"
    if (dest / ".git").is_dir():
        for args in (["fetch", "--quiet", "--depth", "50", "origin"], ["reset", "--quiet", "--hard", "FETCH_HEAD"]):
            res = run([git, *args], cwd=dest, timeout=600)
            if res.returncode != 0:
                raise RuntimeError(f"git {args[0]}: {first_line(res.stderr) or res.returncode}")
        return "aggiornato"
    dest.parent.mkdir(parents=True, exist_ok=True)
    res = run([git, "clone", "--quiet", "--depth", "50", url, str(dest)], timeout=900)
    if res.returncode != 0:
        raise RuntimeError(f"git clone: {first_line(res.stderr) or res.returncode}")
    return "clonato"


def riassunto(percorso: Path) -> dict:
    """I numeri dell'ultima verifica di un progetto, dal suo tcv-report/report.json e dallo storico."""
    out: dict = {"verificato": None}
    try:
        data = json.loads((percorso / "tcv-report" / "report.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return out
    attivi = [f for f in data.get("findings", []) if f.get("status") == "active"]
    gravi = sum(1 for f in attivi if f.get("severity") in ("critical", "high")
                and f.get("category") in ("security", "secret", "dependency", "supply-chain"))
    guida = [f for f in attivi if f.get("tool") == "guida"]
    guida_run = next((t for t in data.get("tools", []) if t.get("name") == "guida"), None)
    eseguiti = [t["name"] for t in data.get("tools", []) if t.get("state") == "ok"]
    out.update({
        "verificato": data.get("started"), "versione_tcv": data.get("version"),
        "strumenti": len(eseguiti), "linguaggi": sorted((data.get("project") or {}).get("languages") or {}),
        "senza_strumenti": sorted(set((data.get("project") or {}).get("languages") or {}) - ANALYZED_LANGUAGES),
        "sicurezza": data.get("scores", {}).get("security"), "difetti": data.get("scores", {}).get("quality"),
        "attivi": len(attivi), "gravi": gravi, "nuovi": (data.get("baseline") or {}).get("new"),
        "da_rivedere": sum(1 for f in attivi if not f.get("review")),
        "guida": None if not guida_run or guida_run.get("state") != "ok" else len(guida),
        "mancanti": [t["name"] for t in data.get("tools", []) if t.get("state") in ("missing", "failed")],
        "report": str(percorso / "tcv-report" / "report.html"),
    })
    try:
        righe = (percorso / ".tcv-history.jsonl").read_text(encoding="utf-8").splitlines()
        out["andamento"] = [json.loads(r).get("security") for r in righe[-12:] if r.strip()]
    except (OSError, ValueError):
        out["andamento"] = []
    return out


# ---------------------------------------------------------------- cruscotto
def _colore(v) -> str:
    if not isinstance(v, (int, float)):
        return "#9ca3af"
    return "#16a34a" if v >= 80 else "#f59e0b" if v >= 50 else "#dc2626"


def copertura(r: dict) -> str:
    """Quanto vale il punteggio: 100 senza strumenti adatti non vuol dire «sicuro»."""
    if r.get("verificato") is None:
        return "-"
    if not r.get("linguaggi"):
        return "nessun codice riconosciuto"
    parti = []
    if r.get("senza_strumenti"):
        parti.append("non analizzati: " + ", ".join(r["senza_strumenti"]))
    if r.get("mancanti"):
        parti.append("mancano: " + ", ".join(r["mancanti"][:4]) + (" …" if len(r["mancanti"]) > 4 else ""))
    return "; ".join(parti) or f"{r.get('strumenti', 0)} strumenti"


def ordine(r: dict) -> tuple:
    """Prima i piu' a rischio: punteggio di sicurezza basso, poi molti problemi gravi."""
    s = r.get("sicurezza")
    return (s if isinstance(s, (int, float)) else -1, -(r.get("gravi") or 0))


def _linea(valori: list) -> str:
    vals = [v for v in valori if isinstance(v, (int, float))]
    if len(vals) < 2:
        return ""
    w, h = 90, 22
    pts = " ".join(f"{i * w / (len(vals) - 1):.1f},{h - v * h / 100:.1f}" for i, v in enumerate(vals))
    return f"<svg width='{w}' height='{h}' viewBox='0 0 {w} {h}'><polyline fill='none' stroke='#2563eb' " \
           f"stroke-width='1.5' points='{pts}'/></svg>"


def cruscotto(progetti: list[dict], righe: dict[str, dict]) -> str:
    """Una pagina HTML sola, senza script esterni: un progetto per riga."""
    corpo = []
    for p in sorted(progetti, key=lambda p: (*ordine(righe.get(p["id"], {})), p["nome"].lower())):
        r = righe.get(p["id"], {})
        report = r.get("report")
        link = f"<a href='{escape(Path(report).as_uri())}'>report</a>" if report and Path(report).is_file() else "-"
        guida = "-" if r.get("guida") is None else ("ok" if r["guida"] == 0 else f"{r['guida']} problemi")
        corpo.append(
            "<tr>"
            f"<td><b>{escape(p['nome'])}</b><br><small>{escape(p['sorgente'])}</small></td>"
            f"<td>{escape((r.get('verificato') or 'mai')[:16].replace('T', ' '))}</td>"
            f"<td style='color:{_colore(r.get('sicurezza'))}'><b>{r.get('sicurezza', '-')}</b></td>"
            f"<td style='color:{_colore(r.get('difetti'))}'>{r.get('difetti', '-')}</td>"
            f"<td>{r.get('gravi', '-')}</td><td>{r.get('attivi', '-')}</td>"
            f"<td>{'-' if r.get('nuovi') is None else r['nuovi']}</td><td>{r.get('da_rivedere', '-')}</td>"
            f"<td>{guida}</td><td>{escape(copertura(r))}</td><td>{_linea(r.get('andamento', []))}</td><td>{link}</td>"
            + (f"<td class='err'>{escape(r['errore'])}</td>" if r.get("errore") else "<td></td>")
            + "</tr>")
    adesso = datetime.now(timezone.utc).isoformat(timespec="minutes").replace("T", " ")
    return f"""<!DOCTYPE html>
<html lang="it"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<title>THE CODE VERIFIER - cruscotto dei progetti</title>
<style>
body{{font-family:system-ui,Segoe UI,sans-serif;margin:24px;color:#111}}
table{{border-collapse:collapse;width:100%}}th,td{{border-bottom:1px solid #e5e7eb;padding:8px;text-align:left;
vertical-align:middle}}th{{background:#f9fafb;font-size:13px}}small{{color:#6b7280}}.err{{color:#dc2626;font-size:12px}}
</style></head><body>
<h1>Cruscotto dei progetti</h1>
<p>{len(progetti)} progetti &middot; aggiornato {adesso} UTC &middot; THE CODE VERIFIER {__version__}.
Prima i progetti con il punteggio di sicurezza piu' basso. <i>Gravi</i>: problemi di sicurezza critical o high attivi.
<i>Guida</i>: controllo del sistema dei comandi. <i>Copertura</i>: un punteggio alto vale solo se gli strumenti
adatti a quei linguaggi sono stati eseguiti; «mancano» = strumenti utili non installati (tcv setup).</p>
<table><tr><th>Progetto</th><th>Ultima verifica (UTC)</th><th>Sicurezza</th><th>Difetti</th><th>Gravi</th>
<th>Attivi</th><th>Nuovi</th><th>Da rivedere</th><th>Guida</th><th>Copertura</th><th>Andamento</th><th>Report</th>
<th></th></tr>
{''.join(corpo) or "<tr><td colspan='13'>Nessun progetto: tcv progetti aggiungi &lt;cartella o github:proprietario/nome&gt;</td></tr>"}
</table></body></html>
"""


def scrivi_cruscotto(progetti: list[dict], righe: dict[str, dict]) -> Path:
    path = cartella() / "cruscotto.html"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(cruscotto(progetti, righe), encoding="utf-8")
    return path


def verifica_progetto(p: dict, claude: bool = False, progress=None) -> dict:
    """Aggiorna il clone (se GitHub), verifica il progetto e restituisce il suo riassunto."""
    from tcv.verifica import verifica

    try:
        stato_clone = aggiorna_clone(p)
        percorso = Path(p["percorso"])
        if not percorso.is_dir():
            raise RuntimeError(f"la cartella non c'e' piu': {percorso}")
        verifica(percorso, installa_mancanti=False, claude=claude, untrusted=bool(p.get("non_fidato")),
                 progress=progress)
    except (RuntimeError, ValueError, OSError) as exc:
        return {**riassunto(Path(p["percorso"])), "errore": str(exc)}
    return {**riassunto(percorso), **({"clone": stato_clone} if stato_clone else {})}
