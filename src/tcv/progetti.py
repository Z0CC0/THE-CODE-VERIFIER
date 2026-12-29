"""Tutti i progetti in un posto: elenco, verifica di ognuno e cruscotto.

L'elenco sta nella cartella di THE CODE VERIFIER (non in un progetto):
%USERPROFILE%\\.the-code-verifier\\progetti\\progetti.json su Windows,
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
import shutil
import re
import sys
import tempfile
from datetime import datetime, timezone
from html import escape
from pathlib import Path

from tcv.lingua import messaggio_di, tr
from tcv import __version__, luoghi
from tcv.context import ANALYZED_LANGUAGES
from tcv.models import SEMPLIFICA
from tcv.runner import SEGRETI_GITHUB, first_line, run, which
from tcv.voto import FULL, NONE, PARTIAL, non_valutabile, numero, parziale, per_colore, spiega, stato, valore

SCHEMA = 1
GITHUB = re.compile(r"^github:(?P<repo>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)$")


def cartella() -> Path:
    return luoghi.progetti()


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
    elenco = [p for p in data.get("progetti", []) if isinstance(p, dict) and p.get("id")]
    for p in elenco:  # nel file i cloni sono relativi alla cartella dei progetti; qui tutti assoluti
        if isinstance(p.get("percorso"), str) and p["percorso"]:
            clone = str(p.get("sorgente", "")).startswith("github:")
            p["percorso"] = str(luoghi.assoluto(p["percorso"], cartella(), segmento="cloni" if clone else None))
    return elenco, False


def testo_elenco(progetti: list[dict]) -> str:
    """Il testo di progetti.json: i percorsi dentro la cartella dei progetti (i cloni di TCV) relativi, cosi' la
    cartella si puo' spostare; quelli fuori (le cartelle dei progetti) assoluti."""
    radice = cartella()
    su_disco = [{**p, "percorso": luoghi.relativo(p["percorso"], radice)} if isinstance(p.get("percorso"), str) else p
                for p in progetti]
    return json.dumps({"schema": SCHEMA, "progetti": su_disco}, indent=2, ensure_ascii=False) + "\n"


def scrivi_elenco(progetti: list[dict]) -> Path:
    path = file_elenco()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".progetti.", suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(testo_elenco(progetti))
    os.replace(tmp, path)
    return path


def dati(progetto: dict) -> Path:
    """Dove stanno report e storico di un progetto: nella sua cartella per i cloni di TCV e per i progetti
    aggiunti prima della 0.8 (campo report assente), fuori (nella cartella di TCV) per gli altri: TCV non
    scrive niente nelle cartelle dei progetti locali, che spesso altri strumenti o persone stanno usando."""
    if progetto.get("report") == "fuori":
        return cartella() / "report" / str(progetto["id"])
    return Path(progetto["percorso"])


MAX_COPIA = 500 * 1024 * 1024


def in_rete(percorso: Path) -> bool:
    """Una cartella condivisa in rete (\\\\computer\\cartella): molti strumenti non ci lavorano (cmd.exe non la
    accetta come cartella corrente, Semgrep si blocca)."""
    return str(percorso).startswith(("\\\\", "//"))


def copia_locale(percorso: Path, saltati: list[str] | None = None) -> Path:
    """Una copia provvisoria della cartella in rete, senza le cartelle escluse; chi la usa la cancella.
    Junction e link simbolici non si seguono (porterebbero nella copia file di fuori, o il progetto dentro se
    stesso): i loro percorsi relativi finiscono in `saltati`, perche' il report lo dica."""
    import tempfile

    from tcv import letture
    from tcv.context import DEFAULT_EXCLUDED_DIRS
    dest = Path(tempfile.mkdtemp(prefix="tcv-rete-"))
    radice_vera = letture.destinazione(percorso) or str(percorso)
    totale = 0
    for radice, cartelle, file in os.walk(percorso):
        rel = Path(radice).relative_to(percorso)
        tenute = []
        for c in cartelle:
            if c in DEFAULT_EXCLUDED_DIRS:
                continue
            completo = Path(radice) / c
            if letture.collegamento(completo) or (letture.punto_di_rianalisi(completo) and not letture.dentro(
                    letture.destinazione(completo), radice_vera)):
                if saltati is not None:
                    saltati.append((rel / c).as_posix())
                continue
            tenute.append(c)
        cartelle[:] = tenute
        (dest / rel).mkdir(parents=True, exist_ok=True)
        for nome in file:
            sorgente = Path(radice) / nome
            if sorgente.is_symlink() and not letture.dentro(letture.destinazione(sorgente), radice_vera):
                if saltati is not None:
                    saltati.append((rel / nome).as_posix())
                continue
            try:
                totale += sorgente.stat().st_size
                if totale > MAX_COPIA:
                    shutil.rmtree(dest, ignore_errors=True)
                    raise RuntimeError(tr("la cartella in rete supera {mb} MB: copiarla in locale", mb=MAX_COPIA // 1048576))
                shutil.copy2(sorgente, dest / rel / nome)
            except OSError:
                continue
    return dest


def nuovo(sorgente: str, nome: str | None = None, non_fidato: bool = False, report_dentro: bool = False) -> dict:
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
            raise ValueError(tr("non e' una cartella che esiste ne' github:proprietario/nome"))
        # Windows e macOS non distinguono le maiuscole nei percorsi, Linux si'
        chiave = str(p).lower() if sys.platform.startswith("win") or sys.platform == "darwin" else str(p)
        percorso, nome = p, nome or p.name
    voce = {"id": hashlib.sha1(chiave.encode(), usedforsecurity=False).hexdigest()[:12], "nome": nome,
            "sorgente": f"github:{m.group('repo')}" if m else str(percorso), "percorso": str(percorso),
            "non_fidato": bool(non_fidato), "aggiunto": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    if not m:
        voce["report"] = "dentro" if report_dentro else "fuori"
    return voce


def _radici_locali() -> list[Path]:
    """Dove cercare i cloni dell'utente: TCV_CLONI_LOCALI (separati da ;) o le cartelle solite."""
    if os.environ.get("TCV_CLONI_LOCALI"):
        return [Path(x).expanduser() for x in os.environ["TCV_CLONI_LOCALI"].split(";") if x.strip()]
    casa = Path.home()
    return [casa / "source" / "repos", casa / "repos", casa / "src", casa / "Documents" / "GitHub",
            casa / "Desktop" / "HUB" / "3. APP" / "CLAUDE" / "THE HUB"]


def clone_locale(repo: str) -> Path | None:
    """Un clone dell'utente dello stesso repository (stesso origin), da cui copiare gli oggetti git: meno rete e
    meno tempo. Si cerca fino a due livelli sotto le cartelle solite."""
    voluto = repo.lower().removesuffix(".git")
    for radice in _radici_locali():
        if not radice.is_dir():
            continue
        candidati = [d for d in radice.iterdir() if d.is_dir()]
        candidati += [s for d in candidati for s in d.iterdir() if s.is_dir()] if len(candidati) < 200 else []
        for d in candidati:
            config = d / ".git" / "config"
            try:
                testo = config.read_text(encoding="utf-8", errors="replace").lower()
            except OSError:
                continue
            if f"github.com/{voluto}.git" in testo or f"github.com/{voluto}\n" in testo \
                    or f"github.com:{voluto}.git" in testo:
                return d
    return None


def aggiorna_clone(progetto: dict) -> str:
    """Clona o aggiorna un progetto GitHub. Restituisce cosa e' successo."""
    m = GITHUB.match(progetto["sorgente"])
    if not m:
        return ""
    git = which("git")
    if not git:
        raise RuntimeError(tr("serve git per i progetti su GitHub"))
    dest = Path(progetto["percorso"])
    url = f"https://github.com/{m.group('repo')}.git"
    if (dest / ".git").is_dir():
        # I file come sono nel repository: con core.autocrlf (predefinito su Windows) gli script .sh avrebbero gli
        # a capo di Windows e shellcheck segnalerebbe ogni riga, anche se nel repository sono giusti.
        locale = run([git, "config", "--local", "--get", "core.autocrlf"], cwd=dest, timeout=60).stdout.strip()
        if locale != "false":
            run([git, "config", "--local", "core.autocrlf", "false"], cwd=dest, timeout=60)
        for args in (["fetch", "--quiet", "--depth", "50", "origin"], ["reset", "--quiet", "--hard", "FETCH_HEAD"]):
            res = run([git, *args], cwd=dest, timeout=600, segreti=SEGRETI_GITHUB)  # repository privati con gh
            if res.returncode != 0:
                raise RuntimeError(f"git {args[0]}: {first_line(res.stderr) or res.returncode}")
        if locale != "false":
            # riscrive i file gia' scaricati con gli a capo del repository: senza l'indice git li considera da
            # rifare (checkout-index --force non basta, perche' li crede gia' aggiornati)
            (dest / ".git" / "index").unlink(missing_ok=True)
            run([git, "reset", "--quiet", "--hard", "HEAD"], cwd=dest, timeout=600)
        return "aggiornato"
    dest.parent.mkdir(parents=True, exist_ok=True)
    vicino = clone_locale(m.group("repo"))
    riferimento = ["--reference-if-able", str(vicino), "--dissociate"] if vicino else []
    res = run([git, "clone", "--quiet", "--depth", "50", "-c", "core.autocrlf=false", *riferimento, url, str(dest)],
              timeout=900, segreti=SEGRETI_GITHUB)
    if res.returncode != 0:
        raise RuntimeError(f"git clone: {first_line(res.stderr) or res.returncode}")
    return "clonato"


def analizza(progetto: dict, tutto: bool = False):
    """Aggiorna il clone (progetti GitHub) e analizza un progetto confrontando con la volta prima.
    Restituisce (risultato, errore, invariato): risultato None se c'e' un errore o se il progetto e' invariato
    (stesso commit, verificato da poco; tutto=True lo rifa' comunque). Non scrive report: lo fa chi chiama."""
    from tcv.engine import scan
    try:
        aggiorna_clone(progetto)
        root = Path(progetto["percorso"])
        if not tutto:
            motivo = invariato(root, dati(progetto))
            if motivo:
                return None, None, motivo
        base = dati(progetto) / "tcv-report" / "report.json"
        from tcv.baseline import nome_da_parte, rotto
        da_parte = base.is_file() and rotto(base)  # si rifa' senza confronto; scrivi_risultato lo mette da parte
        saltati: list[str] = []
        copia = copia_locale(root, saltati) if in_rete(root) else None
        try:
            result = scan(copia or root, baseline_path=base if base.is_file() and not da_parte else None,
                          untrusted=bool(progetto.get("non_fidato")))
            from tcv.lingua import M_
            if da_parte:
                result.warnings.append(M_("Il report di prima (report.json) era rovinato: messo da parte come {nome} "
                                          "e rifatto il controllo senza confronto con la volta prima.",
                                          nome=nome_da_parte(base)))
            if saltati:  # i collegamenti della cartella in rete non sono entrati nella copia analizzata
                result.warnings.append(M_("Collegamenti della cartella in rete non copiati, junction o link "
                                          "simbolici ({n}): {elenco}. I file a cui portano non sono stati analizzati.",
                                          n=len(saltati), elenco=", ".join(saltati[:5])
                                          + (f" (+{len(saltati) - 5})" if len(saltati) > 5 else "")))
            if dati(progetto).resolve() != root.resolve():  # verdetti salvati accanto ai report (finestra, --data)
                from tcv.comandi import _applica_verdetti_di
                _applica_verdetti_di(dati(progetto), result)
            return result, None, None
        finally:
            if copia:
                shutil.rmtree(copia, ignore_errors=True)
    except (RuntimeError, ValueError, OSError) as exc:
        return None, str(exc), None


def scrivi_risultato(progetto: dict, result) -> list[Path]:
    """Report e storico di un progetto appena analizzato, nella sua cartella dei dati."""
    from tcv.baseline import metti_da_parte
    from tcv.cli import write_outputs
    from tcv.history import append, entry_for
    from tcv.verifica import FORMATI
    dove = dati(progetto)
    dove.mkdir(parents=True, exist_ok=True)
    metti_da_parte(dove / "tcv-report" / "report.json")  # un report rovinato non si sovrascrive: si rinomina
    scritti = write_outputs(result, dove / "tcv-report", FORMATI)
    append(dove, entry_for(result, __version__))
    return scritti


# ---------------------------------------------------------------- famiglie
_PAROLE_VUOTE = {"the", "il", "lo", "la", "i", "gli", "le", "un", "una", "a", "an", "my", "app"}


def _parti(nome: str) -> list[str]:
    return [x for x in re.split(r"[-_. ]+", str(nome)) if x]


def _inizio_comune(a: list[str], b: list[str]) -> int:
    """Quante parti iniziali hanno in comune due nomi (0 se sono solo articoli, come THE in THE-QUANT e THE-PC)."""
    k = 0
    while k < min(len(a), len(b)) and a[k].lower() == b[k].lower():
        k += 1
    return 0 if all(w.lower() in _PAROLE_VUOTE for w in a[:k]) else k


def famiglie(progetti: list[dict]) -> dict[str, str | None]:
    """La famiglia di ogni progetto (id -> nome o None). Impostata (campo famiglia; "" = nessuna) o dedotta dal
    nome: la parte iniziale piu' lunga in comune con almeno un altro progetto (ATLAS-code e ATLAS-max -> ATLAS,
    THE-CORD e THE-CORD-LITE -> THE-CORD); un inizio fatto solo di articoli (THE-QUANT e THE-PC) non e' una
    famiglia."""
    parti = {p["id"]: _parti(p["nome"]) for p in progetti}
    out: dict[str, str | None] = {}
    for p in progetti:
        if isinstance(p.get("famiglia"), str):
            out[p["id"]] = p["famiglia"].strip() or None
            continue
        meglio = max((_inizio_comune(parti[p["id"]], parti[q["id"]]) for q in progetti if q["id"] != p["id"]),
                     default=0)
        out[p["id"]] = "-".join(parti[p["id"]][:meglio]) if meglio else None
    # stesso nome di famiglia scritto con maiuscole diverse: vale il primo
    visti: dict[str, str] = {}
    for pid, fam in out.items():
        if fam:
            out[pid] = visti.setdefault(fam.lower(), fam)
    return out


def insieme(membri: list[dict]) -> dict:
    """Il punteggio d'insieme di una famiglia dalle righe dei suoi progetti: media e peggiore della sicurezza,
    problemi gravi, attivi e nuovi sommati."""
    con_voto = [r for r in membri if valore(r) is not None]
    verificati = [r for r in membri if valore(r) is not None or non_valutabile(r)]
    peggiore = min(con_voto, key=lambda r: r["sicurezza"], default=None)
    somma = lambda k: sum(int(r.get(k) or 0) for r in membri)
    return {"progetti": len(membri), "verificati": len(verificati),
            "sicurezza": round(sum(r["sicurezza"] for r in con_voto) / len(con_voto)) if con_voto else None,
            "security_state": _stato_insieme(verificati, bool(con_voto)),
            "difetti": round(sum(r.get("difetti") or 0 for r in verificati) / len(verificati)) if verificati else None,
            "peggiore": peggiore["sicurezza"] if peggiore else None,
            "peggiore_nome": peggiore.get("nome") if peggiore else None,
            "peggiore_stato": stato(peggiore) if peggiore else None,
            "gravi": somma("gravi"), "attivi": somma("attivi"), "nuovi": somma("nuovi")}


def voto_peggiore(i: dict) -> str:
    """Il voto del progetto peggiore di una famiglia, come lo mostrano gli altri voti."""
    return numero({"sicurezza": i.get("peggiore"), "security_state": i.get("peggiore_stato")})


def _stato_insieme(verificati: list[dict], con_voto: bool) -> str | None:
    """Lo stato del voto di una famiglia: vale tutto solo se vale tutto quello di ogni progetto."""
    if verificati and not con_voto:
        return NONE
    if any(parziale(r) or non_valutabile(r) for r in verificati):
        return PARTIAL
    return FULL if any(stato(r) for r in verificati) else None


ORE_DI_VALIDITA = 20  # le basi delle vulnerabilita' cambiano ogni giorno: oltre, si riverifica comunque


def invariato(percorso: Path, dove: Path | None = None) -> str | None:
    """Perche' non serve riverificare il progetto, o None: stesso commit senza modifiche, stessa versione di
    TCV, ultima verifica da meno di ORE_DI_VALIDITA ore."""
    from datetime import datetime, timezone

    from tcv import __version__
    git = which("git")
    if not git or not (percorso / ".git").exists():
        return None
    try:
        dove = dove or percorso
        righe = (dove / ".tcv-history.jsonl").read_text(encoding="utf-8").splitlines()
        ultima = json.loads(next(r for r in reversed(righe) if r.strip()))
        rep = json.loads((dove / "tcv-report" / "report.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, StopIteration):
        return None
    if ultima.get("tcv_version") != __version__ or rep.get("version") != __version__:
        return None
    try:
        quando = datetime.fromisoformat(str(ultima.get("date")))
    except ValueError:
        return None
    if (datetime.now(timezone.utc) - quando).total_seconds() > ORE_DI_VALIDITA * 3600:
        return None
    commit = run([git, "rev-parse", "--short", "HEAD"], cwd=percorso, timeout=30).stdout.strip()
    if ultima.get("commit") is None and dove != percorso:
        return None
    sporco = run([git, "status", "--porcelain", "--untracked-files=no"], cwd=percorso, timeout=60).stdout.strip()
    if not commit or commit != ultima.get("commit") or sporco:
        return None
    return tr("invariato dal {data} (commit {commit})", data=str(ultima.get('date'))[:16].replace('T', ' '),
              commit=commit)


def riassunto(percorso: Path, progetto: Path | None = None) -> dict:
    """I numeri dell'ultima verifica di un progetto, dal suo tcv-report/report.json e dallo storico.
    `percorso` e' dove stanno report e storico; `progetto` la cartella del progetto, se e' altrove."""
    from tcv.baseline import rotto
    out: dict = {"verificato": None}
    file = percorso / "tcv-report" / "report.json"
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = None
    if not isinstance(data, dict) or not isinstance(data.get("findings", []), list):
        if file.is_file() and rotto(file):  # c'e' ma e' rovinato: non e' «mai verificato»
            out["report_illeggibile"] = True
        return out
    attivi = [f for f in data.get("findings", []) if f.get("status") == "active" and f.get("tool") != SEMPLIFICA]
    contati = _contati(data, percorso, progetto)
    out.update(_numeri_report(data, attivi, percorso, contati))
    out["andamento"] = _andamento(percorso)
    out["cambio_sicurezza"] = _cambio(out["andamento"])
    out.update(_confronto_e_scadenze(data))
    contano = [f for f in attivi if not (f.get("in_test") and f.get("category") not in _SEMPRE)]
    out["primi"] = [_primo(f) for f in contano[:3]]  # il report e' gia' in ordine di priorita'
    out["correggibili"] = sum(1 for f in contati if _correggibile(f))  # come summary.read fixable
    from tcv import setup
    out["installabili"], out["a_mano"] = setup.come_installare(
        [m for m in out["mancanti"] if m not in ("tests", "guida")])
    out["aggiornare_a_mano"] = _da_aggiornare(attivi)
    out["ci_vecchia"] = _ci_vecchia(progetto or percorso)
    out["comandi"] = _comandi(percorso, out)
    return out


def _nomi_per_stato(strumenti: list[dict], stato: str) -> list[str]:
    return [t["name"] for t in strumenti if t.get("state") == stato]


def _contati(data: dict, percorso: Path, progetto: Path | None) -> list[dict]:
    """I risultati che contano nei quattro numeri di summary.read (tcv.sintesi.conta), con i verdetti salvati dopo
    la verifica accanto ai report e nel progetto: gravi e correggibili sono gli stessi della schermata Controlla."""
    from tcv.prompt import _verdetti_di
    from tcv.sintesi import conta
    verdetti = _verdetti_di(percorso)
    if progetto is not None and Path(progetto) != percorso:
        verdetti = {**_verdetti_di(Path(progetto)), **verdetti}
    return [f for f in data.get("findings", []) if isinstance(f, dict)
            and conta(f, verdetti.get(str(f.get("fingerprint"))) or f.get("review") or {})]


def _numeri_report(data: dict, attivi: list[dict], percorso: Path, contati: list[dict]) -> dict:
    """Punteggi, strumenti, linguaggi e conteggi del report. attivi = tutti i risultati attivi; contati = quelli che
    contano nei numeri (summary.read active); gravi = i critical o high fra i contati, di qualunque gruppo: lo stesso
    numero di summary.read e di findings.list counted=true severity=high."""
    gravi = sum(1 for f in contati if f.get("severity") in ("critical", "high"))
    strumenti = data.get("tools", [])
    eseguiti = _nomi_per_stato(strumenti, "ok")
    linguaggi = (data.get("project") or {}).get("languages") or {}
    punteggi = data.get("scores", {})
    return {
        "verificato": data.get("started"), "versione_tcv": data.get("version"),
        "strumenti": len(eseguiti), "linguaggi": sorted(linguaggi),
        "senza_strumenti": sorted(set(linguaggi) - ANALYZED_LANGUAGES),
        "sicurezza": punteggi.get("security"), "security_state": punteggi.get("security_state"),
        "not_checked": punteggi.get("not_checked") or [], "difetti": punteggi.get("quality"),
        "attivi": len(attivi), "contati": len(contati), "gravi": gravi,
        "nuovi": (data.get("baseline") or {}).get("new"),
        "da_rivedere": sum(1 for f in attivi if not f.get("review")),
        "guida": _guida(strumenti, attivi),
        "mancanti": _nomi_per_stato(strumenti, "missing"),
        "falliti": _nomi_per_stato(strumenti, "failed"),
        "report": str(percorso / "tcv-report" / "report.html"),
        **_documenti(percorso),
    }


def _documenti(percorso: Path) -> dict:
    """report.pdf e report.txt accanto al report HTML (None se non sono ancora stati scritti: report.write)."""
    base = percorso / "tcv-report"
    return {f"report_{k}": str(base / f"report.{k}") if (base / f"report.{k}").is_file() else None
            for k in ("pdf", "txt")}


def _guida(strumenti: list[dict], attivi: list[dict]) -> int | None:
    """Quanti consigli di guida, se guida ha girato (None se no)."""
    guida_run = next((t for t in strumenti if t.get("name") == "guida"), None)
    if not guida_run or guida_run.get("state") != "ok":
        return None
    return len([f for f in attivi if f.get("tool") == "guida"])


def _andamento(percorso: Path) -> list:
    """Il punteggio di sicurezza delle ultime 12 verifiche, dallo storico."""
    try:
        righe = (percorso / ".tcv-history.jsonl").read_text(encoding="utf-8").splitlines()
        return [json.loads(r).get("security") for r in righe[-12:] if r.strip()]
    except (OSError, ValueError):
        return []


def _cambio(andamento: list):
    """Di quanto e' cambiato il punteggio di sicurezza dalla verifica prima (None con meno di due numeri, o se
    l'ultima non ne ha uno)."""
    if not andamento or andamento[-1] is None:
        return None
    vals = [v for v in andamento if isinstance(v, (int, float))]
    return vals[-1] - vals[-2] if len(vals) >= 2 else None


def _confronto_e_scadenze(data: dict) -> dict:
    baseline = data.get("baseline") or {}
    sla = data.get("sla") if isinstance(data.get("sla"), dict) else {}
    return {"risolti": len(baseline.get("resolved_findings") or []),
            "tornati": baseline.get("returned") or 0,
            "fuori_sla": int(sla.get("fuori") or 0),
            "entro_7_giorni_sla": int(sla.get("entro_7_giorni") or 0),
            "avvisa_sla": sla.get("avvisa", True) is not False,
            "in_scadenza": len(data.get("in_scadenza") or [])}


def _primo(f: dict) -> dict:
    return {"gravita": f.get("severity"), "file": f.get("path"), "riga": f.get("line"),
            "strumento": f.get("tool"), "regola": f.get("rule_id"),
            "messaggio": " ".join(messaggio_di(f).split())[:140]}


def _ci_vecchia(cartella: Path) -> str | None:
    """La versione del workflow di TCV nella CI, se non e' aggiornato (None se aggiornato o non di TCV)."""
    from tcv import ci
    stato_ci = ci.stato(cartella)
    return stato_ci.get("versione") if stato_ci.get("di_tcv") and not stato_ci.get("aggiornato") else None


_SEMPRE = {"secret", "dependency", "supply-chain"}  # contano anche nei collaudi (vedi scoring)
_CORREGGIBILI = {"unpinned-action", "unpinned-requirement", "unpinned-base-image", "unpinned-compose-image",
                 "artipacked", "mql-esito-ignorato", "adhoc-packages"}  # artipacked: persist-credentials; adhoc-packages: versione fissata


def _correggibile(f: dict) -> bool:
    """tcv fix lo sistema da solo? (le regole di correzioni.py, e le dipendenze con una correzione compatibile)"""
    if f.get("rule_id") in _CORREGGIBILI:
        return True
    if f.get("category") == "dependency" and f.get("fixed_in") and f.get("version"):
        from tcv.correzioni_dipendenze import ramo
        return ramo(f["fixed_in"]) == ramo(f["version"])
    return False


_GRAVI = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


# La nota «Catena» (tcv.filters, tcv.catene) e' scritta nella lingua della scansione e il report puo' essere letto
# in un'altra: per ogni lingua il prefisso, la frase prima della dipendenza da aggiornare e il segno della
# dipendenza diretta (tests/test_lingua_correzioni_b.py controlla che seguano i testi di catene.py).
_CATENA = (("Catena: ", re.compile(r"si sistema aggiornando (\S+)$"), "dipendenza diretta"),
           ("Chain: ", re.compile(r"fixed by updating (\S+)$"), "direct dependency"))


def _da_aggiornare_per(f: dict) -> str | None:
    """La dipendenza diretta da aggiornare per l'avviso `f`, dalla sua nota «Catena» (in qualunque lingua)."""
    for nota in f.get("notes") or []:
        for prefisso, aggiorna, diretta in _CATENA:
            if nota.startswith(prefisso):
                m = aggiorna.search(nota)
                return m.group(1) if m else (f.get("package") if diretta in nota else None)
    return None


def _da_aggiornare(attivi: list[dict]) -> list[dict]:
    """Le dipendenze dirette da aggiornare a mano: quelle che portano un pacchetto vulnerabile la cui correzione
    cambia la versione principale (tcv fix non la fa da solo). Dalla nota «Catena» dell'avviso."""
    from tcv.correzioni_dipendenze import ramo
    per: dict[str, dict] = {}
    for f in attivi:
        if f.get("category") != "dependency" or not (f.get("version") and f.get("fixed_in")):
            continue
        if ramo(f["fixed_in"]) == ramo(f["version"]):
            continue  # la corregge tcv fix
        chi = _da_aggiornare_per(f)
        if not chi:
            continue
        voce = per.setdefault(chi, {"aggiorna": chi, "porta": [], "gravita": "info"})
        cosa = f"{f.get('package')} {f.get('version')}"
        if cosa not in voce["porta"]:
            voce["porta"].append(cosa)
        if _GRAVI.get(str(f.get("severity")), 0) > _GRAVI.get(voce["gravita"], 0):
            voce["gravita"] = f.get("severity")
    return sorted(per.values(), key=lambda v: (-_GRAVI.get(v["gravita"], 0), v["aggiorna"]))


def _comandi(percorso: Path, r: dict) -> list[str]:
    """Cosa lanciare per sistemare, in ordine: prima cio' che fa da solo."""
    dove = f'"{percorso}"'
    out = []
    if r.get("correggibili"):
        n = r["correggibili"]
        out.append(tr("tcv fix {dove} --dry-run   (poi --yes: {n} correzione sicura)", dove=dove, n=n) if n == 1 else
                   tr("tcv fix {dove} --dry-run   (poi --yes: {n} correzioni sicure)", dove=dove, n=n))
    for v in (r.get("aggiornare_a_mano") or [])[:5]:
        out.append(tr("aggiornare a mano {aggiorna}: porta {porta} ({gravita}), corretto solo in una versione "
                      "principale nuova; cercare una versione che lo usi, poi i test", aggiorna=v['aggiorna'],
                      porta=', '.join(v['porta'][:3]), gravita=v['gravita']))
    if r.get("ci_vecchia"):
        out.append(tr("tcv ci installa {dove}   (il workflow di TCV nella CI e' della {versione}: lo aggiorna, "
                      "poi un commit)", dove=dove, versione=r['ci_vecchia']))
    if r.get("installabili"):
        out.append(f"tcv setup --only {','.join(r['installabili'])}")
    for nome, come in (r.get("a_mano") or {}).items():
        out.append(tr("{nome}: qui non si installa da solo; {come}", nome=nome, come=come).rstrip("; "))
    if r.get("falliti"):
        out.append(tr("non riusciti nell'ultima verifica: {falliti} (il motivo e' nel report, sezione strumenti)",
                      falliti=', '.join(r['falliti'])))
    if r.get("da_rivedere"):
        out.append(tr("tcv findings.list pending_review=true --data {dove}   (o in Claude Code: «verifica e correggi»)",
                      dove=dove))
    return out


# ---------------------------------------------------------------- cruscotto
def _colore(v) -> str:
    if not isinstance(v, (int, float)):
        return "#9ca3af"
    return "#16a34a" if v >= 80 else "#f59e0b" if v >= 50 else "#dc2626"


def _con_titolo(titolo: str, nomi, detti: set, massimo: int = 99) -> list[str]:
    """«mancano: a, b, c, d …» senza quelli gia' detti; niente se non ne resta nessuno."""
    resto = [x for x in nomi or [] if x not in detti]
    return [titolo + ", ".join(resto[:massimo]) + (" …" if len(resto) > massimo else "")] if resto else []


def copertura(r: dict) -> str:
    """Quanto vale il punteggio: 100 senza strumenti adatti non vuol dire «sicuro»."""
    if r.get("verificato") is None:
        return "-"
    if not r.get("linguaggi"):
        return tr("nessun codice riconosciuto")
    voci = r.get("not_checked") or []  # spiega() li ha gia' detti: non si ripetono
    linguaggi = {v.get("language") for v in voci}
    motori = {m for v in voci for m in v.get("missing") or []}
    parti = [*spiega(r), *_con_titolo(tr("non analizzati: "), r.get("senza_strumenti"), linguaggi),
             *_con_titolo(tr("mancano: "), r.get("installabili"), motori, 4),
             *_con_titolo(tr("qui non si installano: "), r.get("a_mano"), set()),
             *_con_titolo(tr("non riusciti: "), r.get("falliti"), motori)]
    return "; ".join(parti) or tr("{n} strumenti", n=r.get('strumenti', 0))


def ordine(r: dict) -> tuple:
    """Prima i piu' a rischio: punteggio di sicurezza basso, poi molti problemi gravi."""
    s = valore(r)
    return (-1 if s is None else s, -(r.get("gravi") or 0))


def cruscotto(progetti: list[dict], righe: dict[str, dict]) -> str:
    """Una pagina HTML sola, senza script ne' librerie esterne: filtri, ricerca, ordinamento, famiglie, grafici
    dell'andamento (vedi cruscotto.py)."""
    from tcv.cruscotto import pagina
    return pagina(progetti, righe)


def per_progetto(p: dict, r: dict) -> dict:
    """I comandi di un progetto GitHub puntano alla propria copia: quella di TCV si azzera a ogni verifica."""
    if not str(p.get("sorgente", "")).startswith("github:") or not r.get("comandi"):
        return r
    copia = tr("<la tua copia di {nome}>", nome=p['sorgente'].split('/', 1)[-1])
    comandi = [c.replace(f'"{p["percorso"]}"', copia) for c in r["comandi"]]
    return {**r, "comandi": [f"tcv verifica {copia} --no-installa", *comandi]}


def _dettaglio(p: dict, r: dict, aperto: bool, grafico: str = "") -> str:
    r = per_progetto(p, r)
    if r.get("verificato") is None:
        return (f"<details><summary><b>{escape(p['nome'])}</b> &middot; {tr('mai verificato')}</summary>"
                f"<p><code>tcv progetti verifica {escape(p['nome'])}</code></p></details>")
    cambio = r.get("cambio_sicurezza")
    freccia = "" if cambio in (None, 0) else (f" ({'+' if cambio > 0 else ''}{cambio})")
    novita = _novita(r)
    testa = (f"<b>{escape(p['nome'])}</b> &middot; {tr('sicurezza')} <b style='color:{_colore(per_colore(r))}'>"
             f"{numero(r)}</b>{freccia} &middot; {tr('difetti')} {r.get('difetti', '-')}"
             + (tr(" &middot; {novita} dall'ultima verifica", novita=', '.join(novita)) if novita else ""))
    primi = "".join(_primo_html(x) for x in r.get("primi") or [])
    comandi = "".join(f"<li><code>{escape(c)}</code></li>" for c in r.get("comandi") or [])
    corpo = (f"<p><b>{tr('Da guardare per primi')}</b></p><ol>{primi}</ol>" if primi
             else f"<p>{tr('Niente che conti nel punteggio.')}</p>")
    corpo += f"<p><b>{tr('Per sistemare')}</b></p><ul>{comandi}</ul>" if comandi else ""
    scadenze = _scadenze(r)
    corpo += f"<p class='sla'>{' &middot; '.join(scadenze)}</p>" if scadenze else ""
    if r.get("errore"):
        corpo += f"<p class='err'>{tr('Ultima verifica non riuscita: ')}{escape(r['errore'])}</p>"
    return f"<details{' open' if aperto else ''}><summary>{testa}</summary>{grafico}{corpo}</details>"


def _novita(r: dict) -> list[str]:
    novita = []
    if r.get("nuovi") is not None:
        novita.append(tr("{n} nuovi", n=r['nuovi']))
    if r.get("risolti"):
        novita.append(tr("{n} risolti", n=r['risolti']))
    if r.get("tornati"):
        novita.append(tr("{n} tornati", n=r['tornati']))
    return novita


def _primo_html(x: dict) -> str:
    return (f"<li><span class='sev-{escape(str(x['gravita']))}'>{escape(str(x['gravita']))}</span> "
            f"<code>{escape(str(x['file'] or '-'))}{':' + str(x['riga']) if x.get('riga') else ''}</code> "
            f"{escape(x['messaggio'])} <small>({escape(str(x['strumento']))} {escape(str(x['regola']))})</small></li>")


def _scadenze(r: dict) -> list[str]:
    scadenze = []
    if r.get("fuori_sla"):
        scadenze.append(tr("<b>{n} problemi di sicurezza fuori SLA</b> (oltre i giorni di [sla] dalla prima comparsa)",
                           n=r['fuori_sla']))
    if r.get("entro_7_giorni_sla"):
        scadenze.append(tr("{n} escono dallo SLA entro 7 giorni", n=r['entro_7_giorni_sla']))
    if r.get("in_scadenza"):
        scadenze.append(tr("{n} soppressioni, commenti o verdetti scadono entro 10 giorni (riquadro nel report)",
                           n=r['in_scadenza']))
    return scadenze


def scrivi_cruscotto(progetti: list[dict], righe: dict[str, dict]) -> Path:
    path = cartella() / "cruscotto.html"
    path.parent.mkdir(parents=True, exist_ok=True)
    from tcv.report import _atomic_write
    _atomic_write(path, cruscotto(progetti, righe))
    return path
