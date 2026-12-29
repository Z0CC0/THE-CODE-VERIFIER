"""I nomi fissi del sistema dei comandi in inglese (THE COMMAND v8, regola dell'utente del 22/12/2026).

Fino alla 1.1.5 aree, azioni, parametri, campi e chiavi delle risposte erano mezzi italiani e mezzi inglesi
(`preferences.change language=` accanto a `settings.cambia soglia=`). Dalla 1.1.6 quello che TCV stampa e' in
inglese; i nomi italiani di prima restano accettati come sinonimi (nei comandi, in `run`, in `inspect`, in
`--fields`), come i nomi della guida v7.

Il codice dei comandi continua a chiamare le cose con i nomi italiani: i parametri nelle definizioni
(`definisci(..., params={"gravita": ...})`) e le chiavi dei dati che i comandi restituiscono. Le tabelle qui sotto
li traducono ai bordi: `definisci` per i parametri, la stampa di `exec`, `run` e `inspect` per le chiavi. Un
parametro o una chiave nuovi si scrivono gia' in inglese, oppure in italiano con la loro riga qui (un collaudo
controlla che nel registro non resti un nome italiano).

Restano come sono, e il perche' e' scritto accanto: le chiavi di report.json (uno schema con versione letto da altri
programmi), le viste SQL di `tcv py` (domande gia' scritte dalle AI) e i valori dei dati (testi, non nomi fissi).
"""

from __future__ import annotations

# ------------------------------------------------------------------ comandi
# id di prima -> id di adesso. Gli id della guida v7 (`risultati.elenco`, `impostazioni.leggi`...) si aggiungono
# in comandi.definisci a partire da questi.
COMANDI = {
    "risultati.list": "findings.list",
    "risultati.read": "findings.read",
    "risultati.attestato": "findings.certificate",
    "risultati.esporta": "findings.export",
    "risultati.chiedi": "findings.ask",
    "risultati.spiega": "findings.explain",
    "scansioni.esegui": "scans.run",
    "scansioni.verifica": "scans.verify",
    "scansioni.dast": "scans.dast",
    "scansioni.fuzz": "scans.fuzz",
    "scansioni.api": "scans.api",
    "scansioni.list": "scans.list",
    "scansioni.read": "scans.read",
    "scansioni.grafico": "scans.chart",
    "scansioni.confronta": "scans.compare",
    "verdetti.list": "verdicts.list",
    "verdetti.read": "verdicts.read",
    "verdetti.aggiungi": "verdicts.add",
    "verdetti.importa": "verdicts.import",
    "verdetti.automatici": "verdicts.auto",
    "verdetti.triage": "verdicts.triage",
    "verdetti.elimina": "verdicts.delete",
    "verdetti.condivisi": "verdicts.shared",
    "strumenti.list": "tools.list",
    "strumenti.read": "tools.read",
    "strumenti.scarica": "tools.download",
    "dipendenze.controlla": "dependencies.check",
    "ci.mostra": "ci.show",
    "ci.installa": "ci.install",
    "correzioni.list": "fixes.list",
    "correzioni.applica": "fixes.apply",
    "correzioni.proponi_ai": "fixes.propose_ai",
    "correzioni.list_ai": "fixes.list_ai",
    "correzioni.applica_ai": "fixes.apply_ai",
    "progetti.list": "projects.list",
    "progetti.read": "projects.read",
    "progetti.aggiungi": "projects.add",
    "progetti.togli": "projects.remove",
    "progetti.verifica": "projects.verify",
    "progetti.cruscotto": "projects.dashboard",
    "progetti.cambia": "projects.change",
    "progetti.famiglie": "projects.families",
    "progetti.notte": "projects.nightly",
    "progetti.pianifica": "projects.schedule",
    "progetti.settimanale": "projects.weekly",
    "progetti.rapporti": "projects.reports",
    "settings.crea": "settings.create",
    "settings.cambia": "settings.change",
    "settings.installa_hook": "settings.install_hook",
    "settings.rimuovi_hook": "settings.remove_hook",
    "soppressioni.list": "suppressions.list",
    "soppressioni.aggiungi": "suppressions.add",
    "soppressioni.elimina": "suppressions.delete",
    "regole.list": "rules.list",
    "regole.read": "rules.read",
    "notifiche.read": "notifications.read",
    "notifiche.cambia": "notifications.change",
    "notifiche.prova": "notifications.test",
}

# aree (in status, in inspect) e tipi dei riferimenti
AREE = {"risultati": "findings", "scansioni": "scans", "verdetti": "verdicts", "strumenti": "tools",
        "dipendenze": "dependencies", "correzioni": "fixes", "progetti": "projects", "soppressioni": "suppressions",
        "regole": "rules", "notifiche": "notifications", "impostazioni": "settings"}
TIPI = {"risultato": "finding", "verdetto": "verdict", "scansione": "scan", "strumento": "tool",
        "progetto": "project", "regola": "rule"}

# ---------------------------------------------------------------- parametri
# nome italiano -> nome inglese, uguale in tutti i comandi che lo hanno
PARAMETRI = {
    # risultati, verdetti, ricerche
    "stato": "status", "gravita": "severity", "strumento": "tool", "strumenti": "tools", "categoria": "category",
    "percorso": "path", "nuovi": "new", "da_rivedere": "pending_review", "raggruppa": "group",
    "risultato": "finding", "risultati": "findings", "verdetto": "verdict", "scansione": "scan",
    "progetto": "project", "regola": "rule", "regole": "rules", "correzioni": "fixes", "correzione": "fix",
    "nome": "name", "motivo": "reason", "revisore": "reviewer", "scade": "expires", "posizione": "position",
    "fino_alla_correzione": "until_fixed", "cerca": "search",
    # report e scansioni
    "formati": "formats", "senza_percorsi": "no_paths", "salta": "skip", "confronta": "compare",
    "non_fidato": "untrusted", "fidato": "trusted", "storico": "history", "cambiati": "changed",
    "in_stage": "staged", "verifica_segreti": "verify_secrets", "immagini": "images",
    "limite_claude": "claude_limit", "indirizzo": "url", "minuti": "minutes", "mostra": "show",
    "funzione": "function", "secondi": "seconds", "ingresso": "input", "eccezioni_attese": "expected_exceptions",
    "esempi": "examples", "remoto": "remote", "solo_lettura": "read_only", "prima": "before", "dopo": "after",
    "cartella": "folder",
    # Claude
    "domanda": "question", "modello": "model", "sforzo": "effort", "stima": "estimate", "limite": "limit",
    "attendi": "wait", "paralleli": "parallel", "collaudi": "tests", "tentativi": "attempts",
    # dipendenze, CI, strumenti
    "pacchetto": "package", "riutilizzabile": "reusable",
    # progetti, automazione, notifiche
    "sorgente": "source", "report_dentro": "report_in_project", "tutto": "all", "famiglia": "family",
    "ora": "time", "togli": "remove", "prova": "show", "attive": "enabled",
    # impostazioni: i nomi delle chiavi di .tcv.toml dove dicono la stessa cosa
    "sovrascrivi": "overwrite", "forza": "force", "soglia": "fail_on", "solo_nuovi": "only_new",
    "errore_strumenti": "fail_on_tool_error", "escludi": "exclude", "disattiva": "disable",
    "regole_semgrep": "semgrep_rules", "regole_incluse": "bundled_rules", "soglia_complessita": "complexity_threshold",
    "tipi_completi": "check_untyped", "dipendenze_online": "online_dependencies", "test": "tests",
    "mutazioni": "mutation", "link_online": "online_links", "todo_giorni": "todo_days",
}

# valori dei parametri (risultati.list status=, scans.fuzz input=, fixes.apply fixes=)
VALORI = {"attivi": "active", "soppressi": "suppressed", "tutti": "all", "testo": "text", "tutte": "all"}

# ------------------------------------------------------------------- chiavi
# chiavi dei dati delle risposte (e campi di --fields): i nomi dei parametri, piu' queste
CHIAVI = {
    **PARAMETRI,
    "aggiunto": "added", "altro_hook": "other_hook", "anche": "see_also", "andamento": "trend",
    "attivi": "active", "avvisi": "warnings", "avviso_sla": "sla_warning", "azione": "action",
    "codice_morto": "dead_code",
    "cambio_difetti": "defects_change", "cambio_sicurezza": "security_change", "chiave": "key",
    "comandi": "commands", "comando": "command", "contati": "counted", "copertura": "coverage", "correggi": "fix",
    "correggibili": "fixable", "corregge": "fixes", "corretto": "correct", "costo_batch_usd": "batch_cost_usd",
    "costo_massimo_usd": "max_cost_usd", "costo_stimato_usd": "estimated_cost_usd",
    "costo_subito_usd": "immediate_cost_usd", "cruscotto": "dashboard", "da_fare": "to_do",
    "da_guardare": "to_look_at", "da_scegliere": "to_choose", "dati": "data_folder", "deprecata": "deprecated",
    "difetti": "defects", "ecosistema": "ecosystem", "ecosistemi": "ecosystems", "errore": "error",
    "errori": "errors", "esempio": "in_example", "esito": "outcome", "esposizione": "exposure",
    "eta_giorni": "age_days", "fatti": "done", "fiducia": "trust", "gia_fatto": "already_done",
    "giro": "run", "gravi": "serious", "impronta": "sha256", "installa": "install", "installabili": "installable",
    "installato": "installed", "invariati": "unchanged", "inviata": "sent", "inviato": "sent",
    "istantanea": "snapshot", "linguaggio": "language", "lotto_in_sospeso": "pending_batch", "malevolo": "malicious",
    "mancanti": "missing", "mantenuto": "maintained", "membri": "members", "messaggio_strumento": "tool_message",
    "motivi": "reasons",
    "non_corretti": "not_fixed", "note": "notes", "notifica": "notification", "peggiore": "worst",
    "peggiore_nome": "worst_name", "peggiore_stato": "worst_state", "per_gravita": "by_severity", "perche": "why", "prima_vista": "first_seen",
    "problemi": "problems",
    "progetti": "projects", "pubblicata": "published", "rapporti": "reports", "registro": "log",
    "report_illeggibile": "report_unreadable",
    "riassunto": "summary", "richieste": "requests", "richieste_tipiche": "typical_requests",
    "riepilogo": "summary", "riga": "line", "righe": "lines", "ripresa": "resumed", "risolti": "resolved",
    "saltate": "skipped", "sbagliato": "wrong", "scade_sla": "sla_due", "scaricati": "downloaded",
    "scritto": "written",
    "settimanale": "weekly", "sicura": "safe", "sicurezza": "security", "significa": "meaning", "simili": "similar",
    "soppressioni": "suppressions", "spiegazione": "explanation", "testo": "text", "tipo": "type",
    "titolo": "title", "token_ingresso_stimati": "estimated_input_tokens",
    "token_uscita_stimati": "estimated_output_tokens", "uguali": "unchanged", "verificato": "checked",
    "versione": "version",
}

# chiavi che in un comando vogliono dire un'altra cosa
CHIAVI_DEL_COMANDO = {
    "verdicts.shared": {"data": "date"},
    "dependencies.check": {"avvisi": "advisories"},
}

# chiavi i cui valori hanno per chiavi dei dati (gravita', categorie, linguaggi...), non dei nomi da tradurre
LIBERE = {"by_severity", "by_category", "security_by_severity", "per_gravita", "choices", "buckets", "languages",
          "stack", "top_rules", "counts"}


def comando(cid: str) -> str:
    return COMANDI.get(cid, cid)


def parametro(nome: str) -> str:
    return PARAMETRI.get(nome, nome)


def tipo(nome: str) -> str:
    return TIPI.get(nome, nome)


def area(nome: str) -> str:
    return AREE.get(nome, nome)


def campo(nome: str, cid: str | None = None) -> str:
    return CHIAVI_DEL_COMANDO.get(cid or "", {}).get(nome) or CHIAVI.get(nome, nome)


def in_inglese(valore, cid: str | None = None):
    """Le chiavi dei dati con i nomi inglesi, a ogni livello (i valori non cambiano)."""
    proprie = CHIAVI_DEL_COMANDO.get(cid or "", {})

    def giro(v, libere: bool):
        if isinstance(v, dict):
            if libere:
                return {k: giro(x, False) for k, x in v.items()}
            out = {}
            for k, x in v.items():
                nuovo = (proprie.get(k) or CHIAVI.get(k, k)) if isinstance(k, str) else k
                if nuovo != k and (nuovo in v or nuovo in out):
                    nuovo = k  # mai due chiavi in una: resta il nome di prima (un collaudo lo segnala)
                out[nuovo] = giro(x, k in LIBERE)
            return out
        if isinstance(v, list):
            return [giro(x, False) for x in v]
        return v

    return giro(valore, False)
