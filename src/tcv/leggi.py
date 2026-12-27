"""Libreria di lettura per le domande sui dati (code mode, sola lettura).

`tcv py <script|-> [--data <progetto>]` esegue uno script Python con tutto
questo modulo gia' importato e stampa solo cio' che lo script stampa:

    for r in sql("select percorso, count(*) as n from risultati "
                 "where stato = 'active' group by percorso order by n desc limit 5"):
        print(r["percorso"], r["n"])

I dati del progetto (ultimo report, verdetti, storico delle scansioni) si
caricano in un database SQLite in memoria a ogni lancio, poi la connessione
diventa di sola lettura: `query_only` e un autorizzatore che accetta solo
letture. Da qui non si cambia niente: per agire ci sono i comandi.

Viste (colonne descritte in AGENTS.md): risultati, percorsi, verdetti,
scansioni, strumenti.
"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

from tcv.lingua import N_, tr

__all__ = ["sql", "uno", "mostra", "viste", "risultati", "risultato", "peggiori", "conteggi",
           "file_piu_colpiti", "regole_piu_frequenti", "andamento", "verdetti", "apri"]

_DATI = Path(".")
_CONN: sqlite3.Connection | None = None
_COLONNE: dict[str, list[str]] = {}
_RANGO = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

VISTE = {
    "risultati": """create view risultati as
        select r.id, r.strumento, r.regola, r.gravita, r.rango, r.categoria, r.percorso, r.riga, r.messaggio,
               r.stato, r.novita, r.cwe, r.anche_da, r.corretto_in, r.pacchetto, r.confidenza, r.priorita,
               r.note, coalesce(v.verdetto, r.verdetto_report) as verdetto, r.passi, r.epss, r.kev, r.prima_vista,
               r.scade_sla
        from _risultati r left join _verdetti v on v.id = r.id""",
    "percorsi": "create view percorsi as select risultato, passo, percorso, riga, testo from _percorsi",
    "verdetti": """create view verdetti as
        select id, nome, verdetto, motivo, gravita, correzione, revisore, data, scade from _verdetti""",
    "scansioni": """create view scansioni as
        select id, data, versione, commit_git, sicurezza, difetti, attivi, soppressi, nuovi, risolti,
               da_rivedere, critici, alti, medi, bassi, info from _scansioni""",
    "strumenti": """create view strumenti as
        select nome, stato, risultati, durata_s, versione, dettaglio from _strumenti""",
}

_TABELLE = """
create table _risultati (id text primary key, strumento text, regola text, gravita text, rango integer,
    categoria text, percorso text, riga integer, messaggio text, stato text, novita text, cwe text,
    anche_da text, corretto_in text, pacchetto text, confidenza text, priorita real, note text,
    verdetto_report text, passi integer, epss real, kev text, prima_vista text, scade_sla text);
create table _percorsi (risultato text, passo integer, percorso text, riga integer, testo text);
create table _verdetti (id text primary key, nome text, verdetto text, motivo text, gravita text,
    correzione text, revisore text, data text, scade text);
create table _scansioni (id text, data text, versione text, commit_git text, sicurezza integer,
    difetti integer, attivi integer, soppressi integer, nuovi integer, risolti integer, da_rivedere integer,
    critici integer, alti integer, medi integer, bassi integer, info integer);
create table _strumenti (nome text, stato text, risultati integer, durata_s real, versione text,
    dettaglio text);
"""


def apri(cartella: Path) -> None:
    """La cartella dei dati (il progetto); la usa `tcv py` prima dello script."""
    global _DATI, _CONN
    _DATI = Path(cartella).resolve()
    _CONN = None


def _priorita(f: dict) -> float:
    from tcv.models import Finding
    from tcv.scoring import priority

    try:
        return priority(Finding.from_dict(f))
    except (ValueError, KeyError, TypeError):
        return 0.0


def _solo_lettura(azione, *_):
    ok = (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION, sqlite3.SQLITE_RECURSIVE)
    return sqlite3.SQLITE_OK if azione in ok else sqlite3.SQLITE_DENY


def _connessione() -> sqlite3.Connection:
    global _CONN
    if _CONN is not None:
        return _CONN
    from tcv.comandi import carica

    ctx = carica(_DATI)
    conn = sqlite3.connect(":memory:")
    conn.executescript(_TABELLE)
    for f in ctx.lista("risultati"):
        trace = f.get("trace") or []
        conn.execute("insert into _risultati values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (
            f["id"], f.get("tool"), f.get("rule_id"), f.get("severity"), _RANGO.get(str(f.get("severity")), 0),
            f.get("category"), f.get("path"), f.get("line"), f.get("message"), f.get("status"), f.get("baseline"),
            ",".join(f.get("cwe") or []), ",".join(f.get("also_reported_by") or []), f.get("fixed_in"),
            f.get("package"), f.get("confidence"), _priorita({**f, "fingerprint": f["id"]}),
            " | ".join(f.get("notes") or []), (f.get("review") or {}).get("verdict"), len(trace), f.get("epss"),
            f.get("kev"), f.get("prima_vista"), f.get("scade_sla")))
        for n, passo in enumerate(trace, 1):
            if isinstance(passo, (list, tuple)) and len(passo) >= 3:
                conn.execute("insert into _percorsi values (?,?,?,?,?)", (f["id"], n, passo[0], passo[1], passo[2]))
    for v in ctx.stato["verdetti"]:
        conn.execute("insert into _verdetti values (?,?,?,?,?,?,?,?,?)", (
            v["id"], v.get("nome"), v.get("verdict"), v.get("reason"), v.get("severity"), v.get("fix"),
            v.get("reviewer"), v.get("date"), v.get("scade")))
    for e in ctx.stato["scansioni"]:
        sev = e.get("by_severity") or {}
        conn.execute("insert into _scansioni values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (
            e["id"], e.get("date"), e.get("tcv_version"), e.get("commit"), e.get("security"), e.get("quality"),
            e.get("active"), e.get("suppressed"), e.get("new"), e.get("resolved"), e.get("pending_review"),
            sev.get("critical", 0), sev.get("high", 0), sev.get("medium", 0), sev.get("low", 0), sev.get("info", 0)))
    for t in (ctx.report or {}).get("tools", []):
        conn.execute("insert into _strumenti values (?,?,?,?,?,?)", (
            t.get("name"), t.get("state"), t.get("findings"), t.get("duration_s"), t.get("version"), t.get("detail")))
    for nome, testo in VISTE.items():
        conn.execute(testo)
        # tcv: ignore[B608] nome viene dall'elenco fisso VISTE, non da chi chiama
        _COLONNE[nome] = [r[1] for r in conn.execute(f"pragma table_info({nome})")]
    conn.commit()
    conn.execute("pragma query_only = on")
    conn.set_authorizer(_solo_lettura)
    conn.row_factory = sqlite3.Row
    _CONN = conn
    return conn


# ------------------------------------------------------------------- SQL
_SOLA_LETTURA = N_("sola lettura: qui si fanno solo domande (select); per agire ci sono i comandi "
                    "(tcv commands)")


class QueryTroppoLunga(ValueError):
    """La query ha superato il tempo concesso da sql_con_tetti ed e' stata fermata."""


def sql(query: str, parametri=()) -> list[dict]:
    """Una query SELECT sulle viste; restituisce una lista di dizionari."""
    _solo_domande(query)
    try:
        return [dict(r) for r in _connessione().execute(query, parametri).fetchall()]
    except sqlite3.DatabaseError as exc:
        _rifiutata(exc)
        raise


def sql_con_tetti(query: str, max_righe: int, max_secondi: float, parametri=()) -> tuple[list[dict], bool]:
    """Come sql(), per le query scritte da altri (le domande di `tcv chiedi`): legge al massimo `max_righe` righe
    (il secondo valore dice se ce n'erano altre) e ferma la query dopo `max_secondi` di lavoro di SQLite
    (QueryTroppoLunga): una CTE ricorsiva senza fine o un prodotto di tabelle enorme non bloccano la domanda."""
    _solo_domande(query)
    conn = _connessione()  # prima del tempo: caricare i dati del progetto non conta
    scadenza = time.monotonic() + max_secondi
    conn.set_progress_handler(lambda: time.monotonic() > scadenza, 1000)
    try:
        cursore = conn.execute(query, parametri)
        righe = cursore.fetchmany(max_righe + 1)
        cursore.close()
    except sqlite3.DatabaseError as exc:
        if time.monotonic() > scadenza and "interrupt" in str(exc):
            raise QueryTroppoLunga(tr(_TROPPO_LUNGA, secondi=f"{max_secondi:g}")) from None
        _rifiutata(exc)
        raise
    finally:
        conn.set_progress_handler(None, 0)
    return [dict(r) for r in righe[:max_righe]], len(righe) > max_righe


_TROPPO_LUNGA = N_("la query ha superato il tempo massimo di {secondi} s ed e' stata fermata: restringerla (where, "
                   "limit) o dividerla in domande piu' piccole")


def _solo_domande(query: str) -> None:
    primo = query.lstrip().split(None, 1)[0].lower() if query.strip() else ""
    if primo not in ("select", "with", "values"):
        raise PermissionError(tr(_SOLA_LETTURA))


def _rifiutata(exc: sqlite3.DatabaseError) -> None:
    """L'autorizzatore o query_only hanno rifiutato una scrittura: lo si dice con il messaggio della sola lettura."""
    if any(s in str(exc) for s in ("not authorized", "readonly", "cannot modify")):
        raise PermissionError(tr(_SOLA_LETTURA)) from None


def uno(query: str, parametri=()):
    """Il primo valore della prima riga (o None): `uno("select count(*) from risultati")`."""
    righe = sql(query, parametri)
    return next(iter(righe[0].values())) if righe else None


def mostra(righe: list[dict], limite: int = 20) -> None:
    """Stampa le righe in colonne, al massimo `limite` (0 = tutte)."""
    if not righe:
        print("niente")
        return
    scelte = righe if not limite else righe[:limite]
    colonne = list(scelte[0])
    testo = [[("-" if r[c] in (None, "") else str(r[c])).replace("\n", " ")[:80] for c in colonne] for r in scelte]
    larghe = [max(len(c), *(len(t[i]) for t in testo)) for i, c in enumerate(colonne)]
    print("  ".join(c.ljust(w) for c, w in zip(colonne, larghe, strict=True)).rstrip())
    for t in testo:
        print("  ".join(v.ljust(w) for v, w in zip(t, larghe, strict=True)).rstrip())
    if len(scelte) < len(righe):
        print(f"({len(righe)} righe, {len(scelte)} mostrate)")


def viste() -> dict[str, list[str]]:
    """Le viste e le loro colonne."""
    _connessione()
    return {nome: list(colonne) for nome, colonne in _COLONNE.items()}


# ------------------------------------------------------ domande frequenti
def risultati(gravita: str | None = None, strumento: str | None = None, percorso: str | None = None,
              categoria: str | None = None, solo_attivi: bool = True, limite: int | None = None) -> list[dict]:
    """I risultati dal piu' urgente. `gravita` e' la minima (critical, high, medium, low, info)."""
    dove: list[str] = []
    par: list = []
    if solo_attivi:
        dove.append("stato = 'active'")
    if gravita:
        dove.append("rango >= ?")
        par.append(_RANGO[gravita])
    for colonna, valore in (("strumento", strumento), ("categoria", categoria)):
        if valore:
            dove.append(f"{colonna} = ?")
            par.append(valore)
    if percorso:
        dove.append("percorso like ?")
        par.append(percorso.replace("\\", "/") + "%")
    # tcv: ignore[B608] colonne fisse scritte qui sopra, i valori passano come ? in par
    q = "select * from risultati" + (" where " + " and ".join(dove) if dove else "")
    q += " order by priorita desc, percorso, riga"
    if limite:
        q += f" limit {int(limite)}"
    return sql(q, par)


def risultato(id_o_inizio: str) -> dict | None:
    """Un risultato dall'id o dal suo inizio (almeno 4 caratteri), con i passi del percorso dei dati."""
    righe = sql("select * from risultati where id = ? or (length(?) >= 4 and id like ? || '%')",
                (id_o_inizio, id_o_inizio, id_o_inizio))
    if len(righe) != 1:
        return None
    r = righe[0]
    r["percorso_dei_dati"] = sql("select passo, percorso, riga, testo from percorsi where risultato = ? "
                                 "order by passo", (r["id"],))
    return r


def peggiori(n: int = 10) -> list[dict]:
    """Gli `n` risultati attivi da guardare per primi."""
    return risultati(limite=n)


def conteggi(per: str = "gravita", solo_attivi: bool = True) -> dict:
    """Quanti risultati per gravita, strumento, categoria, percorso, regola o verdetto."""
    if per not in ("gravita", "strumento", "categoria", "percorso", "regola", "verdetto", "stato", "novita"):
        raise ValueError("per: gravita, strumento, categoria, percorso, regola, verdetto, stato o novita")
    dove = " where stato = 'active'" if solo_attivi else ""
    # tcv: ignore[B608] per e' controllato sull'elenco delle colonne qui sopra
    righe = sql(f"select {per} as k, count(*) as n from risultati{dove} group by {per} "  # noqa: S608
                "order by n desc, k")
    return {r["k"]: r["n"] for r in righe}


def file_piu_colpiti(n: int = 10) -> list[dict]:
    return sql("select percorso, count(*) as risultati, max(rango) as rango_max, "
               "sum(categoria in ('security','secret','dependency','supply-chain')) as sicurezza "
               "from risultati where stato = 'active' group by percorso order by rango_max desc, risultati desc "
               "limit ?", (n,))


def regole_piu_frequenti(n: int = 10) -> list[dict]:
    return sql("select strumento, regola, count(*) as risultati, max(gravita) as gravita from risultati "
               "where stato = 'active' group by strumento, regola order by risultati desc limit ?", (n,))


def andamento() -> list[dict]:
    """Le scansioni registrate, dalla piu' vecchia."""
    return sql("select * from scansioni order by data")


def verdetti() -> list[dict]:
    return sql("select * from verdetti")


def _json(v) -> str:  # comodo per stampare un dizionario
    return json.dumps(v, ensure_ascii=False, indent=2)
