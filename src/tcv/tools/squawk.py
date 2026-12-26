"""squawk: migrazioni SQL di PostgreSQL che bloccano il database.

Un `CREATE INDEX` senza `CONCURRENTLY`, un vincolo nuovo controllato subito, un cambio di tipo di una colonna: su
una tabella piena tengono bloccate letture o scritture per secondi o minuti, e intanto il programma in produzione
resta fermo. squawk (https://squawk.dev) legge le migrazioni senza collegarsi a nessun database.

Parte se ci sono file `.sql` in una cartella di migrazioni (`migrations`, `supabase/migrations`, `db/migration`,
`prisma/migrations`...). Restano fuori i file che si capisce essere di SQLite o MySQL (le regole valgono solo
per PostgreSQL) e le regole di stile (`prefer-*`); i blocchi su una tabella creata nello stesso file non contano
(e' vuota). Le cancellazioni e i cambi di nome sono informativi: di solito sono voluti, ma il codice gia' in uso
che cerca il vecchio nome fallisce.
"""

from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import first_line, run
from tcv.tools.base import Tool, ToolFailure
from tcv.lingua import M_, N_, tr
from tcv.letture import righe

_CARTELLE = {"migrations", "migration", "migrate"}
# SQL che non e' di PostgreSQL: SQLite (AUTOINCREMENT, PRAGMA) o MySQL (AUTO_INCREMENT, ENGINE=, `nomi`)
_NON_POSTGRES = re.compile(r"\bAUTOINCREMENT\b|\bAUTO_INCREMENT\b|\bENGINE\s*=|^\s*PRAGMA\b|`\w+`", re.IGNORECASE | re.MULTILINE)
_NOME = r'((?:"?\w+"?\.)?"?\w+"?)'
_CREATA = re.compile(r"\bcreate\s+(?:(?:global\s+|local\s+)?(?:temp|temporary|unlogged)\s+)?table\s+"
                     r"(?:if\s+not\s+exists\s+)?" + _NOME, re.IGNORECASE)
_TOCCATA = re.compile(r"\b(?:alter\s+table(?:\s+if\s+exists)?(?:\s+only)?|\bon(?:\s+only)?)\s+" + _NOME, re.IGNORECASE)

# Regola -> (gravita', cosa succede). Le altre regole di squawk (stile, prefer-*, timeout) non vengono riportate.
REGOLE: dict[str, tuple[Severity, str]] = {
    "require-concurrent-index-creation": (
        Severity.LOW, M_("CREATE INDEX senza CONCURRENTLY blocca le scritture sulla tabella finche' l'indice non e' "
                         "pronto")),
    "require-concurrent-index-deletion": (
        Severity.LOW, M_("DROP INDEX senza CONCURRENTLY blocca la tabella intera")),
    "require-concurrent-reindex": (Severity.LOW, M_("REINDEX senza CONCURRENTLY blocca la tabella")),
    "require-concurrent-partition-detach": (
        Severity.LOW, M_("DETACH PARTITION senza CONCURRENTLY blocca la tabella")),
    "constraint-missing-not-valid": (
        Severity.LOW, M_("il vincolo nuovo controlla tutta la tabella tenendo ferme le scritture: aggiungerlo NOT VALID "
                         "e poi VALIDATE CONSTRAINT in una seconda migrazione")),
    "adding-foreign-key-constraint": (
        Severity.LOW, M_("chiave esterna nuova: blocca le scritture su tutte e due le tabelle mentre le controlla; "
                         "meglio NOT VALID e poi VALIDATE CONSTRAINT")),
    "adding-field-with-default": (
        Severity.LOW, M_("colonna nuova con un valore predefinito calcolato: riscrive tutta la tabella tenendola "
                         "bloccata")),
    "changing-column-type": (
        Severity.LOW, M_("cambiare il tipo di una colonna riscrive la tabella tenendola bloccata del tutto (anche le "
                         "letture)")),
    "adding-not-nullable-field": (
        Severity.LOW, M_("SET NOT NULL controlla tutta la tabella tenendola bloccata: prima un vincolo CHECK NOT VALID")),
    "adding-serial-primary-key-field": (
        Severity.LOW, M_("chiave primaria nuova su una tabella esistente: la riscrive tenendola bloccata")),
    "disallowed-unique-constraint": (
        Severity.LOW, M_("vincolo UNIQUE aggiunto alla tabella: costruisce l'indice tenendola bloccata; prima CREATE "
                         "UNIQUE INDEX CONCURRENTLY, poi il vincolo USING INDEX")),
    "adding-required-field": (
        Severity.LOW, M_("colonna NOT NULL senza valore predefinito: gli inserimenti del codice gia' in uso falliscono")),
    "ban-concurrent-index-creation-in-transaction": (
        Severity.MEDIUM, M_("CREATE INDEX CONCURRENTLY dentro una transazione: PostgreSQL lo rifiuta e la migrazione "
                            "fallisce")),
    "transaction-nesting": (
        Severity.LOW, M_("BEGIN o COMMIT dentro una migrazione che lo strumento esegue gia' in una transazione")),
    "ban-uncommitted-transaction": (Severity.LOW, M_("BEGIN senza COMMIT: la transazione resta aperta")),
    "ban-truncate-cascade": (Severity.LOW, M_("TRUNCATE ... CASCADE svuota anche tutte le tabelle collegate")),
    "renaming-column": (
        Severity.INFO, M_("colonna rinominata: il codice gia' in uso che la cerca col vecchio nome fallisce finche' non "
                          "viene aggiornato")),
    "renaming-table": (
        Severity.INFO, M_("tabella rinominata: il codice gia' in uso che la cerca col vecchio nome fallisce")),
    "ban-drop-column": (
        Severity.INFO, M_("colonna cancellata: i dati si perdono e il codice che la usa ancora fallisce")),
    "ban-drop-table": (Severity.INFO, M_("tabella cancellata: i dati si perdono")),
    "ban-drop-database": (Severity.INFO, M_("database cancellato")),
    "ban-drop-not-null": (
        Severity.INFO, M_("la colonna accetta di nuovo valori vuoti: il codice che la legge deve saperlo")),
}
# Blocchi che su una tabella appena creata (vuota) non durano niente.
_BLOCCHI = {"require-concurrent-index-creation", "constraint-missing-not-valid", "adding-foreign-key-constraint",
            "adding-field-with-default", "changing-column-type", "adding-not-nullable-field",
            "adding-serial-primary-key-field", "disallowed-unique-constraint", "adding-required-field"}


def migrazioni(ctx: ProjectContext) -> list[str]:
    return [f for f in ctx.scan_files if f.lower().endswith(".sql")
            and any(p.lower() in _CARTELLE for p in PurePosixPath(f).parts[:-1])]


def _nome(testo: str) -> str:
    nome = testo.replace('"', "").lower()
    return nome.removeprefix("public.")


def _create_nel_file(testo: str) -> set[str]:
    return {_nome(m.group(1)) for m in _CREATA.finditer(testo)}


class Squawk(Tool):
    name = "squawk"
    description = N_("Migrazioni SQL di PostgreSQL che bloccano il database (indici, vincoli, cambi di tipo)")
    executables = ("squawk",)
    cacheable = True
    license = "Apache-2.0 / MIT"
    install = {"any": N_("tcv setup --only squawk (scaricato da GitHub con l'impronta controllata)")}

    def applicable(self, ctx: ProjectContext):
        return bool(migrazioni(ctx)), tr("nessuna migrazione SQL (cartelle migrations, supabase/migrations...)")

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        file: list[str] = []
        altri: list[str] = []
        for rel in migrazioni(ctx):
            try:
                testo = (ctx.root / rel).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            (altri if _NON_POSTGRES.search(testo) else file).append(rel)
        if not file:
            return [], f"{len(altri)} migrazioni non di PostgreSQL (SQLite o MySQL): non controllate"
        out: list[Finding] = []
        non_letti: set[str] = set()
        for i in range(0, len(file), 200):  # la riga di comando di Windows ha un limite
            res = run([exe, "--reporter", "json", *file[i:i + 200]], cwd=ctx.root, timeout=cfg.timeout)
            if res.timed_out:
                raise ToolFailure("timeout")
            # 0 nessun problema, 1 problemi trovati
            if res.returncode not in (0, 1) or not res.stdout.lstrip().startswith("["):
                raise ToolFailure(first_line(res.stderr) or first_line(res.stdout) or f"exit code {res.returncode}")
            trovati, rotti = parse_squawk(res.stdout, ctx)
            out += trovati
            non_letti |= rotti
        dettagli = [f"{len(file)} migrazioni"]
        if non_letti:
            dettagli.append(f"{len(non_letti)} non lette (sintassi non di PostgreSQL?)")
        if altri:
            dettagli.append(f"{len(altri)} di SQLite o MySQL saltate")
        return out, "; ".join(dettagli)


def _tabella_nuova(righe: list[str], riga: int, fine: int) -> bool:
    """L'istruzione (righe da riga a fine) tocca solo tabelle create prima, nello stesso file?"""
    if not righe:
        return False
    create = _create_nel_file("\n".join(righe[:fine]))
    toccate = {_nome(m.group(1)) for m in _TOCCATA.finditer("\n".join(righe[riga - 1:fine]))}
    return bool(toccate) and toccate <= create


def parse_squawk(testo: str, ctx: ProjectContext) -> tuple[list[Finding], set[str]]:
    """(risultati, file che squawk non ha saputo leggere)."""
    try:
        dati = json.loads(testo or "[]")
    except json.JSONDecodeError as exc:
        raise ToolFailure(tr("output non JSON: {errore}", errore=exc)) from exc
    out, rotti = [], set()
    testi: dict[str, list[str]] = {}
    for v in dati:
        rel = ctx.rel(str(v.get("file", "")).replace("\\", "/"))
        regola = str(v.get("rule_name") or "")
        if regola == "syntax-error":
            rotti.add(rel or "")
            continue
        if regola not in REGOLE or not rel:
            continue
        riga = int(v.get("line") or 0) + 1  # squawk conta le righe da 0
        fine = int(v.get("line_end") or riga - 1) + 1
        if rel not in testi:
            try:
                testi[rel] = righe((ctx.root / rel).read_text(encoding="utf-8", errors="replace"))
            except OSError:
                testi[rel] = []
        if regola in _BLOCCHI and _tabella_nuova(testi[rel], riga, fine):
            continue  # tabella creata nello stesso file: e' vuota, il blocco non dura niente
        gravita, perche = REGOLE[regola]
        msg = " ".join(str(v.get("message") or "").split())
        out.append(Finding(tool="squawk", rule_id=regola,
                           message=M_("{spiegazione} ({msg})", spiegazione=perche, msg=msg), severity=gravita,
                           category=Category.BUG, path=rel, line=riga))
    return out, rotti
