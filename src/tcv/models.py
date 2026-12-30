"""Common data model shared by every scanner adapter."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum

from tcv.lingua import M_, Testo, inglese


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    def lowered(self, steps: int = 1) -> "Severity":
        order = list(_SEVERITY_RANK)
        idx = min(order.index(self) + steps, len(order) - 1)
        return order[idx]

    @classmethod
    def parse(cls, value: str | None, default: "Severity | None" = None) -> "Severity":
        if value is None:
            return default or cls.MEDIUM
        v = str(value).strip().lower()
        aliases = {
            "error": cls.HIGH,
            "warning": cls.MEDIUM,
            "warn": cls.MEDIUM,
            "note": cls.LOW,
            "unknown": cls.MEDIUM,
            "negligible": cls.INFO,
            "none": cls.INFO,
        }
        if v in aliases:
            return aliases[v]
        try:
            return cls(v)
        except ValueError:
            return default or cls.MEDIUM


# Ordered from most to least severe.
_SEVERITY_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


class Category(str, Enum):
    SECURITY = "security"        # code-level vulnerability (SAST)
    DEPENDENCY = "dependency"    # known vulnerable library (SCA)
    SECRET = "secret"  # tcv: ignore[B105] nome della categoria, non una password
    SUPPLY_CHAIN = "supply-chain"
    BUG = "bug"                  # likely defect, not security
    QUALITY = "quality"          # style / maintainability


SECURITY_CATEGORIES = {
    Category.SECURITY,
    Category.DEPENDENCY,
    Category.SECRET,
    Category.SUPPLY_CHAIN,
}


# Valori di Finding.baseline (novita' nelle viste) che contano come «nuovo»: un problema tornato dopo essere
# sparito si guarda come uno nuovo (priorita', gate con only_new, triage di Claude).
NUOVI = ("new", "tornato")


class Status(str, Enum):
    ACTIVE = "active"
    SUPPRESSED = "suppressed"


# Lo strumento che propone codice piu' corto: i suoi risultati non sono problemi (vedi Finding.da_semplificare).
SEMPLIFICA = "semplifica"


# Regole che hanno cambiato nome: (strumento, nome di oggi) -> nome di prima. Un commento, una soppressione o una gravita'
# scritti col nome di prima valgono ancora. L'impronta del risultato non cambia (enrich._topic), quindi nemmeno la
# baseline e i verdetti.
NOMI_DI_PRIMA = {("flow", "external-to-template"): "external-to-code"}


def nomi_regola(tool: str | None, rule_id: str) -> tuple[str, ...]:
    """Il nome di una regola e, se c'e', quello che aveva prima."""
    prima = NOMI_DI_PRIMA.get((tool or "", rule_id))
    return (rule_id, prima) if prima else (rule_id,)


@dataclass
class Finding:
    tool: str
    rule_id: str
    message: str
    severity: Severity
    category: Category
    path: str | None = None
    line: int | None = None
    cwe: list[str] = field(default_factory=list)
    confidence: str | None = None
    status: Status = Status.ACTIVE
    notes: list[str] = field(default_factory=list)
    also_reported_by: list[str] = field(default_factory=list)
    original_severity: Severity | None = None
    package: str | None = None              # dependency findings: affected package
    version: str | None = None              # dependency findings: installed version
    fixed_in: str | None = None             # dependency findings: first version with the fix
    aliases: list[str] = field(default_factory=list)  # other ids (CVE/GHSA/PYSEC)
    snippet: list[list] = field(default_factory=list)  # [[line_no, text], ...]
    trace: list[list] = field(default_factory=list)  # [[path, line, text], ...] from origin to danger
    fingerprint: str | None = None          # stable id across scans
    baseline: str | None = None             # "new" / "existing" / "tornato" (c'era, era sparito) col confronto
    review: dict | None = None              # verdict from an assisted review
    in_test: bool = False                   # in test code: shown, but not counted in the scores (see scoring)
    esempio: bool = False                   # in esempi, fixture, documentazione: come i collaudi
    codice_morto: bool = False              # dentro una funzione che nessuno chiama: segnalato, non conta
    esposizione: str | None = None          # "rete" (pesa 1,5) / "sviluppo" (pesa 0,5) / None
    fiducia: str | None = None              # "alta" / "media" / "bassa": strumenti, percorso, revisione, rumore
    cvss: str | None = None                 # dipendenze: vettore CVSS dell'avviso (es. CVSS:3.1/AV:N/...)
    epss: float | None = None               # dipendenze: probabilita' di attacco nei prossimi 30 giorni (EPSS, 0-1)
    kev: str | None = None                  # dipendenze: data di ingresso nel catalogo CISA KEV (gia' sfruttata)
    prima_vista: str | None = None          # giorno della prima comparsa (AAAA-MM-GG), dal report precedente
    scade_sla: str | None = None            # entro quando correggerlo, per gravita' ([sla] in .tcv.toml)
    # Come riscriverlo piu' corto (strumento semplifica): start, end, before, after (None: serve una persona), saved
    # (righe in meno), level (safe, check, idea), risk (a parole, con risk_en) o None, places ([[file, da, a], ...]: per
    # le funzioni gemelle tutte le copie) e, se il «dopo» ne ha bisogno, imports (righe di import da aggiungere).
    rewrite: dict | None = None
    # Le traduzioni dei testi scritti da TCV (vedi lingua.py: M_, messaggio_di, percorso_di, note_di), solo se diverse.
    message_en: str | None = field(default=None, repr=False)  # il messaggio in inglese (message resta l'italiano)
    trace_en: list | None = field(default=None, repr=False)   # i testi dei passi della trace in inglese, uno per passo
    notes_en: dict | None = field(default=None, repr=False)   # nota (scansione in italiano) -> la stessa in inglese
    notes_it: dict | None = field(default=None, repr=False)   # nota (scansione in inglese) -> la stessa in italiano
    # Il pezzo di codice indicato dallo strumento: riga e colonna d'inizio, riga e colonna di fine (da 1). Serve al
    # triage (tcv.prove) e non si scrive nei report.
    regione: tuple[int, int, int, int] | None = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        # I Testo (M_) diventano stringhe semplici: la resa inglese va nei campi *_en.
        if isinstance(self.message, Testo):
            self.imposta_messaggio(self.message)
        if any(isinstance(p, (list, tuple)) and len(p) >= 3 and isinstance(p[2], Testo) for p in self.trace):
            en = [p[2].en if isinstance(p, (list, tuple)) and len(p) >= 3 and isinstance(p[2], Testo)
                  else (p[2] if isinstance(p, (list, tuple)) and len(p) >= 3 else None) for p in self.trace]
            self.trace = [[*p[:2], str(p[2]), *p[3:]] if isinstance(p, (list, tuple)) and len(p) >= 3 else p
                          for p in self.trace]
            if any(e is not None and e != p[2] for e, p in zip(en, self.trace, strict=True)):
                self.trace_en = en
        if any(isinstance(n, Testo) for n in self.notes):
            self.notes = [self._nota(n) for n in self.notes]
        if self.rewrite and isinstance(rischio := self.rewrite.get("risk"), Testo):
            self.rewrite = {**self.rewrite, "risk": str(rischio)}
            if rischio.en != str(rischio):
                self.rewrite["risk_en"] = rischio.en

    @property
    def da_semplificare(self) -> bool:
        """Codice che si puo' riscrivere piu' corto: un gruppo a parte, fuori dal voto, dai conti e dagli elenchi dei
        problemi."""
        return self.tool == SEMPLIFICA

    def imposta_messaggio(self, testo) -> None:
        """Cambia il messaggio: un Testo (M_) porta con se' la resa inglese, una stringa semplice la toglie."""
        en = testo.en if isinstance(testo, Testo) else None
        self.message = str(testo)
        self.message_en = en if en is not None and en != self.message else None

    def testo_messaggio(self) -> Testo:
        """Il messaggio come Testo (italiano + inglese), per comporlo in un messaggio nuovo con M_ o +."""
        return Testo(self.message, self.message_en or self.message)

    def _nota(self, testo) -> str:
        if not isinstance(testo, Testo):
            return testo
        it, en = str(testo), testo.en
        if it == en:
            return it
        if inglese():
            self.notes_it = {**(self.notes_it or {}), en: it}
            return en
        self.notes_en = {**(self.notes_en or {}), it: en}
        return it

    def nota(self, testo, inizio: bool = False) -> None:
        """Aggiunge una nota nella lingua della scansione (in fondo, o in cima con `inizio`); se e' un Testo (M_)
        tiene anche l'altra lingua."""
        nota = self._nota(testo)
        if inizio:
            self.notes.insert(0, nota)
        else:
            self.notes.append(nota)

    def suppress(self, reason: str) -> None:
        self.status = Status.SUPPRESSED
        self.nota(M_("Soppresso: {motivo}", motivo=reason))

    def downgrade(self, reason: str, steps: int = 1) -> None:
        if self.original_severity is None:
            self.original_severity = self.severity
        self.severity = self.severity.lowered(steps)
        self.nota(M_("Gravita' ridotta: {motivo}", motivo=reason))

    def to_dict(self) -> dict:
        if isinstance(self.message, Testo):  # assegnato dopo la creazione senza imposta_messaggio
            self.imposta_messaggio(self.message)
        d = asdict(self)
        d["severity"] = self.severity.value
        d["category"] = self.category.value
        d["status"] = self.status.value
        d["original_severity"] = (
            self.original_severity.value if self.original_severity else None
        )
        for k in ("cvss", "epss", "kev", "prima_vista", "scade_sla", "rewrite"):  # solo quando ci sono
            if d[k] is None:
                del d[k]
        for k in ("message_en", "trace_en", "notes_en", "notes_it"):
            if not d[k]:
                del d[k]
        del d["regione"]
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        """Inverse of to_dict (used by the cache and by `tcv report`)."""
        known = set(cls.__dataclass_fields__)
        data = {k: v for k, v in d.items() if k in known}
        data["severity"] = Severity.parse(d.get("severity"), Severity.INFO)
        data["category"] = Category(d.get("category", Category.BUG.value))
        data["status"] = Status(d.get("status", Status.ACTIVE.value))
        orig = d.get("original_severity")
        data["original_severity"] = Severity.parse(orig) if orig else None
        data["regione"] = tuple(d["regione"]) if d.get("regione") else None
        return cls(**data)


class ToolState(str, Enum):
    OK = "ok"                # ran and produced a usable result
    MISSING = "missing"      # executable not found
    SKIPPED = "skipped"      # not applicable / disabled / unsupported platform
    FAILED = "failed"        # ran but the tool itself failed (NOT findings)


@dataclass
class ToolRun:
    name: str
    state: ToolState
    detail: str = ""
    findings: list[Finding] = field(default_factory=list)
    duration_s: float = 0.0
    version: str | None = None
    count: int | None = None  # findings count when read back from a report

    @property
    def found(self) -> int:
        return self.count if self.count is not None else len(self.findings)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "state": self.state.value,
            "detail": self.detail,
            "findings": self.found,
            "duration_s": round(self.duration_s, 2),
            "version": self.version,
        }
