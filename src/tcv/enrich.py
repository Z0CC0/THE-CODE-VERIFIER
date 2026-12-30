"""Source-aware post-processing: inline suppressions, code snippets,
stable fingerprints."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict

from tcv.context import ProjectContext
from tcv.lingua import M_

from tcv.models import Category, Finding, Severity, Status, nomi_regola
from tcv.letture import righe

# `# tcv: ignore[B608] reason`, `// tcv: ignore[rule1, rule2] reason`, `tcv: ignore[*] reason`
INLINE_RE = re.compile(r"tcv:\s*ignore\[([^\]]+)\]\s*[:\-]?\s*(.*)", re.I)
SNIPPET_CONTEXT = 2
MAX_LINE_CHARS = 240


class SourceCache:
    def __init__(self, ctx: ProjectContext):
        self.ctx = ctx
        self._cache: dict[str, list[str] | None] = {}

    def lines(self, path: str | None) -> list[str] | None:
        if not path:
            return None
        if path not in self._cache:
            try:
                full = self.ctx.root / path
                if full.stat().st_size > 5_000_000:
                    self._cache[path] = None
                else:
                    self._cache[path] = righe(full.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                self._cache[path] = None
        return self._cache[path]

    def line(self, path: str | None, n: int | None) -> str:
        lines = self.lines(path)
        if not lines or not n or n < 1 or n > len(lines):
            return ""
        return lines[n - 1]


# Lo stesso problema ha nomi diversi in strumenti diversi: un commento per la regola di bandit vale anche per
# quella di ruff (S al posto di B) e per quella di Opengrep/Semgrep sulla stessa riga, e viceversa.
EQUIVALENTI: list[set[str]] = [
    {"b102", "exec-detected", "exec-use"},
    {"b307", "eval-detected", "eval-use"},
    {"b310", "dynamic-urllib-use-detected"},
    {"b202", "tarfile-extractall-traversal"},
    {"b608", "formatted-sql-query", "sqlalchemy-execute-raw-query", "tainted-sql-string"},
    {"b301", "b403", "avoid-pickle", "avoid-cpickle"},
    {"b602", "b605", "subprocess-shell-true", "dangerous-system-call", "dangerous-subprocess-use"},
    {"b324", "b303", "insecure-hash-algorithm-md5", "insecure-hash-algorithm-sha1", "md5-used-as-password"},
    {"b506", "avoid-pyyaml-load"},
    {"b113", "s113", "request-without-timeout"},
    {"unpinned-action", "unpinned-uses", "github-actions-mutable-action-tag"},  # TCV, zizmor, Opengrep: azione non bloccata a uno SHA
    {"template-injection", "github-expression-injection"},
    {"excessive-permissions", "permessi-workflow"},
]


def _nome(rid: str) -> str:
    """b102 per B102, S102 e per le regole di Opengrep l'ultimo pezzo dell'id (python.lang...exec-detected)."""
    rid = rid.lower()
    if len(rid) == 4 and rid[0] in "bs" and rid[1:].isdigit():
        return "b" + rid[1:]
    return rid.rsplit(".", 1)[-1]


def _rule_matches(token: str, f: Finding) -> bool:
    token = token.strip()
    if not token:
        return False
    if token == "*":  # tcv: ignore[B105] carattere jolly delle regole, non una password
        return True
    t = token.lower()
    if t in (c.lower() for c in f.cwe) or t == f.tool:
        return True
    return any(_stesso_nome(t, f.tool, nome.lower()) for nome in nomi_regola(f.tool, f.rule_id))


def _stesso_nome(t: str, tool: str, rid: str) -> bool:
    if rid == t or rid.endswith("." + t) or t == f"{tool}:{rid}":
        return True
    a, b = _nome(t), _nome(rid)
    return a == b or any(a in gruppo and b in gruppo for gruppo in EQUIVALENTI)


def _commento_per(f: Finding, src: SourceCache, n: int):
    """Il commento `tcv: ignore` alla riga `n` se vale per il risultato: (testo della riga, match), o None."""
    testo = src.line(f.path, n)
    m = INLINE_RE.search(testo)
    if not m or not any(_rule_matches(tok, f) for tok in m.group(1).split(",")):
        return None
    return testo, m


def _scadenza_del_commento(reason: str, root, oggi) -> tuple:
    """(scadenza scritta nel motivo, perche' e' passata o None, la data se scade entro pochi giorni o None)."""
    from tcv.scadenze import da_commento, entro, scaduta
    scadenza = da_commento(reason) if reason else None
    passata = scaduta(scadenza, root) if scadenza and root is not None else None
    vicina = entro(scadenza, oggi) if scadenza and not passata else None
    return scadenza, passata, vicina


def _applica_commento(f: Finding, n: int, motivo_grezzo: str, root, in_scadenza: list | None) -> None:
    """Il commento della riga `n` sul risultato: soppresso col motivo, oppure una nota se e' scaduto o senza
    motivo; quelli che scadono a breve vanno in `in_scadenza`."""
    from tcv.eta import oggi_locale
    reason = motivo_grezzo.strip().rstrip("*/").strip()
    _, passata, vicina = _scadenza_del_commento(reason, root, oggi_locale())
    if vicina and in_scadenza is not None:
        in_scadenza.append({"cosa": "commento", "scade": vicina, "regola": f"{f.tool}/{f.rule_id}",
                            "percorso": f.path, "riga": n, "motivo": reason})
    if passata:
        f.nota(M_("Commento tcv: ignore alla riga {n} {passata}: l'avviso e' tornato", n=n, passata=passata))
    elif reason:
        f.suppress(M_("commento nel codice (riga {n}): {motivo}", n=n, motivo=reason))
    else:
        f.nota(
            M_("Commento tcv: ignore alla riga {n} senza motivo: ignorato "
               "(il motivo e' obbligatorio)", n=n)
        )


def solo_commento(testo: str, m: re.Match) -> bool:
    """La riga del commento `tcv: ignore` non contiene codice: davanti c'e' solo l'inizio del commento (`#`, `//`,
    `/*`, `*` dentro un blocco, `--`, `;`, `<!--`, `<#`, `{#`, `%`, `'` del Visual Basic, `REM` e `::` dei .bat, le
    virgolette triple delle docstring), con del testo dopo solo per quelli che nessuna riga di codice usa all'inizio
    (`# nota`, `// nota`, un blocco non ancora chiuso). `#define X 1 // tcv: ...`, `*p = 0; // ...` o
    `--i; // ...` sono codice."""
    prima = testo[:m.start()].strip()
    if not prima or _SOLO_SEGNO.fullmatch(prima):
        return True
    if re.match(r"#+\s", prima) or prima.startswith("//"):
        return True
    return any(prima.startswith(apre) and chiude not in prima
               for apre, chiude in (("/*", "*/"), ("<!--", "-->"), ("<#", "#>"), ("{#", "#}")))


_SOLO_SEGNO = re.compile(r"""\#+|/{2,}!?|/\*+!?|\*+|-{2,}|;+|%+|'+|rem|::|\"\"\"|'''|<!--|<\#|\{\#""", re.I)


def apply_inline_suppressions(findings: list[Finding], src: SourceCache, root=None, fidato=None,
                               in_scadenza: list | None = None) -> int:
    """A directive on the finding's line or on the line just above it, if that line holds only a comment (`x = 1
    # tcv: ignore[...]` vale per la sua riga, non per quella dopo). `(fino al 2027-03-31)` or `(fino alla 2.0)` in
    the reason makes it expire. `fidato(path, riga_del_commento, riga_del_risultato)`: per un progetto non fidato,
    il commento vale solo se ne' la sua riga ne' quella del risultato sono state aggiunte o cambiate rispetto al
    ramo di destinazione (una pull request non puo' nascondere i propri problemi, nemmeno copiando un commento che
    c'era gia'). I commenti che scadono entro pochi giorni finiscono in `in_scadenza`. Restituisce i commenti non
    considerati."""
    ignorati = 0
    for f in findings:
        if f.status is Status.SUPPRESSED or not f.line:
            continue
        for n in (f.line, f.line - 1):
            trovato = _commento_per(f, src, n)
            if trovato is None:
                continue
            testo, m = trovato
            if n != f.line and not solo_commento(testo, m):
                continue
            if fidato is not None and not fidato(f.path, n, f.line):
                ignorati += 1
                f.nota(M_("Commento tcv: ignore alla riga {n} non considerato: progetto non fidato, e il commento o "
                          "la riga segnalata sono stati aggiunti o cambiati rispetto al ramo di destinazione", n=n))
            else:
                _applica_commento(f, n, m.group(2), root, in_scadenza)
            break
    return ignorati


def _regola_uguale(chiave: str, f: Finding) -> bool:
    """Una chiave di [severita]: `strumento/regola`, `regola` (di qualunque strumento) o `strumento/*`."""
    strumento, _, regola = chiave.rpartition("/")
    strumenti = {f.tool.lower()} | {a.split("/")[0].lower() for a in f.also_reported_by}
    if strumento and strumento.lower() not in strumenti:
        return False
    if regola == "*":
        return bool(strumento)
    r = regola.lower()
    return any(rid == r or rid.endswith("." + r) or _nome(r) == _nome(rid)
               for rid in map(str.lower, nomi_regola(f.tool, f.rule_id)))


def applica_severita(findings: list[Finding], regole: dict[str, str]) -> int:
    """[severita] di .tcv.toml: la gravita' scelta dalla persona per una regola, con una nota nel risultato. Vince
    la chiave piu' precisa (strumento/regola su regola su strumento/*). Restituisce i risultati cambiati."""
    if not regole:
        return 0
    ordine = sorted(regole, key=lambda k: (k.endswith("/*"), "/" not in k))
    cambiati = 0
    for f in findings:
        chiave = next((k for k in ordine if _regola_uguale(k, f)), None)
        if chiave is None:
            continue
        nuova = Severity(regole[chiave])
        if nuova is f.severity:
            continue
        if f.original_severity is None:
            f.original_severity = f.severity
        f.nota(M_("Gravita' cambiata da .tcv.toml ([severita] \"{chiave}\"): {prima} -> {dopo}", chiave=chiave,
                  prima=f.severity.value, dopo=nuova.value))
        f.severity = nuova
        cambiati += 1
    return cambiati


def righe_segrete(findings) -> dict[str, set[int]]:
    """Le righe dei risultati di tipo segreto, per file, chiunque li abbia trovati (gitleaks, trufflehog, secrets,
    ...): negli estratti di codice degli altri risultati si coprono, anche quando il formato della chiave e' uno che
    `maschera()` non conosce. Accetta Finding o voci di report.json."""
    out: dict[str, set[int]] = {}
    for f in findings or ():
        if isinstance(f, dict):
            cat, path, line = f.get("category"), f.get("path"), f.get("line")
        else:
            cat, path, line = f.category, f.path, f.line
        if getattr(cat, "value", cat) == Category.SECRET.value and path and isinstance(line, int) and line > 0:
            out.setdefault(str(path), set()).add(line)
    return out


def copri_riga(testo: str) -> str:
    """Una riga con un segreto, coperta: restano il rientro e, se corto e senza token lunghi, il nome a cui e'
    assegnato (`    token = ***`); altrimenti solo `***`."""
    from tcv.tools.secrets import MASCHERA
    testo = str(testo)
    corpo = testo.strip()
    rientro = testo[:len(testo) - len(testo.lstrip())]
    m = re.search(r"[=:]", corpo)
    if m and 0 < m.start() <= 60 and not re.search(r"[\w+/\-]{16,}", corpo[:m.start()]):
        return f"{rientro}{corpo[:m.end()]} {MASCHERA}"
    return rientro + MASCHERA


def copri(righe, segrete) -> list:
    """Le righe numerate di un estratto ([n, testo] o (n, testo)) con quelle in `segrete` coperte."""
    if not segrete or not righe:
        return righe
    return [type(r)((r[0], copri_riga(r[1]) if _numero(r[0]) in segrete else r[1])) for r in righe]


def _numero(n) -> int | None:
    try:
        return int(n)
    except (TypeError, ValueError):
        return None


def _passo_segreto(passo, segrete: dict[str, set[int]]) -> bool:
    return (isinstance(passo, (list, tuple)) and len(passo) >= 3 and isinstance(passo[2], str)
            and _numero(passo[1]) in segrete.get(str(passo[0]), ()))


def copri_voce(f: dict, segrete: dict[str, set[int]]) -> dict:
    """Una voce di report.json con le righe dei segreti (vedi righe_segrete) coperte nell'estratto e nei passi del
    percorso dei dati, anche nella traduzione: per i report scritti prima che TCV lo facesse, e per chi legge i
    risultati senza passare dal report (findings.read, findings.explain, il prompt per Claude)."""
    if not segrete:
        return f
    nuovo = dict(f)
    if f.get("snippet") and f.get("path") in segrete:
        nuovo["snippet"] = copri(f["snippet"], segrete[f["path"]])
    trace = f.get("trace")
    if isinstance(trace, list) and any(_passo_segreto(p, segrete) for p in trace):
        coperti = [_passo_segreto(p, segrete) for p in trace]
        nuovo["trace"] = [[*p[:2], copri_riga(p[2]), *p[3:]] if c else p for p, c in zip(trace, coperti, strict=True)]
        en = f.get("trace_en")
        if isinstance(en, list) and len(en) == len(trace):
            nuovo["trace_en"] = [copri_riga(e) if c and isinstance(e, str) else e for e, c in zip(en, coperti, strict=True)]
    return nuovo


def attach_snippets(findings: list[Finding], src: SourceCache) -> None:
    from tcv.tools.secrets import maschera, valori_nudi
    segrete = righe_segrete(findings)
    for f in findings:
        # Never copy code around a secret into the report.
        if f.category is Category.SECRET or not f.line:
            continue
        lines = src.lines(f.path)
        if not lines:
            continue
        lo = max(1, f.line - SNIPPET_CONTEXT)
        hi = min(len(lines), f.line + SNIPPET_CONTEXT)
        nudi = valori_nudi(f.path)
        # una chiave nella riga accanto a un altro risultato: coperta come in un risultato di tipo segreto; la riga
        # di un segreto trovato da un altro strumento (anche in un formato che maschera() non conosce): tutta
        f.snippet = copri([[n, maschera(lines[n - 1][:MAX_LINE_CHARS], nudi)] for n in range(lo, hi + 1)],
                          segrete.get(f.path))


def ripulisci(findings: list[Finding]) -> int:
    """Copre i segreti nei testi che finiscono nei report: messaggio, note, passi del percorso dei dati (alcuni
    strumenti ci copiano la riga di codice; quella di un segreto trovato da un altro strumento si copre tutta).
    Restituisce quanti testi sono cambiati."""
    from tcv.tools.secrets import maschera
    segrete = righe_segrete(findings)
    cambiati = 0
    for f in findings:
        nuovo = maschera(f.message)
        if nuovo != f.message:
            f.message, cambiati = nuovo, cambiati + 1
        note = [maschera(n) for n in f.notes]
        if note != f.notes:
            f.notes, cambiati = note, cambiati + 1
        for i, passo in enumerate(f.trace):
            if len(passo) >= 3 and isinstance(passo[2], str):
                segreto = _passo_segreto(passo, segrete)
                testo = copri_riga(passo[2]) if segreto else maschera(passo[2])
                if segreto and f.trace_en and len(f.trace_en) == len(f.trace) and isinstance(f.trace_en[i], str):
                    f.trace_en[i] = copri_riga(f.trace_en[i])
                if testo != passo[2]:
                    passo[2], cambiati = testo, cambiati + 1
        _ripulisci_traduzioni(f, maschera)
        cambiati += _ripulisci_riscrittura(f, segrete.get(f.path or "", set()), maschera)
    return cambiati


def _ripulisci_riscrittura(f: Finding, segrete: set[int], maschera) -> int:
    """I segreti dentro il prima e il dopo di una riscrittura piu' corta: il «prima» si copre, il «dopo» si toglie
    (applicarlo scriverebbe *** al posto della chiave)."""
    if not f.rewrite:
        return 0
    r = f.rewrite
    prima = str(r["before"]).split("\n")
    coperte = [copri_riga(riga) if n in segrete else maschera(riga) for n, riga in enumerate(prima, r["start"])]
    if coperte == prima and (not r["after"] or maschera(r["after"]) == r["after"]):
        return 0
    r.update(before="\n".join(coperte), after=None)
    return 1


def _ripulisci_traduzioni(f: Finding, maschera) -> None:
    """Gli stessi segreti coperti anche nelle traduzioni (message_en, trace_en, notes_en, notes_it)."""
    if f.message_en:
        f.message_en = maschera(f.message_en)
    if f.trace_en:
        f.trace_en = [maschera(t) if isinstance(t, str) else t for t in f.trace_en]
    for campo in ("notes_en", "notes_it"):
        altre = getattr(f, campo)
        if altre:
            setattr(f, campo, {maschera(k): maschera(v) for k, v in altre.items()})


def _topic(f: Finding) -> str:
    if f.category is Category.DEPENDENCY:
        return f"dep:{(f.package or '').lower()}:{f.rule_id}"
    # Fino alla 1.2.1 i modelli erano «codice» (CWE-94): il CWE piu' preciso non cambia l'impronta, cosi' la baseline e i
    # verdetti di prima valgono ancora.
    cwe = [c for c in f.cwe if c != "CWE-1336" or "CWE-94" not in f.cwe]
    return sorted(cwe)[0] if cwe else f"{f.tool}:{f.rule_id}"


def assign_fingerprints(findings: list[Finding], src: SourceCache) -> None:
    """Stable across line shifts: based on rule topic, file and the
    normalised text of the flagged line (plus an occurrence counter)."""
    seen: dict[str, int] = defaultdict(int)
    for f in sorted(findings, key=lambda x: (x.path or "", x.line or 0, x.tool, x.rule_id)):
        if f.category is Category.SECRET:
            text = f.rule_id  # do not hash secret material
        else:
            text = " ".join(src.line(f.path, f.line).split())
        base = f"{_topic(f)}|{f.path or ''}|{text}"
        seen[base] += 1
        digest = hashlib.sha256(f"{base}|{seen[base]}".encode("utf-8")).hexdigest()
        f.fingerprint = digest[:20]
