"""Quanto vale il voto di sicurezza: chi ha guardato davvero il codice, un linguaggio alla volta.

Un voto alto vale solo se qualcuno ha guardato. MOTORI e' l'unica tabella che dice, per ogni linguaggio che TCV
riconosce, quali strumenti ne guardano la SICUREZZA. Da li' e dagli stati degli strumenti `valuta()` da' uno stato a
ogni linguaggio presente e al voto del progetto (`security_state`):

- full: ogni motore previsto ha guardato il suo linguaggio;
- partial: qualcosa e' stato guardato, ma un motore previsto manca, non e' riuscito, e' spento o non e' stato scelto,
  oppure un linguaggio che pesa (QUOTA) non ha nessun motore. Il numero resta, con la parola «parziale» accanto;
- none: nessun linguaggio e' stato guardato. Non c'e' un numero (security = null): «non valutabile».

Un motore e' «previsto» quando TCV lo ha dentro o sa scaricarlo su questo computer e il progetto e' adatto (Brakeman
solo con Rails, Psalm solo con psalm.xml). Quelli da installare a mano aiutano se ci sono, ma se mancano non rendono
parziale il voto. Un progetto senza codice resta `full`. I report di prima non hanno questi campi (stato None) e si
leggono come `full`.

Tutto cio' che mostra il voto passa dalle funzioni in fondo (in_cento, numero, spiega...): cosi' nessuna uscita puo'
scrivere un numero dove il numero non c'e'.
"""

from __future__ import annotations

import os
from collections.abc import Iterable
from dataclasses import dataclass, field

from tcv.config import Config
from tcv.context import LANGUAGE_BY_EXT, ProjectContext
from tcv.lingua import LINGUE, N_, tr, tr_in, tr_n
from tcv.models import ToolRun, ToolState

FULL, PARTIAL, NONE = "full", "partial", "none"
VERDE, ROSSO = 80, 50  # da VERDE in su il voto e' verde, sotto ROSSO e' rosso: gli stessi gradini della finestra
QUOTA = 0.10           # un linguaggio senza motori rende parziale il voto solo se e' almeno questa parte del codice
AUTO = "auto"          # --require auto, [gate] require = "auto"

# Chi guarda la sicurezza di ogni linguaggio. Non ci sono i controlli di stile, di tipi e di difetti (ruff, mypy,
# eslint, clippy, shellcheck, phpstan, rubocop...): trovano altro. golangci-lint accende i controlli di sicurezza solo
# se lo chiede il progetto, quindi non e' una garanzia. Per C e C++ opengrep non e' contato: le sue regole sono quattro
# o cinque e le stesse cose le guarda gia' flawfinder. Per Swift ne ha due: troppo poche per dire che qualcuno ha
# guardato. Dart e Lua non li guarda nessuno.
MOTORI: dict[str, tuple[str, ...]] = {
    "python": ("flow", "bandit", "opengrep", "pysa"),
    "javascript": ("flow-js", "opengrep"),
    "typescript": ("flow-js", "opengrep"),
    "java": ("opengrep", "spotbugs"),
    "kotlin": ("opengrep",),
    "scala": ("opengrep",),
    "go": ("opengrep",),
    "php": ("opengrep", "psalm"),
    "ruby": ("opengrep", "brakeman"),
    "shell": ("opengrep",),
    "csharp": ("csharp", "opengrep", "dotnet"),
    "c": ("flawfinder",),
    "cpp": ("flawfinder",),
    "rust": ("rust",),
    "mql": ("mql",),
    "powershell": ("powershell",),
    "swift": (),
    "dart": (),
    "lua": (),
}
SUOI = {"flow-js"}                  # motori di TCV anche se per girare hanno bisogno di un programma (Node.js)
FACOLTATIVI = {"spotbugs", "dotnet"}  # vogliono il progetto compilato: aiutano, ma non sono mai previsti
# opengrep senza rete usa solo le regole che TCV ha dentro, scritte per questi linguaggi
REGOLE_INCLUSE = {"python", "javascript", "typescript"}
SOLO_INCLUSE = N_("regole {elenco} non disponibili ({errore}); usate solo quelle incluse")  # il dettaglio di opengrep
SENZA_PLUGIN = N_("senza Find Security Bugs: solo difetti")                                 # il dettaglio di spotbugs

LINGUAGGI = {**LANGUAGE_BY_EXT, ".ps1": "powershell", ".psm1": "powershell"}
NOMI = {"python": "Python", "javascript": "JavaScript", "typescript": "TypeScript", "java": "Java", "kotlin": "Kotlin",
        "scala": "Scala", "go": "Go", "php": "PHP", "ruby": "Ruby", "shell": "shell", "csharp": "C#", "c": "C",
        "cpp": "C++", "rust": "Rust", "mql": "MQL", "powershell": "PowerShell", "swift": "Swift", "dart": "Dart",
        "lua": "Lua"}

# perche' un linguaggio non e' stato guardato, o solo in parte (`reason` di not_checked): codici fissi, il testo lo da'
# _perche() nella lingua in uso
SENZA_MOTORE = "no_engine"
A_MANO = "manual_install"
SENZA_COLPA = {SENZA_MOTORE, A_MANO}  # non manca niente che TCV potesse far girare: vale la QUOTA


@dataclass
class Copertura:
    """Lo stato del voto e i linguaggi non guardati (o solo in parte). Gli stessi nomi di Scores."""
    security_state: str | None = None
    not_checked: list[dict] = field(default_factory=list)


# ---------------------------------------------------------------- dallo stato degli strumenti a quello del voto
def valuta(ctx: ProjectContext, esterni: ProjectContext, cfg: Config, runs: list[ToolRun]) -> Copertura:
    """Lo stato del voto di una scansione. `esterni`: il progetto come l'hanno visto gli strumenti esterni."""
    from tcv.tools import all_tools
    file = _file_di_codice(ctx)
    giri = {r.name: r for r in runs}
    strumenti = {t.name: t for t in all_tools()}
    voci = {}
    for lang in file:
        esiti = {}
        for nome in MOTORI.get(lang, ()):
            tool = strumenti[nome]
            esiti[nome] = _esito(tool, lang, giri.get(nome), ctx if tool.builtin else esterni, cfg)
        voci[lang] = _voce(esiti)
    if any(v is not None for v in voci.values()):  # solo se serve: per saperlo si leggono i file
        file = {lang: scritti for lang, elenco in file.items() if (scritti := _senza_generati(ctx, elenco))}
    mancanti = [{"language": lang, "files": len(file[lang]), **v} for lang, v in voci.items()
                if v is not None and lang in file]
    mancanti.sort(key=lambda v: (-v["files"], v["language"]))
    return Copertura(_stato(mancanti, {lang: len(x) for lang, x in file.items()}), mancanti)


def _file_di_codice(ctx: ProjectContext) -> dict[str, list[str]]:
    """I file di codice che contano, per linguaggio: non i collaudi e gli esempi (in una scansione parziale solo
    quelli cambiati)."""
    out: dict[str, list[str]] = {}
    for rel in ctx.scan_files:
        lang = LINGUAGGI.get(os.path.splitext(rel)[1].lower())
        if lang and not ctx.is_test_path(rel) and not ctx.is_example_path(rel):
            out.setdefault(lang, []).append(rel)
    return out


def _senza_generati(ctx: ProjectContext, elenco: list[str]) -> list[str]:
    """I file scritti a mano: via quelli generati, minificati o copiati da una libreria."""
    from tcv.filters import motivo_generato
    out = []
    for rel in elenco:
        try:
            with open(ctx.root / rel, "rb") as fh:
                testo = fh.read(2_000_000).decode("utf-8", "replace")
        except OSError:
            testo = ""
        if motivo_generato(rel, testo) is None:
            out.append(rel)
    return out


def _esito(tool, lang: str, giro: ToolRun | None, vista: ProjectContext, cfg: Config) -> str | None:
    """Com'e' andato un motore per un linguaggio: "" ha guardato, None non era previsto, altrimenti il codice del
    motivo per cui non ha guardato."""
    if giro is not None and giro.state is ToolState.OK:
        return _ha_guardato(tool.name, lang, giro.detail)
    if tool.name in FACOLTATIVI or not _adatto(tool, vista, cfg):
        return None
    if giro is not None and giro.state is ToolState.FAILED:
        return "failed"
    if not _si_puo_avere(tool):
        return A_MANO
    if tool.name in cfg.disable:
        return "disabled"
    if giro is None:
        return "not_selected"
    return "not_installed" if giro.state is ToolState.MISSING else None


def _ha_guardato(nome: str, lang: str, dettaglio: str) -> str | None:
    if nome == "opengrep" and lang not in REGOLE_INCLUSE and _dice(dettaglio, SOLO_INCLUSE):
        return "rules_not_available"
    if nome == "spotbugs" and ("Find Security Bugs" not in str(dettaglio) or _dice(dettaglio, SENZA_PLUGIN)):
        return None  # senza il plugin (o senza classi compilate) trova difetti, non falle
    return ""


def _dice(dettaglio, modello: str) -> bool:
    """Il dettaglio di uno strumento contiene la frase (la parte fissa dopo l'ultimo segnaposto), in una lingua."""
    return any(tr_in(codice, modello).rsplit("}", 1)[-1].strip("(); ") in str(dettaglio) for codice in LINGUE)


def _adatto(tool, vista: ProjectContext, cfg: Config) -> bool:
    """Il progetto e' adatto al motore? No anche dove TCV lo salta apposta: esegue codice di un progetto non fidato,
    o ha senso solo sul progetto intero e la scansione e' parziale."""
    from tcv.tools.base import current_os
    if current_os() in tool.unsupported_os or (cfg.untrusted and tool.runs_project_code):
        return False
    if vista.changed is not None and tool.solo_progetto_intero:
        return False
    try:
        return bool(tool.applicable(vista)[0])
    except Exception:  # un adattatore difettoso: lo si considera adatto, e se non e' partito si dice
        return True


def _si_puo_avere(tool) -> bool:
    """C'e' gia', TCV lo ha di suo, o `tcv setup` lo installa da solo su questo computer."""
    if tool.builtin or tool.name in SUOI or tool.availability()[0] is ToolState.OK:
        return True
    from tcv import setup
    from tcv.runner import which
    return setup.metodo(tool.name) is not None and all(which(n) for n in tool.needs)


def _voce(esiti: dict[str, str | None]) -> dict | None:
    """Lo stato di un linguaggio con i motori che mancano e il motivo, None se tutti i motori previsti l'hanno guardato."""
    guardato = "" in esiti.values()
    motivi = {nome: m for nome, m in esiti.items() if m and m != A_MANO}
    if guardato and not motivi:
        return None
    if not motivi:  # nessun motore: non esiste, o qui si installa solo a mano
        a_mano = [nome for nome, m in esiti.items() if m == A_MANO]
        return {"state": NONE, "missing": a_mano, "reason": A_MANO if a_mano else SENZA_MOTORE}
    diversi = set(motivi.values())
    return {"state": PARTIAL if guardato else NONE, "missing": list(motivi),
            "reason": diversi.pop() if len(diversi) == 1 else "mixed"}


def _stato(mancanti: list[dict], quanti: dict[str, int]) -> str:
    scoperti = {v["language"] for v in mancanti if v["state"] == NONE}
    if scoperti and len(scoperti) == len(quanti):
        return NONE
    totale = sum(quanti.values())
    if any(v["reason"] not in SENZA_COLPA or v["files"] >= totale * QUOTA for v in mancanti):
        return PARTIAL
    return FULL


# ---------------------------------------------------------------- come si legge e come si mostra
def campi(s) -> tuple[int | float | None, str | None, list[dict]]:
    """(numero, stato, linguaggi non guardati) di uno Scores, del blocco `scores` di un report, di una voce di storico
    o di un riassunto con le chiavi italiane. Lo stato e' None nei dati scritti prima che ci fosse."""
    if isinstance(s, dict):
        v = s.get("security", s.get("sicurezza"))
        stato, non_guardati = s.get("security_state"), s.get("not_checked")
    else:
        v, stato, non_guardati = s.security, s.security_state, s.not_checked
    v = v if isinstance(v, (int, float)) and not isinstance(v, bool) else None
    return (None if stato == NONE else v), stato, [x for x in non_guardati or [] if isinstance(x, dict)]


def copertura_di(s) -> Copertura:
    """Quanto valeva il voto di un report gia' scritto, per rifare il conto senza perderlo."""
    return Copertura(*campi(s)[1:])


def valore(s) -> int | float | None:
    """Il numero, None dove non c'e' (mai controllato o non valutabile)."""
    return campi(s)[0]


def stato(s) -> str | None:
    return campi(s)[1]


def non_valutabile(s) -> bool:
    return campi(s)[1] == NONE


def parziale(s) -> bool:
    return campi(s)[1] == PARTIAL


def per_colore(s) -> int | float | None:
    """Il numero da cui si sceglie il colore: un voto parziale non e' mai verde, qualunque numero abbia, perche' una
    parte del codice non l'ha guardata nessuno."""
    v, come, _ = campi(s)
    return min(v, VERDE - 1) if v is not None and come == PARTIAL else v


def _scritto(s, numero_: str, vuoto: str) -> str:
    v, come, _ = campi(s)
    if come == NONE:
        return tr("non valutabile")
    if v is None:
        return vuoto
    return tr("{voto} (parziale)", voto=numero_.format(v=v)) if come == PARTIAL else numero_.format(v=v)


def in_cento(s, vuoto: str = "-") -> str:
    """«85/100», «85/100 (parziale)», «non valutabile»; `vuoto` se non c'e' ancora un voto."""
    return _scritto(s, "{v}/100", vuoto)


def numero(s, vuoto: str = "-") -> str:
    """Come in_cento senza «/100»: «85», «85 (parziale)», «non valutabile»."""
    return _scritto(s, "{v}", vuoto)


def elenco_e(nomi: Iterable[str], massimo: int = 4) -> str:
    """«Java, PHP e Go»; oltre `massimo`, «Java, PHP, Go, Ruby e altri 2»."""
    tutti = list(nomi)
    if len(tutti) > massimo:
        return ", ".join(tutti[:massimo]) + tr(" e altri {n}", n=len(tutti) - massimo)
    return tr(" e ").join([", ".join(tutti[:-1]), tutti[-1]]) if len(tutti) > 1 else "".join(tutti)


def linguaggi(voci: list[dict]) -> str:
    return elenco_e(NOMI.get(str(v.get("language")), str(v.get("language"))) for v in voci)


def _quanti(voci: list[dict]) -> int:
    return sum(int(v.get("files") or 0) for v in voci)


def motivo(s) -> str:
    """Perche' il voto non e' valutabile, in breve: «3 file Java, PHP e Go non controllati»."""
    voci = [v for v in campi(s)[2] if v.get("state") == NONE]
    return tr_n(N_("{n} file {linguaggi} non controllato"), N_("{n} file {linguaggi} non controllati"),
                n=_quanti(voci), linguaggi=linguaggi(voci)) if voci else ""


def _perche(codice: str, nomi: list[str], quanti_linguaggi: int) -> str:
    n, elenco = len(nomi), elenco_e(nomi)
    if codice == "not_installed":
        return tr_n(N_("manca {elenco}"), N_("mancano {elenco}"), n=n, elenco=elenco)
    if codice == "failed":
        return tr_n(N_("non è riuscito {elenco}"), N_("non sono riusciti {elenco}"), n=n, elenco=elenco)
    if codice == "disabled":
        return tr_n(N_("{elenco} è spento nelle impostazioni del progetto"),
                    N_("{elenco} sono spenti nelle impostazioni del progetto"), n=n, elenco=elenco)
    if codice == "not_selected":
        return tr_n(N_("{elenco} non era fra gli strumenti scelti"), N_("{elenco} non erano fra gli strumenti scelti"),
                    n=n, elenco=elenco)
    if codice == "rules_not_available":
        return tr("{elenco} non ha potuto scaricare le regole adatte", elenco=elenco)
    if codice == A_MANO:
        return tr("su questo computer {elenco} si installa solo a mano", elenco=elenco)
    if codice == SENZA_MOTORE:
        return tr_n(N_("TCV non ha un motore di sicurezza per questo linguaggio"),
                    N_("TCV non ha un motore di sicurezza per questi linguaggi"), n=quanti_linguaggi)
    return tr_n(N_("non ha guardato {elenco}"), N_("non hanno guardato {elenco}"), n=n, elenco=elenco)


def spiega(s) -> list[str]:
    """Le frasi che dicono cosa non e' stato guardato e perche', una per causa: «3 file Java, PHP e Go non controllati:
    manca opengrep». Vuoto se tutto e' stato guardato."""
    gruppi: dict[tuple, list[dict]] = {}
    for v in campi(s)[2]:
        gruppi.setdefault((v.get("state"), v.get("reason"), tuple(v.get("missing") or [])), []).append(v)
    frasi = []
    for (come, codice, nomi), voci in gruppi.items():
        if come == PARTIAL:
            cosa = tr_n(N_("{n} file {linguaggi} controllato solo in parte"),
                        N_("{n} file {linguaggi} controllati solo in parte"), n=_quanti(voci), linguaggi=linguaggi(voci))
        else:
            cosa = motivo({"not_checked": voci})
        frasi.append(f"{cosa}: {_perche(str(codice), list(nomi), len(voci))}")
    return frasi


def motori_mancanti(s, copertura: dict) -> list[tuple[str, list[str], list[str]]]:
    """(motivo, motori, linguaggi) dei motori previsti che non hanno guardato, uniti quelli con lo stesso motivo e gli
    stessi linguaggi. `copertura`: gli strumenti mancanti, falliti e spenti di summary.read, che dicono il motivo di
    ogni motore anche quando in un linguaggio sono diversi."""
    di_ognuno = {nome: codice for chiave, codice in (("missing", "not_installed"), ("failed", "failed"),
                                                     ("disabled", "disabled")) for nome in copertura.get(chiave) or []}
    per_motore: dict[tuple[str, str], list[str]] = {}
    for v in campi(s)[2]:
        if v.get("reason") not in SENZA_COLPA:
            for nome in v.get("missing") or []:
                chiave = (di_ognuno.get(nome) or str(v.get("reason")), nome)
                per_motore.setdefault(chiave, []).append(str(v.get("language")))
    uniti: dict[tuple, list[str]] = {}
    for (codice, nome), lingue in per_motore.items():
        uniti.setdefault((codice, tuple(lingue)), []).append(nome)
    return [(codice, nomi, list(lingue)) for (codice, lingue), nomi in uniti.items()]


def frase_motore(codice: str, nomi: list[str], lingue: list[str]) -> str:
    """«manca opengrep, che guarda la sicurezza di Java, PHP e Go»."""
    quali = elenco_e(NOMI.get(x, x) for x in lingue)
    if codice == "rules_not_available":
        return tr("{elenco} non ha potuto scaricare le regole di sicurezza per {linguaggi}", elenco=elenco_e(nomi),
                  linguaggi=quali)
    return _perche(codice, nomi, len(lingue)) + tr_n(
        N_(" (guarda la sicurezza di {linguaggi})"), N_(" (guardano la sicurezza di {linguaggi})"), n=len(nomi),
        linguaggi=quali)


def senza_motore(s) -> list[str]:
    """I linguaggi che qui nessun motore sa guardare, anche quando sono pochi e il voto resta intero."""
    frasi = []
    for codice in (SENZA_MOTORE, A_MANO):
        voci = [v for v in campi(s)[2] if v.get("reason") == codice]
        if not voci:
            continue
        nomi = sorted({m for v in voci for m in v.get("missing") or []})
        frasi.append(tr("TCV non ha un motore di sicurezza per {linguaggi} ({n} file).", n=_quanti(voci),
                        linguaggi=linguaggi(voci)) if codice == SENZA_MOTORE else
                     tr("La sicurezza di {linguaggi} la guarda {elenco}, che su questo computer si installa solo a mano.",
                        linguaggi=linguaggi(voci), elenco=elenco_e(nomi)))
    return frasi


def avviso(s) -> str:
    """Una frase sola da mettere sotto il voto nei report («Voto parziale: ...», «Non valutabile: ...»); vuota se il
    voto vale tutto e non c'e' niente da dire."""
    frasi, come = "; ".join(spiega(s)), stato(s)
    if come == NONE:
        return tr("Sicurezza non valutabile: {perche}.", perche=frasi)
    if come == PARTIAL:
        return tr("Voto di sicurezza parziale: {perche}.", perche=frasi)
    return tr("Non conta nel voto di sicurezza: {perche}.", perche=frasi) if frasi else ""
