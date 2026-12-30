"""La lingua dei testi per le persone: inglese (quella di partenza) o italiano.

Si sceglie, in quest'ordine:
1. l'opzione `--lang it|en` sulla riga di comando (vale per ogni comando, anche quelli del registro);
2. la variabile d'ambiente `TCV_LANG`;
3. la chiave `lingua` della sezione `[generale]` del `.tcv.toml` (`lingua = "en"`);
4. la preferenza della persona, `preferences.json` nella cartella di TCV (`preferences.change language=en`);
5. nessuna scelta: inglese. Chi scarica TCV lo trova in inglese e sceglie l'italiano dalle Impostazioni.
"auto" salvata nelle preferenze e' la lingua dell'interfaccia del sistema: italiano se comincia con "it", altrimenti
inglese. Fino alla 1.2.1 «nessuna scelta» voleva dire "auto": chi usava gia' TCV (la sua cartella non e' vuota) e non
ha mai scelto resta su "auto" e ritrova la lingua di prima. Per non confondere i due, un TCV mai usato si segna
"en" la prima volta che scrive qualcosa (`ricorda_prima_volta()`).
`TCV_SYSTEM_LANG` finge la lingua del sistema, e che TCV sia gia' stato usato (i collaudi la fissano a `it`).

I testi nel codice restano in italiano: `tr("testo italiano {x}", x=...)` restituisce la traduzione inglese
presa dal catalogo (`lingue/en/*.json`, chiave = il testo italiano esatto) quando la lingua e' l'inglese,
altrimenti il testo italiano cosi' com'e'. Con l'italiano il risultato e' identico byte per byte a prima.

Cosa NON si traduce: nomi dei comandi, verbi, opzioni, chiavi dei JSON, identificativi delle regole: sono la
parte che leggono i programmi.

Regole per chi scrive codice:
- `tr()` si chiama quando il testo serve, mai all'import di un modulo (la lingua si sceglie dopo).
- Un testo in una costante si segna con `N_("...")` (non fa nulla, serve al collaudo che cerca le chiavi) e si
  traduce dove si usa: `tr(COSTANTE)`.
- Dove la frase inglese ha un'altra forma (plurali, ordine delle parole) si usa `inglese()` e si scrive il ramo.

I messaggi dei risultati (Finding) scritti dai controlli di TCV sono diversi: si scrivono in tutte e due le lingue
quando nascono, cosi' un report gia' salvato si mostra nell'altra lingua senza rifare la scansione.
- Emissione: `M_("testo italiano {x}", x=...)` restituisce un `Testo`, una stringa italiana (il testo canonico, quello
  che si salva in `message` e che confrontano dedup, baseline, verdetti) con la resa inglese in `.en` (dal catalogo
  `lingue/en/messaggi.json`). Non dipende dalla lingua in uso: si puo' chiamare anche all'import. Un `Testo` passato
  come argomento a un altro `M_` porta con se' la sua traduzione; `+` unisce due Testo (o un Testo e un pezzo che non
  si traduce: codice, nomi), `unisci(sep, pezzi)` e' il loro join. f-string, slicing, `.strip()` danno una stringa
  semplice e la traduzione si perde.
- `Finding` toglie la traduzione dal Testo e la salva a parte, solo se diversa: `message_en`, `trace_en` (i testi dei
  passi del percorso), `notes_en` / `notes_it` (le note sono nella lingua della scansione: nota -> altra lingua).
- Visualizzazione, per tutto cio' che legge una persona (report, comandi del registro, finestra, terminale):
  `messaggio_di(r)`, `percorso_di(r)`, `note_di(r)`, con `r` un Finding o un dizionario del report. Danno il testo
  nella lingua in uso (o in quella del secondo argomento, `note_di(r, "it")` per chi cerca un segno italiano), o
  quello salvato se manca la traduzione (report vecchi, strumenti esterni). Le chiavi dei JSON non cambiano.
- Per cambiare un messaggio o aggiungere una nota a un Finding: `f.imposta_messaggio(f.testo_messaggio() + ...)` e
  `f.nota(M_(...))` (mai `f.message += ...` o `f.notes.append(...)`, che perdono l'altra lingua).
"""

from __future__ import annotations

import json
import os
import re
from functools import lru_cache
from importlib import resources

LINGUE = ("it", "en")
PREDEFINITA = "en"
AMBIENTE = "TCV_LANG"

_scelta: dict[str, str | None] = {"opzione": None, "config": None}


def _valida(valore) -> str | None:
    v = str(valore or "").strip().lower()
    return v if v in LINGUE else None


def imposta(valore: str | None) -> None:
    """La lingua chiesta con `--lang` (None la toglie). Vince su tutto il resto."""
    _scelta["opzione"] = _valida(valore)


def imposta_da_config(valore) -> None:
    """La lingua scritta in `[generale] lingua` del `.tcv.toml` (vale solo se mancano `--lang` e `TCV_LANG`)."""
    _scelta["config"] = _valida(valore)


def lingua() -> str:
    """La lingua in uso: `it` o `en`."""
    return (_scelta["opzione"] or _valida(os.environ.get(AMBIENTE)) or _scelta["config"]
            or _valida(preferenza()) or lingua_di_sistema())


def fonte() -> str:
    """Da dove viene la lingua in uso: `option`, `env`, `config`, `preference` o `default` (auto: il sistema)."""
    if _scelta["opzione"]:
        return "option"
    if _valida(os.environ.get(AMBIENTE)):
        return "env"
    if _scelta["config"]:
        return "config"
    return "preference" if _valida(leggi_preferenze()[0].get("language")) else "default"


# ------------------------------------------------------------------ preferenza della persona e sistema
PREFERENZE = "preferences.json"
SCHEMA_PREFERENZE = 1
SCELTE = ("auto", *LINGUE)
SISTEMA = "TCV_SYSTEM_LANG"
_memoria: dict = {}  # "preferenza", "sistema" e "mai_usato", letti una volta per processo (tr() chiede la lingua spesso)


def file_preferenze():
    """`preferences.json` nella cartella di TCV (TCV_HOME o quella del sistema), mai in un progetto."""
    from tcv import luoghi
    return luoghi.base() / PREFERENZE


def leggi_preferenze() -> tuple[dict, bool]:
    """(preferenze, piu_nuovo): il contenuto di `preferences.json` ({} se manca o non si legge) e se e' stato
    scritto da una versione piu' nuova (allora non si usa e non si tocca)."""
    try:
        dati = json.loads(file_preferenze().read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}, False
    if not isinstance(dati, dict):
        return {}, False
    s = dati.get("schema", 1)
    if isinstance(s, bool) or not isinstance(s, (int, float)) or s > SCHEMA_PREFERENZE:
        return {}, True
    return dati, False


def preferenza() -> str:
    """La lingua scelta dalla persona: `it`, `en` o `auto` (quella del sistema). Senza una scelta: inglese se TCV non
    e' mai stato usato qui, altrimenti `auto`, come fino alla 1.2.1."""
    if "preferenza" not in _memoria:
        v = str(leggi_preferenze()[0].get("language") or "").strip().lower()
        _memoria["preferenza"] = v if v in SCELTE else PREDEFINITA if mai_usato() else "auto"
    return _memoria["preferenza"]


def mai_usato() -> bool:
    """TCV non ha ancora scritto niente su questo computer: la sua cartella e la cache mancano o sono vuote."""
    if os.environ.get(SISTEMA):
        return False
    if "mai_usato" not in _memoria:
        from tcv import luoghi
        _memoria["mai_usato"] = all(_vuota(c) for c in (luoghi.base(), luoghi.cache()))
    return _memoria["mai_usato"]


def _vuota(cartella) -> bool:
    try:
        return not os.listdir(cartella)
    except FileNotFoundError:
        return True
    except OSError:  # c'e' ma non si legge: qualcuno l'ha gia' usata
        return False


def ricorda_prima_volta() -> None:
    """Un TCV mai usato sta per scrivere nella sua cartella (o l'ha appena fatto): si segna che e' partito in inglese,
    se no la volta dopo sembrerebbe un TCV di prima. Una preferenza che c'e' gia' non si tocca."""
    if not mai_usato():
        return
    file = file_preferenze()
    try:
        file.parent.mkdir(parents=True, exist_ok=True)
        with open(file, "x", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps({"schema": SCHEMA_PREFERENZE, "language": PREDEFINITA}, indent=2) + "\n")
    except OSError:  # c'e' gia', o la cartella non si puo' scrivere
        pass


def nata_adesso() -> None:
    """Dopo un comando: se TCV era mai usato e il comando ha lasciato qualcosa nella sua cartella, si segna."""
    if mai_usato():
        from tcv import luoghi
        if not all(_vuota(c) for c in (luoghi.base(), luoghi.cache())):
            ricorda_prima_volta()


def imposta_preferenza(valore: str) -> None:
    """La preferenza appena salvata vale subito anche in questo processo."""
    v = str(valore or "").strip().lower()
    _memoria["preferenza"] = v if v in LINGUE else "auto"


def lingua_di_sistema() -> str:
    """`it` se la lingua dell'interfaccia del sistema comincia con "it", altrimenti `en`."""
    finta = _valida(os.environ.get(SISTEMA))
    if finta:
        return finta
    if "sistema" not in _memoria:
        codice = _codice_di_sistema().lower()
        _memoria["sistema"] = "it" if codice.startswith("it") else "en"
    return _memoria["sistema"]


def _codice_di_sistema() -> str:
    """Il codice della lingua dell'interfaccia (es. `it_IT`), "" se non si sa."""
    import sys
    if sys.platform.startswith("win"):
        try:  # la lingua dell'interfaccia di Windows, non il formato dei numeri; LANG di Git Bash non conta
            import ctypes
            import locale
            ui = ctypes.windll.kernel32.GetUserDefaultUILanguage()
            return locale.windows_locale.get(ui) or ("it" if ui & 0x3FF == 0x10 else "en")
        except (AttributeError, OSError, ValueError):
            return ""
    for nome in ("LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"):
        v = os.environ.get(nome, "").strip()
        if v and v.split(".")[0] not in ("C", "POSIX"):
            return v
    try:
        import locale
        return locale.getlocale()[0] or ""
    except (ValueError, TypeError):
        return ""


def azzera() -> None:
    """Dimentica ogni scelta e cio' che e' stato letto (per i collaudi e per chi cambia TCV_HOME)."""
    _scelta["opzione"] = _scelta["config"] = None
    _memoria.clear()


def inglese() -> bool:
    return lingua() == "en"


@lru_cache(maxsize=None)
def catalogo(codice: str = "en") -> dict[str, str]:
    """Il catalogo di una lingua: tutti i `lingue/<codice>/*.json` uniti (italiano -> traduzione)."""
    out: dict[str, str] = {}
    cartella = resources.files("tcv") / "lingue" / codice
    if not cartella.is_dir():
        return out
    for f in sorted((f for f in cartella.iterdir() if f.name.endswith(".json")), key=lambda f: f.name):
        dati = json.loads(f.read_text(encoding="utf-8"))
        for chiave, valore in dati.items():
            if isinstance(valore, str) and valore:
                out.setdefault(chiave, valore)
    return out


def tr(testo: str, /, **fmt) -> str:
    """Il testo nella lingua in uso. Con `fmt` riempie i segnaposto `{nome}` (come str.format)."""
    if lingua() == "en":
        testo = catalogo("en").get(testo, testo)
    return testo.format(**fmt) if fmt else testo


t = tr


def N_(testo: str) -> str:
    """Segna un testo da tradurre che sta in una costante: non lo cambia (lo traduce `tr()` dove si usa)."""
    return testo


def tr_n(uno: str, molti: str, /, n: int, **fmt) -> str:
    """Come `tr()`, al singolare quando `n` e' 1: «1 correzione», «3 correzioni» (in inglese «1 fix», «3 fixes»).
    I due testi vanno scritti con `N_()`, perche' il collaudo del catalogo li trovi:
    `tr_n(N_("{n} correzione"), N_("{n} correzioni"), n=quante)`. Per i messaggi dei risultati vale `M_()`."""
    return tr(uno if n == 1 else molti, n=n, **fmt)


def tr_in(codice: str, testo: str, /, **fmt) -> str:
    """Come `tr()`, ma nella lingua `codice` invece che in quella in uso (per scrivere un testo nelle due lingue)."""
    if codice == "en":
        testo = catalogo("en").get(testo, testo)
    return testo.format(**fmt) if fmt else testo


# ------------------------------------------------------------------ testi gia' scritti, nell'altra lingua
_SEGNAPOSTO = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)(?:![rsa])?(?::[^{}]*)?\}")


@lru_cache(maxsize=2)
def _modelli(verso: str) -> tuple[dict, list]:
    """I testi del catalogo da riconoscere, nel verso voluto ("en": dall'italiano all'inglese, "it": al contrario):
    quelli fissi in un dizionario, quelli con segnaposto come espressioni (prefisso fisso, espressione, arrivo)."""
    coppie = catalogo("en").items() if verso == "en" else ((v, k) for k, v in catalogo("en").items())
    fissi: dict[str, str] = {}
    modelli = []
    for da, a in coppie:
        if "{{" in da or "}}" in da or "{{" in a:
            continue
        if not _SEGNAPOSTO.search(da):
            fissi.setdefault(da, a)
            continue
        pezzi = _SEGNAPOSTO.split(da)  # testo, nome, testo, nome, ..., testo
        letterale = "".join(pezzi[0::2])
        if sum(c.isalpha() for c in letterale) < 4:  # troppo poco testo fisso: riconoscerebbe qualunque cosa
            continue
        visti, espressione = set(), ""
        for i, p in enumerate(pezzi):
            if i % 2 == 0:
                espressione += re.escape(p)
            elif p in visti:
                espressione += f"(?P={p})"
            else:
                visti.add(p)
                espressione += f"(?P<{p}>.+?)"
        modelli.append((pezzi[0], re.compile(espressione, re.DOTALL), a, len(letterale)))
    return fissi, modelli


def traduci(testo: str, codice: str | None = None) -> str:
    """Un testo gia' scritto (per esempio in un report) nella lingua `codice` (quella in uso se manca): se e' un testo
    del catalogo, fisso o con segnaposto, si riscrive nell'altra lingua (anche i pezzi messi nei segnaposto); se no
    resta com'e'. Serve per i testi che TCV scrive in una lingua sola (i dettagli degli strumenti) e per i report
    scritti prima che TCV salvasse questi testi nelle due lingue."""
    if not isinstance(testo, str) or not testo:
        return testo
    return _traduci(testo, codice or lingua(), 0)[0]


def _traduci(testo: str, verso: str, profondita: int) -> tuple[str, int]:
    """Il testo riscritto e quanti caratteri del catalogo vi si sono riconosciuti. Un testo fatto di pezzi separati
    da «; » (un dettaglio con le sue note) si legge a gruppi di pezzi consecutivi: vince la divisione che riconosce
    piu' testo (un modello puo' contenere «; » e coprire piu' pezzi)."""
    pezzi = testo.split("; ")
    if len(pezzi) == 1 or len(pezzi) > 12:
        return _intero(testo, verso, profondita)
    migliori: list[tuple[list[str], int]] = [([], 0)] * (len(pezzi) + 1)
    for i in reversed(range(len(pezzi))):
        candidati = []
        for j in range(i + 1, len(pezzi) + 1):
            resa, riconosciuti = _intero("; ".join(pezzi[i:j]), verso, profondita)
            candidati.append(([resa, *migliori[j][0]], riconosciuti + migliori[j][1]))
        migliori[i] = max(candidati, key=lambda c: c[1])
    return "; ".join(migliori[0][0]), migliori[0][1]


def _intero(testo: str, verso: str, profondita: int) -> tuple[str, int]:
    """Come _traduci per un testo preso tutto intero: un testo fisso del catalogo o un modello con segnaposto (il
    modello con piu' testo fisso; i valori dei segnaposto si riscrivono a loro volta)."""
    fissi, modelli = _modelli(verso)
    if testo in fissi:
        return fissi[testo], len(testo)
    if verso == "en" and testo in catalogo("en").values() or verso == "it" and testo in catalogo("en"):
        return testo, len(testo)  # e' gia' nella lingua voluta
    migliore = (testo, 0)
    if profondita > 3:
        return migliore
    for prefisso, espressione, arrivo, peso in modelli:
        if testo.startswith(prefisso):
            m = espressione.fullmatch(testo)
            if m:
                valori = {k: _traduci(v, verso, profondita + 1) for k, v in m.groupdict().items()}
                resa = _SEGNAPOSTO.sub(lambda x, valori=valori: valori.get(x.group(1), (x.group(0),))[0], arrivo)
                riconosciuti = peso + sum(v[1] for v in valori.values())
                if riconosciuti > migliore[1]:
                    migliore = (resa, riconosciuti)
    return migliore


def due_lingue(testo: str) -> Testo:
    """Un testo gia' scritto nella lingua in uso (il dettaglio di uno strumento) come Testo con le due lingue."""
    if isinstance(testo, Testo):
        return testo
    return Testo(traduci(testo, "it"), traduci(testo, "en"))


# ------------------------------------------------------------------ messaggi dei risultati (italiano + inglese)
class Testo(str):
    """Un testo per le persone: il valore e' l'italiano (canonico), `.en` la resa inglese. Lo crea `M_()`.

    Si comporta in tutto come la stringa italiana (confronti, hash, json). La resa inglese si calcola la prima volta
    che serve, dal catalogo; gli argomenti che sono a loro volta Testo entrano con la loro resa inglese."""

    def __new__(cls, it: str = "", en: str | None = None, *, _modello: str | None = None, _fmt: dict | None = None):
        s = super().__new__(cls, it)
        s._en = en
        s._modello = _modello
        s._fmt = _fmt
        return s

    @property
    def en(self) -> str:
        if self._en is None:
            if self._modello is None:
                self._en = str(self)
            else:
                modello = catalogo("en").get(self._modello, self._modello)
                self._en = (modello.format(**{k: _en(v) for k, v in self._fmt.items()}) if self._fmt
                            else modello)
        return self._en

    def __add__(self, altro):
        if not isinstance(altro, str):
            return NotImplemented
        return Testo(str.__add__(str(self), str(altro)), self.en + _en(altro))

    def __radd__(self, altro):
        if not isinstance(altro, str):
            return NotImplemented
        return Testo(str.__add__(str(altro), str(self)), _en(altro) + self.en)

    def __reduce__(self):  # copia e pickle tengono le due lingue
        return (Testo, (str(self), self.en))


def _en(valore):
    return valore.en if isinstance(valore, Testo) else valore


def M_(modello: str, /, **fmt) -> Testo:
    """Un messaggio di un risultato in italiano e in inglese: `M_("'{nome}' ha complessita' {n}", nome=..., n=...)`.

    `modello` e' un testo fisso (il collaudo lo cerca nel codice e vuole la sua voce in `lingue/en/messaggi.json`);
    i segnaposto si riempiono come in str.format. Non dipende dalla lingua in uso."""
    return Testo(modello.format(**fmt) if fmt else modello, _modello=modello, _fmt=fmt or None)


def unisci(separatore: str, pezzi) -> Testo:
    """`separatore.join(pezzi)` che tiene la resa inglese dei pezzi che sono Testo."""
    pezzi = list(pezzi)
    return Testo(separatore.join(str(p) for p in pezzi), _en(separatore).join(str(_en(p)) for p in pezzi))


def _campo(r, nome: str):
    return r.get(nome) if isinstance(r, dict) else getattr(r, nome, None)


def messaggio_di(r, in_lingua: str | None = None) -> str:
    """Il messaggio di un risultato (Finding o dizionario del report) nella lingua in uso (o in `in_lingua`):
    `message_en` se la lingua e' l'inglese e c'e', altrimenti `message` (il testo canonico). Da usare ovunque il
    messaggio lo legge una persona."""
    testo = str(_campo(r, "message") or "")
    if (in_lingua or lingua()) == "en":
        return str(_campo(r, "message_en") or testo)
    return testo


def percorso_di(r, in_lingua: str | None = None) -> list:
    """I passi del percorso dei dati (`trace`) con i testi nella lingua in uso o in `in_lingua` (`trace_en` in
    inglese, se c'e' ed e' lungo quanto la trace). I passi restano `[percorso, riga, testo]`."""
    trace = _campo(r, "trace") or []
    en = _campo(r, "trace_en")
    if (in_lingua or lingua()) != "en" or not isinstance(en, list) or len(en) != len(trace):
        return trace
    return [[*p[:2], e if isinstance(e, str) and e else p[2], *p[3:]] if isinstance(p, (list, tuple)) and len(p) >= 3
            else p for p, e in zip(trace, en, strict=True)]


def riscrittura_di(r, in_lingua: str | None = None) -> dict | None:
    """La riscrittura piu' corta di un risultato (`rewrite`) con il rischio nella lingua in uso o in `in_lingua`, senza
    la traduzione messa da parte (`risk_en`). None se il risultato non ne ha."""
    riscrittura = _campo(r, "rewrite")
    if not isinstance(riscrittura, dict):
        return None
    en = riscrittura.get("risk_en")
    out = {k: v for k, v in riscrittura.items() if k != "risk_en"}
    if (in_lingua or lingua()) == "en" and en:
        out["risk"] = en
    return out


def note_di(r, in_lingua: str | None = None) -> list[str]:
    """Le note di un risultato nella lingua in uso (o in `in_lingua`). Le note si scrivono nella lingua della
    scansione; quelle nate da un Testo hanno l'altra lingua in `notes_en` (scansione in italiano) o `notes_it`
    (scansione in inglese)."""
    note = _campo(r, "notes") or []
    altre = _campo(r, "notes_en" if (in_lingua or lingua()) == "en" else "notes_it")
    if not isinstance(altre, dict) or not altre:
        return list(note)
    return [altre.get(n, n) if isinstance(n, str) else n for n in note]


def da_argv(argv: list[str]) -> list[str]:
    """Toglie `--lang X` / `--lang=X` dagli argomenti e imposta la lingua. Un valore sbagliato e' ValueError."""
    out: list[str] = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--lang" or a.startswith("--lang="):
            if a == "--lang":
                if i + 1 >= len(argv):
                    raise ValueError(tr("--lang vuole un valore: it o en"))
                valore, i = argv[i + 1], i + 2
            else:
                valore, i = a.split("=", 1)[1], i + 1
            if not _valida(valore):
                raise ValueError(tr("--lang {valore}: lingua sconosciuta (disponibili: {lingue})",
                                    valore=valore, lingue=", ".join(LINGUE)))
            imposta(valore)
            continue
        if a == "--":
            out += argv[i:]
            break
        out.append(a)
        i += 1
    return out


def da_cartella(cartella) -> None:
    """Legge `[generale] lingua` dal `.tcv.toml` di una cartella (se c'e', e' leggibile e la lingua e' valida: un
    valore sbagliato non cancella quello letto prima da un'altra cartella)."""
    import tomllib
    from pathlib import Path

    percorso = Path(cartella) / ".tcv.toml"
    try:
        if not percorso.is_file() or percorso.stat().st_size > 1_000_000:
            return
        dati = tomllib.loads(percorso.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return
    generale = dati.get("generale")
    if isinstance(generale, dict) and _valida(generale.get("lingua")):
        imposta_da_config(generale.get("lingua"))


def chiavi_del_sorgente() -> dict[str, list[str]]:
    """I testi da tradurre scritti nel codice: il primo argomento (un testo fisso) di ogni `tr(...)`, `N_(...)` e
    `M_(...)`, con i file dove compaiono. Per i collaudi (chiavi mancanti o vecchie nel catalogo)."""
    import ast
    from pathlib import Path

    radice = Path(__file__).resolve().parent
    out: dict[str, list[str]] = {}
    for f in sorted(radice.rglob("*.py")):
        try:
            albero = ast.parse(f.read_text(encoding="utf-8"))
        except (OSError, SyntaxError, UnicodeDecodeError):
            continue
        for nodo in ast.walk(albero):
            if not isinstance(nodo, ast.Call) or not nodo.args:
                continue
            nome = nodo.func.id if isinstance(nodo.func, ast.Name) else (
                nodo.func.attr if isinstance(nodo.func, ast.Attribute) else None)
            if nome not in ("tr", "N_", "M_"):
                continue
            primo = nodo.args[0]
            if isinstance(primo, ast.Constant) and isinstance(primo.value, str):
                out.setdefault(primo.value, []).append(f.relative_to(radice).as_posix())
    return out
