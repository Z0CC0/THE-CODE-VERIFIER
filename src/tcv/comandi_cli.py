"""I verbi del sistema dei comandi (THE COMMAND, guida v8): commands, describe, exec, run, inspect,
status, events, piu' `py` per le domande sui dati (vedi AGENTS.md).
I nomi della guida v7 (stato, eventi, --campi, --limite, --dopo) restano come sinonimi, e cosi' i nomi italiani
dei comandi, dei parametri e dei campi fino alla 1.1.5 (nomi.py): le chiavi dei dati si traducono qui, quando si
stampano.
Si arriva qui da `tcv.cli.main`."""

from __future__ import annotations

import json
import os
import sys
import traceback
from pathlib import Path

from tcv.comandi import (LIMITE, NOT_COMMANDS, PROGRAMMA, REGISTRO, CommandError, ErroreDati, NonJSON, abbandona,
                         carica, commit, esegui, id_comando, in_scadenza, json_rigoroso, leggi_eventi, riassunto,
                         righe_stato, testo_lista, testo_locale, valore_testo)
from tcv import lingua
from tcv import nomi as _nomi
from tcv.letture import cifre
from tcv.lingua import N_, tr

VERBI = ("commands", "describe", "exec", "run", "inspect", "status", "events", "py")
VERBI_V7 = {"stato": "status", "eventi": "events"}
CON_VALORE = ("--data", "--fields", "--limit", "--after", "--params", "--params-file")
OPZIONI_V7 = {"--campi": "--fields", "--limite": "--limit", "--dopo": "--after"}
SENZA_VALORE = ("--json", "--dry-run", "--full")
USO = (f"usage: {PROGRAMMA} commands | describe <command> | [exec] <command> name=value … | run <file|-> | "
       f"inspect <path> | status | events | py <file|->")
# Dove vale ogni opzione (regola 3); "lettura" = un comando di lettura.
DOVE = {"--fields": {"lettura", "inspect", "events"}, "--limit": {"lettura", "inspect", "events"},
        "--after": {"events"}, "--full": {"inspect"}, "--dry-run": {"exec", "run"},
        "--params": {"exec"}, "--params-file": {"exec"}}


class Errore(Exception):
    def __init__(self, messaggio: str, riga: int | None = None, parametro: str | None = None):
        super().__init__(messaggio)
        self.riga, self.parametro = riga, parametro


def e8(cosa: str, riga: int | None = None) -> Errore:
    testo = f"{PROGRAMMA}: {cosa}; {USO}"
    return Errore(f"line {riga}: {testo}" if riga else testo, riga)


def _compatto(v) -> str:
    return json.dumps(v, ensure_ascii=False, separators=(",", ":"))


def _stampa(v, js: bool) -> None:
    print(_compatto(v) if js else json.dumps(v, ensure_ascii=False, indent=2))


# --------------------------------------------------------------- argomenti
def analizza(argv: list[str]) -> tuple[dict, list[str], list[str]]:
    """Passo 1 della regola 31. Restituisce opzioni, argomenti e l'ordine delle opzioni."""
    opz: dict = {}
    pos: list[str] = []
    ordine: list[str] = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a.startswith("--"):
            a = OPZIONI_V7.get(a, a)
            if "=" in a:
                raise e8(tr("{v} vuole il valore dopo uno spazio, non dopo «=»", v=a.split('=', 1)[0]))
            if a in SENZA_VALORE:
                opz[a] = True
            elif a in CON_VALORE:
                if i + 1 >= len(argv) or argv[i + 1].startswith("--"):
                    raise e8(tr("manca il valore di {a}", a=a))
                opz[a] = argv[i + 1]
                i += 1
            else:
                raise e8(tr("opzione sconosciuta {a}", a=a))
            ordine.append(a)
        else:
            pos.append(a)
        i += 1
    return opz, pos, ordine


MASSIMO_INTERO = 2 ** 63 - 1  # regola 110: gli interi stanno in 64 bit


def _numero(opz: dict, nome: str, dove: str) -> int | None:
    if nome not in opz:
        return None
    v = opz[nome]
    if not cifre(v) or int(v) > MASSIMO_INTERO:
        raise Errore(f"{dove}: {nome}: given {_compatto(v)}, accepted: an integer from 0 up", parametro=nome)
    return int(v)


def _campi_chiesti(opz: dict) -> list[str] | None:
    if "--fields" not in opz:
        return None
    out: list[str] = []
    for c in opz["--fields"].split(","):
        c = c.strip(" ")  # regola 81: solo lo spazio U+0020
        if c and c not in out:
            out.append(c)
    return out


def _filtra_campi(voci: list[dict], chiesti: list[str], ordine: list[str], chiave: str,
                  dove: str) -> tuple[list[dict], list[str]]:
    """--fields: tiene la chiave e i campi chiesti, nell'ordine dei campi (regola 58). Un campo si puo' chiedere
    anche con il nome italiano di prima."""
    chiesti = [c if c in ordine else _nomi.campo(c, dove) for c in chiesti]
    for c in chiesti:
        if c not in ordine:
            raise Errore(f"{dove}: --fields: given {_compatto(c)}, accepted: {', '.join(ordine)}",
                         parametro="--fields")
    tieni = [chiave] + [c for c in ordine if c in chiesti and c != chiave]
    return [{k: v.get(k) for k in tieni} for v in voci], tieni


def _taglia(voci: list, limite: int, dall_ultimo: bool = False) -> tuple[list, str | None]:
    if limite == 0 or len(voci) <= limite:
        return voci, None
    scelte = voci[-limite:] if dall_ultimo else voci[:limite]
    return scelte, f"({len(voci)} items, {len(scelte)} shown; --limit to change)"


def _parametri(opz: dict, coppie: list[str], adesso=lambda n: n) -> tuple[dict, set]:
    """--params-file, poi --params, poi nome=valore (l'ultimo vince, anche fra il nome di adesso e quello italiano
    di prima: `adesso` da' il nome di adesso)."""
    params: dict = {}
    if "--params-file" in opz:
        try:
            dati = json_rigoroso(Path(opz["--params-file"]).read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError) as exc:
            raise e8(tr("--params-file non si legge ({name})", name=exc.__class__.__name__)) from None
        except NonJSON:
            raise e8(tr("--params-file non contiene JSON")) from None
        if not isinstance(dati, dict):
            raise e8(tr("--params-file deve contenere un oggetto JSON"))
        params.update({adesso(k): v for k, v in dati.items()})
    if "--params" in opz:
        try:
            dati = json_rigoroso(opz["--params"])
        except NonJSON:
            raise e8(tr("--params non e' JSON")) from None
        if not isinstance(dati, dict):
            raise e8(tr("--params deve essere un oggetto JSON"))
        params.update({adesso(k): v for k, v in dati.items()})
    term: set = set()
    for c in coppie:
        nome, valore = c.split("=", 1)
        nome = adesso(nome) if "." not in nome else ".".join([adesso(nome.split(".", 1)[0]), nome.split(".", 1)[1]])
        if "." in nome:  # dati.testo=ciao -> {"dati": {"testo": "ciao"}}
            testa, *resto = nome.split(".")
            esistente = params.get(testa)
            nodo: dict = esistente if isinstance(esistente, dict) else {}
            params[testa] = nodo
            for k in resto[:-1]:
                nodo = nodo.setdefault(k, {})
            nodo[resto[-1]] = valore
            term.add(testa)
        else:
            params[nome] = valore
            term.add(nome)
    return params, term


def _carica(opz: dict):
    cartella = opz.get("--data") or os.environ.get("TCV_DATA") or "."
    try:
        ctx = carica(Path(cartella))
    except ErroreDati:
        raise Errore(tr("{programma}: --data: given {cartella}, accepted: una cartella che esiste",
                        programma=PROGRAMMA, cartella=_compatto(cartella)),
                     parametro="--data") from None
    if ctx.saltati:
        print(f"skipped, written by a newer version: {', '.join(ctx.saltati)}", file=sys.stderr)
    ctx.prova = bool(opz.get("--dry-run"))
    return ctx


def _testo(res: dict) -> str:
    return str(res["text"])


def _risposta(cid: str, res: dict) -> dict:
    """La risposta di un comando come si stampa con --json: le chiavi dei dati con i nomi inglesi."""
    return {"id": cid, "ok": True, "ids": res["ids"], "data": _nomi.in_inglese(res["data"], cid), "text": _testo(res)}


# ------------------------------------------------------------------- verbi
def v_commands(opz, args, js):
    comandi = sorted(REGISTRO.values(), key=lambda c: c.id)
    if js:
        print(_compatto([c.descrizione() for c in comandi]))
        return
    for c in comandi:
        print(f"{'!' if c.irreversible else ''}{c.id}  {c.sommario()}")
    print(f"Not commands (a person is needed): {', '.join(tr(n) for n, _ in NOT_COMMANDS)}")


def esempio(c) -> str:
    """Regola 5: nome=valore; con spazi tra virgolette doppie; liste e oggetti in --params."""
    parti, complessi = [PROGRAMMA, "exec", c.id], {}
    for k, v in c.example.items():
        if isinstance(v, (list, dict)):
            complessi[k] = v
        elif isinstance(v, bool):
            parti.append(f"{k}={'true' if v else 'false'}")
        elif isinstance(v, str) and (v == "" or any(ch.isspace() for ch in v)):
            parti.append(f'{k}="{v}"')
        elif isinstance(v, str):
            parti.append(f"{k}={v}")
        else:
            parti.append(f"{k}={_compatto(v)}")
    if complessi:
        parti.append(f"--params '{_compatto(complessi)}'")
    return " ".join(parti)


def v_describe(opz, args, js):
    c = REGISTRO[id_comando(args[0])]
    if js:
        print(_compatto(c.descrizione()))
        return
    righe = [f"{c.id}: {c.sommario()}"]
    if c.irreversible:
        righe.append("cannot be undone")
    for nome, spec in c.params.items():
        tipo = ", ".join(spec["values"]) if spec.get("values") else spec["type"]
        righe.append(f"  {nome}{'*' if spec.get('required') else ''}  {tipo}  {testo_locale(spec.get('help', ''))}".rstrip())
    if c.notes:
        righe.append(c.note())
    righe.append(f"example: {esempio(c)}")
    print("\n".join(r.rstrip() for r in righe))


def _mostra_lettura(c, res, opz, js, limite):
    """Una lettura: lista (con campi) o cosa sola."""
    dati = _nomi.in_inglese(res["data"], c.id)
    if c.fields is None or not isinstance(dati, list):
        if js:
            print(_compatto(_risposta(c.id, res)))
        else:
            print(_testo(res))
        return
    campi = list(c.fields)
    chiesti = _campi_chiesti(opz)
    if chiesti is not None:
        dati, campi = _filtra_campi(dati, chiesti, campi, c.chiave, c.id)
    dati, nota = _taglia(dati, limite)
    testo = testo_lista(dati, campi)
    if js:
        print(_compatto({"id": c.id, "ok": True, "ids": res["ids"], "data": dati, "text": testo}))
        if nota:
            print(nota, file=sys.stderr)
        return
    print(testo)
    if nota:
        print(nota)


def v_exec(opz, args, js, cid, coppie):
    c = REGISTRO[cid]
    if not c.read:
        lingua.ricorda_prima_volta()
    limite = _numero(opz, "--limit", cid)
    params, term = _parametri(opz, coppie, lambda n: n if n in c.params else c.sinonimi.get(n, n))
    ctx = _carica(opz)
    try:
        res = esegui(ctx, cid, params, term)
        if c.read:
            _mostra_lettura(c, res, opz, js, LIMITE if limite is None else limite)
            return
        if not opz.get("--dry-run"):
            commit(ctx)
    finally:
        abbandona(ctx)
    if js:
        print(_compatto(_risposta(cid, res)))
    else:
        print(_testo(res))


def _apri_script(sorgente: str) -> str:
    try:
        if sorgente == "-":
            data = sys.stdin.buffer.read() if hasattr(sys.stdin, "buffer") else sys.stdin.read().encode("utf-8")
        else:
            data = Path(sorgente).read_bytes()
        return data.decode("utf-8-sig")
    except OSError:
        raise e8(tr("il file {sorgente} non si apre", sorgente=_mostra(sorgente))) from None
    except UnicodeDecodeError:
        raise e8(tr("il file {sorgente} non e' UTF-8", sorgente=_mostra(sorgente))) from None


def v_run(opz, args, js):
    testo = _apri_script(args[0])
    ctx = _carica(opz)
    try:
        _esegui_script(ctx, testo, opz, js)
    finally:
        abbandona(ctx)


def _esegui_script(ctx, testo: str, opz, js) -> None:
    risultati, scrive = [], False
    # una alla volta, dall'alto (regola 63); a capo solo con U+000A, e intorno si tolgono spazi, tab e U+000D
    # (regola 106: splitlines() e strip() dividerebbero e toglierebbero anche U+2028, U+0085, \x0c...)
    for n, riga in enumerate(testo.split("\n"), 1):
        s = riga.strip(" \t\r")
        if not s or s.startswith("#") or s.startswith("//"):
            continue
        try:
            obj = json_rigoroso(s)
        except NonJSON:
            raise e8(tr("la riga non e' JSON"), n) from None
        if not isinstance(obj, dict):
            raise e8(tr('ogni riga e\' {"id": ..., "params": {...}}'), n)
        altre = [k for k in obj if k not in ("id", "params")]
        if altre:
            raise e8(tr("chiave sconosciuta «{chiave}»", chiave=altre[0]), n)
        if not isinstance(obj.get("id"), str):
            raise e8(tr("«id» manca o non e' un testo"), n)
        params = obj.get("params", {})
        if not isinstance(params, dict):
            raise e8(tr("«params» deve essere un oggetto"), n)
        cid = obj["id"]
        try:
            res = esegui(ctx, cid, params, False)
        except CommandError as exc:
            raise Errore(f"line {n}: {exc}", n, exc.parametro) from None
        cid = id_comando(cid)
        scrive = scrive or not REGISTRO[cid].read
        risultati.append((cid, res))
    if scrive and not opz.get("--dry-run"):
        commit(ctx)
    if js:
        print(_compatto([_risposta(cid, r) for cid, r in risultati]))
        return
    for cid, r in risultati:
        print(f"ok {cid}: {_testo(r).split(chr(10), 1)[0]}")


_INTERNE = lambda k: isinstance(k, str) and (k == "schema" or k.startswith("_"))


def _pulisci(v):
    """Senza le chiavi interne (regola 61)."""
    if isinstance(v, dict):
        return {k: _pulisci(x) for k, x in v.items() if not _INTERNE(k)}
    if isinstance(v, list):
        return [_pulisci(x) for x in v]
    return v


def _c_e(valore) -> str:
    if isinstance(valore, dict):
        return ", ".join(list(valore)[:20]) + (", …" if len(valore) > 20 else "") if valore else "nothing"
    if isinstance(valore, list):
        return f"positions 0 to {len(valore) - 1}" if valore else "nothing"
    return "nothing"


def _passo(valore, pezzo: str, percorso: str):
    """Un pezzo del percorso dentro un valore; None se non trova niente."""
    if isinstance(valore, dict):
        if pezzo not in valore:  # un nome italiano di prima (area o chiave)
            pezzo = _nomi.AREE.get(pezzo) or _nomi.CHIAVI.get(pezzo) or pezzo
        return (True, valore[pezzo]) if pezzo in valore and not _INTERNE(pezzo) else (False, None)
    if not isinstance(valore, list):
        return False, None
    if cifre(pezzo):
        i = int(pezzo)
        return (True, valore[i]) if i < len(valore) else (False, None)
    if valore and all(isinstance(v, dict) and "id" in v for v in valore):
        if pezzo == "$last":
            return False, None
        trovate = [v for v in valore if str(v["id"]) == pezzo]
        if not trovate:
            trovate = [v for v in valore if str(v.get("name", "")).lower() == pezzo.lower()]
        if not trovate and len(pezzo) >= 4:
            trovate = [v for v in valore if str(v["id"]).lower().startswith(pezzo.lower())]
        if len(trovate) > 1:
            voci = ", ".join(f'{str(v["id"])[:8]} "{v.get("name", "")}"' for v in trovate[:20])
            voci += ", …" if len(trovate) > 20 else ""
            raise Errore(f'inspect: {percorso}: given "{pezzo}", matches {len(trovate)}: {voci}; use the id')
        return (True, trovate[0]) if trovate else (False, None)
    trovate = [v for v in valore if isinstance(v, str) and v.lower() == pezzo.lower()]
    return (True, trovate[0]) if trovate else (False, None)


def naviga(radice, percorso: str):
    if not percorso:
        return radice
    pezzi = percorso.split(".")
    valore, i = radice, 0
    while i < len(pezzi):
        for j in range(i + 1, len(pezzi) + 1):  # regola 20: prova i pezzi uniti dai punti
            ok, trovato = _passo(valore, ".".join(pezzi[i:j]), percorso)
            if ok:
                valore, i = trovato, j
                break
        else:
            raise Errore(f'inspect: {percorso}: no "{pezzi[i]}" here; there is: {_c_e(valore)}')
    return valore


def v_inspect(opz, args, js):
    limite = _numero(opz, "--limit", "inspect")
    ctx = _carica(opz)
    valore = _pulisci(naviga(_nomi.in_inglese(ctx.radice()), args[0] if args else ""))
    chiesti = _campi_chiesti(opz)
    nota = None
    if isinstance(valore, list):
        if chiesti is not None:
            if valore and not all(isinstance(v, dict) for v in valore):
                raise e8("--fields does not apply to inspect (" + tr("qui c'e' una lista di valori semplici") + ")")
            if valore:
                ordine = list(valore[0])
                chiave = "id" if "id" in ordine else ordine[0]
                ordine = [chiave] + [k for k in ordine if k != chiave]
                valore, _ = _filtra_campi(valore, chiesti, ordine, chiave, "inspect")
        limite = 0 if opz.get("--full") else (LIMITE if limite is None else limite)
        valore, nota = _taglia(valore, limite)
    elif chiesti is not None:
        raise e8("--fields does not apply to inspect (" + tr("qui c'e' un valore che non e' una lista") + ")")
    _stampa(valore, js)
    if nota:
        print(nota, file=sys.stderr)


def v_status(opz, args, js):
    from tcv import scadenze

    ctx = _carica(opz)
    if js:
        print(_compatto(riassunto(ctx)))
    else:
        print("\n".join(righe_stato(ctx)))
    # le righe e le chiavi di status sono fisse (regola 18): cio' che scade presto va su stderr, come nota
    vicine = in_scadenza(ctx)
    if vicine:
        print(tr("in scadenza entro 10 giorni: {n}", n=len(vicine)), file=sys.stderr)
        for v in vicine[:5]:
            print(f"  {scadenze.frase(v)}", file=sys.stderr)
        if len(vicine) > 5:
            print(tr("  ... e altre {n}: tcv report (riquadro «Scadono entro 10 giorni»)", n=len(vicine) - 5),
                  file=sys.stderr)


CAMPI_EVENTI = ["n", "when", "command", "ids", "text"]


def v_events(opz, args, js):
    limite = _numero(opz, "--limit", "events")
    dopo = _numero(opz, "--after", "events")
    limite = LIMITE if limite is None else limite
    eventi = leggi_eventi(Path(opz.get("--data") or os.environ.get("TCV_DATA") or "."))
    if dopo is not None:
        eventi, nota = _taglia([e for e in eventi if e["n"] > dopo], limite)
    else:
        eventi, nota = _taglia(eventi, limite, dall_ultimo=True)
    chiesti = _campi_chiesti(opz)
    if chiesti is not None:
        for c in chiesti:
            if c not in CAMPI_EVENTI:
                raise Errore(f"events: --fields: given {_compatto(c)}, accepted: {', '.join(CAMPI_EVENTI)}",
                             parametro="--fields")
        tieni = ["n"] + [c for c in chiesti if c != "n"]  # l'ordine chiesto (regola 58)
        eventi = [{k: e.get(k) for k in tieni} for e in eventi]
    if js:
        print(_compatto(eventi))
        if nota:
            print(nota, file=sys.stderr)
        return
    for e in eventi:
        if chiesti is not None:
            print("  ".join(valore_testo(v) for v in e.values()))
        else:
            print(f"{e['n']}  {valore_testo(e.get('when'))}  {valore_testo(e.get('command'))}  "
                  f"{valore_testo(e.get('text'))}")
    if nota:
        print(nota)


def v_py(opz, args, js):
    """Code mode (2.21): esegue lo script con la libreria di lettura gia' importata."""
    from tcv import leggi

    testo = _apri_script(args[0])
    cartella = opz.get("--data") or os.environ.get("TCV_DATA") or "."
    if not Path(cartella).is_dir():
        raise Errore(tr("{programma}: --data: given {cartella}, accepted: una cartella che esiste",
                        programma=PROGRAMMA, cartella=_compatto(cartella)),
                     parametro="--data")
    leggi.apri(Path(cartella))
    ambiente = {"__name__": "__main__"}
    exec("from tcv.leggi import *", ambiente)  # tcv: ignore[B102] code mode: lo script e' dell'AI che lo lancia
    nome = "<stdin>" if args[0] == "-" else args[0]
    try:
        exec(compile(testo, nome, "exec"), ambiente)  # tcv: ignore[B102, external-to-code] code mode: lo script e' di chi lancia tcv py
    except SystemExit as exc:
        if exc.code not in (None, 0):
            raise
    except Exception:
        traceback.print_exc(limit=-3)
        raise _ScriptFallito() from None


class _ScriptFallito(Exception):
    pass


# ---------------------------------------------------------------- ingresso
ARGOMENTI = {"commands": (0, 0), "describe": (1, 1), "run": (1, 1), "inspect": (0, 1), "status": (0, 0),
             "events": (0, 0), "py": (1, 1)}
USO_VERBO = {"describe": N_("«describe» vuole un comando"), "run": N_("«run» vuole un file di comandi (o -)"),
             "inspect": N_("«inspect» vuole al massimo un percorso"), "py": N_("«py» vuole uno script Python (o -)")}


def _decidi(pos: list[str]):
    """Passo 2 della regola 31: verbo o comando, numero di argomenti, E1."""
    if not pos:
        raise e8(tr("manca il verbo"))
    primo = VERBI_V7.get(pos[0], pos[0])
    if "." in primo:
        verbo, cid, resto = "exec", primo, pos[1:]
    elif primo not in VERBI:
        raise e8(tr("verbo sconosciuto «{verbo}»", verbo=primo))
    elif primo == "exec":
        if len(pos) < 2:
            raise e8(tr("«exec» vuole un comando"))
        verbo, cid, resto = "exec", pos[1], pos[2:]
    else:
        verbo, cid, resto = primo, None, pos[1:]
        lo, hi = ARGOMENTI[verbo]
        if not lo <= len(resto) <= hi:
            raise e8(tr(USO_VERBO[verbo]) if verbo in USO_VERBO else
                     tr("«{verbo}» non vuole argomenti, dato {dato}", verbo=verbo, dato=_mostra(resto[0])))
        if verbo == "describe" and id_comando(resto[0]) not in REGISTRO:
            raise Errore(f'{resto[0]}: unknown command; see "commands"')
        return verbo, cid, resto
    cid = cid or ""
    if id_comando(cid) not in REGISTRO:
        raise Errore(f'{cid}: unknown command; see "commands"')
    cid = id_comando(cid)
    for a in resto:
        if "=" not in a:
            raise e8(tr("argomento senza «=»: {a}", a=_mostra(a)))
        if "" in a.split("=", 1)[0].split("."):
            raise e8(tr("nome vuoto prima di «=»: {a}", a=_mostra(a)))
    return verbo, cid, resto


def _mostra(arg: str) -> str:
    """Un argomento in un messaggio: com'e' scritto, tra virgolette (JSON) se e' vuoto o ha spazi."""
    return _compatto(arg) if not arg or any(c.isspace() for c in arg) else arg


def _controlla_posto(ordine: list[str], verbo: str, cid: str | None) -> None:
    """Passo 3 della regola 31: opzioni al posto sbagliato."""
    c = REGISTRO.get(id_comando(cid)) if cid else None
    dove = cid or verbo
    for o in ordine:
        if verbo == "py" and o != "--data":  # code mode: --data si', --json e le altre no (regola 134)
            raise e8(f"{o} does not apply to {dove}")
        if o in ("--json", "--data"):
            continue
        posti = DOVE[o]
        ok = verbo in posti or (verbo == "exec" and c is not None and c.read and "lettura" in posti)
        if o == "--fields" and ok and verbo == "exec" and (c is None or c.fields is None):
            ok = False  # regola 32: solo le letture che danno una lista
        if not ok:
            raise e8(f"{o} does not apply to {dove}")


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError):
            pass
    js = "--json" in argv
    try:
        opz, pos, ordine = analizza(argv)
        verbo, cid, resto = _decidi(pos)
        _controlla_posto(ordine, verbo, cid)
        if verbo == "exec":
            v_exec(opz, resto, js, cid, resto)
        else:
            VERBI_FN[verbo](opz, resto, js)
        return 0
    except Errore as exc:
        _errore(str(exc), exc.riga, exc.parametro, js)
    except CommandError as exc:
        _errore(str(exc), None, exc.parametro, js)
    except _ScriptFallito:
        pass
    except Exception:  # un guasto del programma: lo stack in testo semplice (regola 68)
        traceback.print_exc()
    return 1


VERBI_FN = {"commands": v_commands, "describe": v_describe, "run": v_run, "inspect": v_inspect,
            "status": v_status, "events": v_events, "py": v_py}


def errore_di_uso(cosa: str, js: bool) -> int:
    """Un errore della riga di comando trovato prima di arrivare qui (--lang sbagliato): E8, uscita 1."""
    _errore(str(e8(cosa)), None, None, js)
    return 1


def _errore(msg: str, riga, parametro, js: bool) -> None:
    if js:
        print(_compatto({"ok": False, "error": msg, "line": riga, "param": parametro}), file=sys.stderr)
    else:
        print(msg, file=sys.stderr)


if __name__ == "__main__":
    raise SystemExit(main())
