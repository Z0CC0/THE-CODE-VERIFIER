"""I verbi del sistema dei comandi: commands, describe, exec, run, inspect,
stato, eventi, piu' `py` per le domande sui dati (vedi AGENTS.md).
Si arriva qui da `tcv.cli.main`."""

from __future__ import annotations

import json
import os
import sys
import traceback
from pathlib import Path

from tcv.comandi import (LIMITE, NON_COMANDI, PROGRAMMA, REGISTRO, ErroreComando, ErroreDati, abbandona, carica,
                         commit, esegui, leggi_eventi, riassunto, righe_stato, testo_lista,
                         valore_testo)

VERBI = ("commands", "describe", "exec", "run", "inspect", "stato", "eventi", "py")
CON_VALORE = ("--data", "--campi", "--limite", "--dopo", "--params", "--params-file")
SENZA_VALORE = ("--json", "--dry-run", "--full")
USO = (f"uso: {PROGRAMMA} commands | describe <comando> | [exec] <comando> nome=valore … | run <file|-> | "
       f"inspect <percorso> | stato | eventi")
# Dove vale ogni opzione (regola 3); "lettura" = un comando di lettura.
DOVE = {"--campi": {"lettura", "inspect", "eventi"}, "--limite": {"lettura", "inspect", "eventi"},
        "--dopo": {"eventi"}, "--full": {"inspect"}, "--dry-run": {"exec", "run"},
        "--params": {"exec"}, "--params-file": {"exec"}}


class Errore(Exception):
    def __init__(self, messaggio: str, riga: int | None = None, parametro: str | None = None):
        super().__init__(messaggio)
        self.riga, self.parametro = riga, parametro


def e8(cosa: str, riga: int | None = None) -> Errore:
    testo = f"{PROGRAMMA}: {cosa}; {USO}"
    return Errore(f"riga {riga}: {testo}" if riga else testo, riga)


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
            if "=" in a:
                raise e8(f"{a.split('=', 1)[0]} vuole il valore dopo uno spazio, non dopo «=»")
            if a in SENZA_VALORE:
                opz[a] = True
            elif a in CON_VALORE:
                if i + 1 >= len(argv) or argv[i + 1].startswith("--"):
                    raise e8(f"manca il valore di {a}")
                opz[a] = argv[i + 1]
                i += 1
            else:
                raise e8(f"opzione sconosciuta {a}")
            ordine.append(a)
        else:
            pos.append(a)
        i += 1
    return opz, pos, ordine


def _numero(opz: dict, nome: str, dove: str) -> int | None:
    if nome not in opz:
        return None
    v = opz[nome]
    if not v.isdigit():
        raise Errore(f"{dove}: {nome}: dato {json.dumps(v, ensure_ascii=False)}, va bene: un intero da 0 in su",
                     parametro=nome)
    return int(v)


def _campi_chiesti(opz: dict) -> list[str] | None:
    if "--campi" not in opz:
        return None
    out: list[str] = []
    for c in opz["--campi"].split(","):
        c = c.strip()
        if c and c not in out:
            out.append(c)
    return out


def _filtra_campi(voci: list[dict], chiesti: list[str], ordine: list[str], chiave: str,
                  dove: str) -> tuple[list[dict], list[str]]:
    """--campi: tiene la chiave e i campi chiesti, nell'ordine dei campi (regola 58)."""
    for c in chiesti:
        if c not in ordine:
            raise Errore(f"{dove}: --campi: dato {json.dumps(c, ensure_ascii=False)}, va bene: "
                         f"{', '.join(ordine)}", parametro="--campi")
    tieni = [chiave] + [c for c in ordine if c in chiesti and c != chiave]
    return [{k: v.get(k) for k in tieni} for v in voci], tieni


def _taglia(voci: list, limite: int, dall_ultimo: bool = False) -> tuple[list, str | None]:
    if limite == 0 or len(voci) <= limite:
        return voci, None
    scelte = voci[-limite:] if dall_ultimo else voci[:limite]
    return scelte, f"({len(voci)} voci, {len(scelte)} mostrate; --limite per cambiare)"


def _parametri(opz: dict, coppie: list[str]) -> tuple[dict, set]:
    """--params-file, poi --params, poi nome=valore (l'ultimo vince)."""
    params: dict = {}
    if "--params-file" in opz:
        try:
            dati = json.loads(Path(opz["--params-file"]).read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError) as exc:
            raise e8(f"--params-file non si legge ({exc.__class__.__name__})") from None
        except json.JSONDecodeError:
            raise e8("--params-file non contiene JSON") from None
        if not isinstance(dati, dict):
            raise e8("--params-file deve contenere un oggetto JSON")
        params.update(dati)
    if "--params" in opz:
        try:
            dati = json.loads(opz["--params"])
        except json.JSONDecodeError:
            raise e8("--params non e' JSON") from None
        if not isinstance(dati, dict):
            raise e8("--params deve essere un oggetto JSON")
        params.update(dati)
    term: set = set()
    for c in coppie:
        nome, valore = c.split("=", 1)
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
        raise Errore(f"{PROGRAMMA}: --data: dato {json.dumps(cartella, ensure_ascii=False)}, va bene: "
                     "una cartella che esiste", parametro="--data") from None
    if ctx.saltati:
        print(f"saltati, scritti da una versione più nuova: {', '.join(ctx.saltati)}", file=sys.stderr)
    return ctx


def _testo(res: dict) -> str:
    return str(res["testo"])


# ------------------------------------------------------------------- verbi
def v_commands(opz, args, js):
    comandi = sorted(REGISTRO.values(), key=lambda c: c.id)
    if js:
        print(_compatto([c.descrizione() for c in comandi]))
        return
    for c in comandi:
        print(f"{'!' if c.irreversibile else ''}{c.id}  {c.sommario}")
    print(f"Non sono comandi (serve una persona): {', '.join(n for n, _ in NON_COMANDI)}")


def esempio(c) -> str:
    """Regola 5: nome=valore; con spazi tra virgolette doppie; liste e oggetti in --params."""
    parti, complessi = [PROGRAMMA, "exec", c.id], {}
    for k, v in c.esempio.items():
        if isinstance(v, (list, dict)):
            complessi[k] = v
        elif isinstance(v, bool):
            parti.append(f"{k}={'true' if v else 'false'}")
        elif isinstance(v, str) and (v == "" or any(ch.isspace() for ch in v)):
            parti.append(f'{k}="{v}"')
        else:
            parti.append(f"{k}={v}")
    if complessi:
        parti.append(f"--params '{json.dumps(complessi, ensure_ascii=False)}'")
    return " ".join(parti)


def v_describe(opz, args, js):
    c = REGISTRO[args[0]]
    if js:
        print(_compatto(c.descrizione()))
        return
    righe = [f"{c.id}: {c.sommario}"]
    if c.irreversibile:
        righe.append("non si può annullare")
    for nome, spec in c.parametri.items():
        tipo = ", ".join(spec["valori"]) if spec.get("valori") else spec["tipo"]
        righe.append(f"  {nome}{'*' if spec.get('obbligatorio') else ''}  {tipo}  {spec.get('aiuto', '')}".rstrip())
    if c.note:
        righe.append(c.note)
    righe.append(f"esempio: {esempio(c)}")
    print("\n".join(r.rstrip() for r in righe))


def _mostra_lettura(c, res, opz, js, limite):
    """Una lettura: lista (con campi) o cosa sola."""
    dati = res["dati"]
    if c.campi is None or not isinstance(dati, list):
        if js:
            print(_compatto({"id": c.id, "ok": True, "ids": res["ids"], "dati": dati, "testo": _testo(res)}))
        else:
            print(_testo(res))
        return
    campi = list(c.campi)
    chiesti = _campi_chiesti(opz)
    if chiesti is not None:
        dati, campi = _filtra_campi(dati, chiesti, campi, c.chiave, c.id)
    dati, nota = _taglia(dati, limite)
    testo = testo_lista(dati, campi)
    if js:
        print(_compatto({"id": c.id, "ok": True, "ids": res["ids"], "dati": dati, "testo": testo}))
        if nota:
            print(nota, file=sys.stderr)
        return
    print(testo)
    if nota:
        print(nota)


def v_exec(opz, args, js, cid, coppie):
    c = REGISTRO[cid]
    limite = _numero(opz, "--limite", cid)
    params, term = _parametri(opz, coppie)
    ctx = _carica(opz)
    try:
        res = esegui(ctx, cid, params, term)
        if c.lettura:
            _mostra_lettura(c, res, opz, js, LIMITE if limite is None else limite)
            return
        if not opz.get("--dry-run"):
            commit(ctx)
    finally:
        abbandona(ctx)
    if js:
        print(_compatto({"id": cid, "ok": True, "ids": res["ids"], "dati": res["dati"], "testo": _testo(res)}))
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
        raise e8(f"il file {sorgente} non si apre") from None
    except UnicodeDecodeError:
        raise e8(f"il file {sorgente} non e' UTF-8") from None


def v_run(opz, args, js):
    testo = _apri_script(args[0])
    ctx = _carica(opz)
    try:
        _esegui_script(ctx, testo, opz, js)
    finally:
        abbandona(ctx)


def _esegui_script(ctx, testo: str, opz, js) -> None:
    risultati, scrive = [], False
    for n, riga in enumerate(testo.splitlines(), 1):  # una alla volta, dall'alto (regola 63)
        s = riga.strip()
        if not s or s.startswith("#") or s.startswith("//"):
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            raise e8("la riga non e' JSON", n) from None
        if not isinstance(obj, dict) or "id" not in obj:
            raise e8('ogni riga e\' {"id": ..., "params": {...}}', n)
        altre = [k for k in obj if k not in ("id", "params")]
        if altre:
            raise e8(f"chiave sconosciuta «{altre[0]}»", n)
        params = obj.get("params", {})
        if not isinstance(params, dict):
            raise e8("«params» deve essere un oggetto", n)
        cid = str(obj["id"])
        try:
            res = esegui(ctx, cid, params, False)
        except ErroreComando as exc:
            raise Errore(f"riga {n}: {exc}", n, exc.parametro) from None
        scrive = scrive or not REGISTRO[cid].lettura
        risultati.append((cid, res))
    if scrive and not opz.get("--dry-run"):
        commit(ctx)
    if js:
        print(_compatto([{"id": cid, "ok": True, "ids": r["ids"], "dati": r["dati"], "testo": _testo(r)}
                         for cid, r in risultati]))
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
        return ", ".join(list(valore)[:20]) + (", …" if len(valore) > 20 else "") if valore else "niente"
    if isinstance(valore, list):
        return f"posizioni da 0 a {len(valore) - 1}" if valore else "niente"
    return "niente"


def _passo(valore, pezzo: str, percorso: str):
    """Un pezzo del percorso dentro un valore; None se non trova niente."""
    if isinstance(valore, dict):
        return (True, valore[pezzo]) if pezzo in valore and not _INTERNE(pezzo) else (False, None)
    if not isinstance(valore, list):
        return False, None
    if pezzo.isdigit():
        i = int(pezzo)
        return (True, valore[i]) if i < len(valore) else (False, None)
    if valore and all(isinstance(v, dict) and "id" in v for v in valore):
        if pezzo == "$last":
            return False, None
        trovate = [v for v in valore if str(v["id"]) == pezzo]
        if not trovate:
            trovate = [v for v in valore if str(v.get("nome", "")).lower() == pezzo.lower()]
        if not trovate and len(pezzo) >= 4:
            trovate = [v for v in valore if str(v["id"]).lower().startswith(pezzo.lower())]
        if len(trovate) > 1:
            voci = ", ".join(f'{str(v["id"])[:8]} "{v.get("nome", "")}"' for v in trovate[:20])
            voci += ", …" if len(trovate) > 20 else ""
            raise Errore(f'inspect: {percorso}: dato "{pezzo}", corrisponde a {len(trovate)}: {voci}; usa l\'id')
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
            raise Errore(f"inspect: {percorso}: niente «{pezzi[i]}» qui; c'è: {_c_e(valore)}")
    return valore


def v_inspect(opz, args, js):
    limite = _numero(opz, "--limite", "inspect")
    ctx = _carica(opz)
    valore = _pulisci(naviga(ctx.radice(), args[0] if args else ""))
    chiesti = _campi_chiesti(opz)
    nota = None
    if isinstance(valore, list):
        if chiesti is not None:
            if valore and not all(isinstance(v, dict) for v in valore):
                raise e8("--campi non vale per inspect di una lista di valori semplici")
            if valore:
                ordine = list(valore[0])
                chiave = "id" if "id" in ordine else ordine[0]
                ordine = [chiave] + [k for k in ordine if k != chiave]
                valore, _ = _filtra_campi(valore, chiesti, ordine, chiave, "inspect")
        limite = 0 if opz.get("--full") else (LIMITE if limite is None else limite)
        valore, nota = _taglia(valore, limite)
    elif chiesti is not None:
        raise e8("--campi non vale per inspect di un valore che non e' una lista")
    _stampa(valore, js)
    if nota:
        print(nota, file=sys.stderr)


def v_stato(opz, args, js):
    ctx = _carica(opz)
    if js:
        print(_compatto(riassunto(ctx)))
    else:
        print("\n".join(righe_stato(ctx)))


CAMPI_EVENTI = ["n", "quando", "comando", "ids", "testo"]


def v_eventi(opz, args, js):
    limite = _numero(opz, "--limite", "eventi")
    dopo = _numero(opz, "--dopo", "eventi")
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
                raise Errore(f"eventi: --campi: dato {json.dumps(c, ensure_ascii=False)}, va bene: "
                             f"{', '.join(CAMPI_EVENTI)}", parametro="--campi")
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
            print(f"{e['n']}  {e.get('quando')}  {e.get('comando')}  {valore_testo(e.get('testo', ''))}")
    if nota:
        print(nota)


def v_py(opz, args, js):
    """Code mode (2.21): esegue lo script con la libreria di lettura gia' importata."""
    from tcv import leggi

    testo = _apri_script(args[0])
    cartella = opz.get("--data") or os.environ.get("TCV_DATA") or "."
    if not Path(cartella).is_dir():
        raise Errore(f"{PROGRAMMA}: --data: dato {json.dumps(cartella, ensure_ascii=False)}, va bene: "
                     "una cartella che esiste", parametro="--data")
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
ARGOMENTI = {"commands": (0, 0), "describe": (1, 1), "run": (1, 1), "inspect": (0, 1), "stato": (0, 0),
             "eventi": (0, 0), "py": (1, 1)}
USO_VERBO = {"describe": "«describe» vuole un comando", "run": "«run» vuole un file di comandi (o -)",
             "inspect": "«inspect» vuole al massimo un percorso", "py": "«py» vuole uno script Python (o -)"}


def _decidi(pos: list[str]):
    """Passo 2 della regola 31: verbo o comando, numero di argomenti, E1."""
    if not pos:
        raise e8("manca il verbo")
    primo = pos[0]
    if "." in primo:
        verbo, cid, resto = "exec", primo, pos[1:]
    elif primo not in VERBI:
        raise e8(f"verbo sconosciuto «{primo}»")
    elif primo == "exec":
        if len(pos) < 2:
            raise e8("«exec» vuole un comando")
        verbo, cid, resto = "exec", pos[1], pos[2:]
    else:
        verbo, cid, resto = primo, None, pos[1:]
        lo, hi = ARGOMENTI[verbo]
        if not lo <= len(resto) <= hi:
            raise e8(USO_VERBO.get(verbo, f"«{verbo}» non vuole argomenti, dato {resto[0] if resto else ''}"))
        if verbo == "describe" and resto[0] not in REGISTRO:
            raise Errore(f"{resto[0]}: comando sconosciuto; vedi «commands»")
        return verbo, cid, resto
    if cid not in REGISTRO:
        raise Errore(f"{cid}: comando sconosciuto; vedi «commands»")
    for a in resto:
        if "=" not in a or a.startswith("="):
            raise e8(f"argomento senza «=»: {a}")
    return verbo, cid, resto


def _controlla_posto(ordine: list[str], verbo: str, cid: str | None) -> None:
    """Passo 3 della regola 31: opzioni al posto sbagliato."""
    c = REGISTRO.get(cid) if cid else None
    dove = cid or verbo
    for o in ordine:
        if o in ("--json", "--data"):
            continue
        if verbo == "py":
            raise e8(f"{o} non vale per {dove}")
        posti = DOVE[o]
        ok = verbo in posti or (verbo == "exec" and c is not None and c.lettura and "lettura" in posti)
        if o == "--campi" and ok and verbo == "exec" and (c is None or c.campi is None):
            ok = False  # regola 32: solo le letture che danno una lista
        if not ok:
            raise e8(f"{o} non vale per {dove}")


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
    except ErroreComando as exc:
        _errore(str(exc), None, exc.parametro, js)
    except _ScriptFallito:
        pass
    except Exception:  # un guasto del programma: lo stack in testo semplice (regola 68)
        traceback.print_exc()
    return 1


VERBI_FN = {"commands": v_commands, "describe": v_describe, "run": v_run, "inspect": v_inspect,
            "stato": v_stato, "eventi": v_eventi, "py": v_py}


def _errore(msg: str, riga, parametro, js: bool) -> None:
    if js:
        print(_compatto({"ok": False, "errore": msg, "riga": riga, "parametro": parametro}), file=sys.stderr)
    else:
        print(msg, file=sys.stderr)


if __name__ == "__main__":
    raise SystemExit(main())
