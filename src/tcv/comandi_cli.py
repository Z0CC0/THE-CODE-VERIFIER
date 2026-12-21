"""I sette verbi del sistema dei comandi: commands, describe, exec, run,
inspect, stato, eventi (vedi AGENTS.md). Si arriva qui da `tcv.cli.main`."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from tcv.comandi import (LIMITE, NON_COMANDI, PROGRAMMA, REGISTRO, Contesto, ErroreComando,
                         carica, commit, esegui, leggi_eventi, riassunto, righe_stato)

VERBI = ("commands", "describe", "exec", "run", "inspect", "stato", "eventi")
CON_VALORE = ("--data", "--campi", "--limite", "--dopo", "--params", "--params-file")
SENZA_VALORE = ("--json", "--dry-run", "--full")
USO = (f"uso: {PROGRAMMA} commands | describe <comando> | [exec] <comando> nome=valore … | run <file|-> | "
       f"inspect <percorso> | stato | eventi")


class ErroreUso(Exception):
    """E8: uso sbagliato del terminale."""


class Errore(Exception):
    def __init__(self, messaggio: str, riga: int | None = None, parametro: str | None = None):
        super().__init__(messaggio)
        self.riga, self.parametro = riga, parametro


def _e8(cosa: str) -> ErroreUso:
    return ErroreUso(f"{PROGRAMMA}: {cosa}; {USO}")


def _analizza(argv: list[str]) -> tuple[dict, list[str]]:
    opz: dict = {}
    pos: list[str] = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in SENZA_VALORE:
            opz[a] = True
        elif a in CON_VALORE:
            if i + 1 >= len(argv):
                raise _e8(f"manca il valore di {a}")
            opz[a] = argv[i + 1]
            i += 1
        elif a.startswith("--") and "=" in a and a.split("=", 1)[0] in CON_VALORE:
            k, v = a.split("=", 1)
            opz[k] = v
        elif a.startswith("--"):
            raise _e8(f"opzione sconosciuta {a}")
        else:
            pos.append(a)
        i += 1
    return opz, pos


def _intero(opz: dict, nome: str) -> int | None:
    if nome not in opz:
        return None
    v = opz[nome]
    if not str(v).lstrip("+").isdigit():
        raise _e8(f"{nome} vuole un numero intero da 0 in su, dato {json.dumps(v)}")
    return int(v)


def _cartella_dati(opz: dict) -> Path:
    return Path(opz.get("--data") or os.environ.get("TCV_DATA") or ".")


def _stampa_json(valore) -> None:
    print(json.dumps(valore, indent=2, ensure_ascii=False, default=str))


def _taglia(voci: list, limite: int, dall_ultimo: bool = False) -> tuple[list, str | None]:
    if limite == 0 or len(voci) <= limite:
        return voci, None
    scelte = voci[-limite:] if dall_ultimo else voci[:limite]
    return scelte, f"({len(voci)} voci, {len(scelte)} mostrate; --limite per cambiare)"


def _campi(voci, campi: list[str] | None, cid: str):
    """Tiene sempre id più i campi chiesti; un campo sconosciuto è E4 su --campi."""
    if not campi:
        return voci
    lista = voci if isinstance(voci, list) else [voci]
    noti = set()
    for v in lista:
        if isinstance(v, dict):
            noti |= set(v)
    sconosciuti = [c for c in campi if noti and c not in noti]
    if sconosciuti:
        raise Errore(f"{cid}: --campi: dato {json.dumps(','.join(sconosciuti))}, va bene: "
                     f"{', '.join(sorted(noti))}", parametro="--campi")
    tieni = ["id"] + [c for c in campi if c != "id"]
    ridotte = [{k: v.get(k) for k in tieni if k in v} if isinstance(v, dict) else v for v in lista]
    return ridotte if isinstance(voci, list) else ridotte[0]


def _riga_campi(v) -> str:
    if not isinstance(v, dict):
        return json.dumps(v, ensure_ascii=False)
    resto = " ".join(f"{k}={json.dumps(x, ensure_ascii=False)}" for k, x in v.items() if k != "id")
    return f"{str(v.get('id', ''))[:8]}  {resto}".rstrip()


def _parametri(opz: dict, coppie: list[str]) -> tuple[dict, set]:
    """--params-file, poi --params, poi nome=valore (l'ultimo vince)."""
    params: dict = {}
    if "--params-file" in opz:
        try:
            testo = Path(opz["--params-file"]).read_text(encoding="utf-8-sig")
            dati = json.loads(testo)
        except (OSError, json.JSONDecodeError) as exc:
            raise _e8(f"--params-file non leggibile: {exc}") from None
        if not isinstance(dati, dict):
            raise _e8("--params-file deve contenere un oggetto JSON")
        params.update(dati)
    if "--params" in opz:
        try:
            dati = json.loads(opz["--params"])
        except json.JSONDecodeError as exc:
            raise _e8(f"--params non e' JSON valido: {exc}") from None
        if not isinstance(dati, dict):
            raise _e8("--params deve essere un oggetto JSON")
        params.update(dati)
    term: set = set()
    for c in coppie:
        if "=" not in c:
            raise _e8(f"parametro senza «=»: {c}")
        nome, valore = c.split("=", 1)
        if "." in nome:  # dati.testo=ciao -> {"dati": {"testo": "ciao"}}
            testa, *resto = nome.split(".")
            nodo = params.setdefault(testa, {}) if isinstance(params.get(testa), dict) else params.setdefault(testa, {})
            if not isinstance(nodo, dict):
                nodo = params[testa] = {}
            for k in resto[:-1]:
                nodo = nodo.setdefault(k, {})
            nodo[resto[-1]] = valore
            term.add(testa)
        else:
            params[nome] = valore
            term.add(nome)
    return params, term


def _carica(opz: dict) -> Contesto:
    ctx = carica(_cartella_dati(opz))
    if ctx.saltati:
        print(f"saltati, scritti da una versione più nuova: {', '.join(ctx.saltati)}", file=sys.stderr)
    return ctx


def _testo(res: dict) -> str:
    t = res["testo"]
    return "\n".join(t) if isinstance(t, list) else str(t)


# ------------------------------------------------------------------ verbi
def v_commands(opz, pos):
    if pos:
        raise _e8(f"«commands» non vuole argomenti, dato {pos[0]}")
    comandi = sorted(REGISTRO.values(), key=lambda c: c.id)
    if opz.get("--json"):
        _stampa_json([c.descrizione() for c in comandi])
        return
    for c in comandi:
        print(f"{'!' if c.irreversibile else ''}{c.id}  {c.sommario}")
    print(f"Non sono comandi (serve una persona): {'; '.join(NON_COMANDI)}")


def _esempio(c) -> str:
    parti = []
    for k, v in c.esempio.items():
        if isinstance(v, (list, dict)):
            parti.append(f"{k}='{json.dumps(v, ensure_ascii=False)}'")
        elif isinstance(v, bool):
            parti.append(f"{k}={'true' if v else 'false'}")
        elif isinstance(v, str) and (" " in v or not v):
            parti.append(f'{k}="{v}"')
        else:
            parti.append(f"{k}={v}")
    return " ".join([PROGRAMMA, "exec", c.id] + parti)


def v_describe(opz, pos):
    if len(pos) != 1:
        raise _e8("«describe» vuole un comando")
    c = REGISTRO.get(pos[0])
    if c is None:
        raise Errore(f"{pos[0]}: comando sconosciuto; vedi «commands»")
    if opz.get("--json"):
        _stampa_json(c.descrizione())
        return
    print(f"{c.id}: {c.sommario}")
    if c.irreversibile:
        print("non si può annullare")
    for nome, spec in c.parametri.items():
        tipo = ", ".join(spec["valori"]) if spec.get("valori") else spec["tipo"]
        print(f"  {nome}{'*' if spec.get('obbligatorio') else ''}  {tipo}  {spec.get('aiuto', '')}".rstrip())
    if c.note:
        print(c.note)
    print(f"esempio: {_esempio(c)}")


def _esegui_uno(ctx, cid, params, term, opz, riga=None):
    try:
        res = esegui(ctx, cid, params, term)
    except ErroreComando as exc:
        raise Errore(str(exc), riga, exc.parametro) from None
    return res


def _mostra_lettura(cid, res, opz):
    campi = [c.strip() for c in opz["--campi"].split(",") if c.strip()] if "--campi" in opz else None
    limite = LIMITE if _intero(opz, "--limite") is None else _intero(opz, "--limite")
    dati = _campi(res["dati"], campi, cid)
    nota = None
    if isinstance(dati, list):
        dati, nota = _taglia(dati, limite)
    if opz.get("--json"):
        testo = _testo(res)
        if isinstance(res["testo"], list):
            righe, _ = _taglia(res["testo"], limite)
            testo = "\n".join(righe)
        _stampa_json({"id": cid, "ok": True, "ids": res["ids"], "dati": dati, "testo": testo})
        if nota:
            print(nota, file=sys.stderr)
        return
    if campi:
        righe = [_riga_campi(v) for v in (dati if isinstance(dati, list) else [dati])]
    elif isinstance(res["testo"], list):
        righe, _ = _taglia(res["testo"], limite)
    else:
        righe = [res["testo"]]
    if righe:
        print("\n".join(righe))
    if nota:
        print(nota)


def v_exec(opz, pos):
    if not pos:
        raise _e8("«exec» vuole un comando")
    cid, coppie = pos[0], pos[1:]
    params, term = _parametri(opz, coppie)
    c = REGISTRO.get(cid)
    if c is None:
        raise Errore(f"{cid}: comando sconosciuto; vedi «commands»")
    if not c.lettura and ("--campi" in opz or "--limite" in opz):
        raise _e8("--campi e --limite valgono solo per le letture, inspect ed eventi")
    if "--dopo" in opz:
        raise _e8("--dopo vale solo per «eventi»")
    ctx = _carica(opz)
    res = _esegui_uno(ctx, cid, params, term, opz)
    if c.lettura:
        _mostra_lettura(cid, res, opz)
        return
    if not opz.get("--dry-run"):
        commit(ctx)
    if opz.get("--json"):
        _stampa_json({"id": cid, "ok": True, "ids": res["ids"], "dati": res["dati"], "testo": _testo(res)})
    else:
        print(_testo(res))


def _righe_script(sorgente: str) -> list[tuple[int, dict]]:
    if sorgente == "-":
        testo = sys.stdin.read()
    else:
        try:
            testo = Path(sorgente).read_text(encoding="utf-8")
        except OSError as exc:
            raise _e8(f"file non leggibile: {exc}") from None
    testo = testo.lstrip("﻿")
    passi = []
    for n, riga in enumerate(testo.splitlines(), 1):
        s = riga.strip()
        if not s or s.startswith("#") or s.startswith("//"):
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError as exc:
            raise Errore(f"riga {n}: {PROGRAMMA}: riga non JSON ({exc.msg}); {USO}", n) from None
        if not isinstance(obj, dict) or "id" not in obj:
            raise Errore(f"riga {n}: {PROGRAMMA}: ogni riga e' {{\"id\": ..., \"params\": {{...}}}}; {USO}", n)
        altre = [k for k in obj if k not in ("id", "params")]
        if altre:
            raise Errore(f"riga {n}: {PROGRAMMA}: chiave sconosciuta «{altre[0]}»; {USO}", n)
        params = obj.get("params", {})
        if not isinstance(params, dict):
            raise Errore(f"riga {n}: {PROGRAMMA}: «params» deve essere un oggetto; {USO}", n)
        passi.append((n, {"id": str(obj["id"]), "params": params}))
    return passi


def v_run(opz, pos):
    if len(pos) != 1:
        raise _e8("«run» vuole un file di comandi (o - per leggere da stdin)")
    if "--campi" in opz or "--limite" in opz:
        raise _e8("--campi e --limite valgono solo per le letture, inspect ed eventi")
    if "--dopo" in opz:
        raise _e8("--dopo vale solo per «eventi»")
    passi = _righe_script(pos[0])
    ctx = _carica(opz)
    risultati = []
    for n, passo in passi:
        try:
            res = esegui(ctx, passo["id"], passo["params"], False)
        except ErroreComando as exc:
            raise Errore(f"riga {n}: {exc}", n, exc.parametro) from None
        risultati.append((passo["id"], res))
    if not opz.get("--dry-run"):
        commit(ctx)
    if opz.get("--json"):
        _stampa_json([{"id": cid, "ok": True, "ids": r["ids"], "dati": r["dati"], "testo": _testo(r)}
                      for cid, r in risultati])
        return
    for cid, r in risultati:
        prima = _testo(r).split("\n", 1)[0]
        print(f"ok {cid}: {prima}")


def _naviga(ctx: Contesto, percorso: str):
    valore = ctx.radice()
    if not percorso or percorso == ".":
        return valore
    fatto = []
    for pezzo in percorso.split("."):
        fatto.append(pezzo)
        if isinstance(valore, dict):
            if pezzo not in valore:
                raise Errore(f"inspect: {percorso}: niente «{pezzo}» qui; c'è: {', '.join(map(str, valore)) or 'niente'}")
            valore = valore[pezzo]
        elif isinstance(valore, list):
            if pezzo.isdigit():
                i = int(pezzo)
                if i >= len(valore):
                    c_e = f"posizioni da 0 a {len(valore) - 1}" if valore else "niente"
                    raise Errore(f"inspect: {percorso}: niente «{pezzo}» qui; c'è: {c_e}")
                valore = valore[i]
            elif valore and all(isinstance(v, dict) and "id" in v for v in valore):
                valore = _trova(valore, pezzo, percorso)
            else:
                trovati = [v for v in valore if isinstance(v, str) and v.lower() == pezzo.lower()]
                if not trovati:
                    c_e = f"posizioni da 0 a {len(valore) - 1}" if valore else "niente"
                    raise Errore(f"inspect: {percorso}: niente «{pezzo}» qui; c'è: {c_e}")
                valore = trovati[0]
        else:
            raise Errore(f"inspect: {percorso}: niente «{pezzo}» qui; c'è: un valore semplice")
    return valore


def _trova(cose: list[dict], pezzo: str, percorso: str):
    ids = [c for c in cose if str(c["id"]) == pezzo]
    if not ids:
        ids = [c for c in cose if str(c.get("nome", "")).lower() == pezzo.lower()]
    if not ids and len(pezzo) >= 4:
        ids = [c for c in cose if str(c["id"]).startswith(pezzo)]
    if len(ids) == 1:
        return ids[0]
    if len(ids) > 1:
        elenco = ", ".join(f'{str(c["id"])[:8]} "{c.get("nome", "")}"' for c in ids[:20])
        raise Errore(f'inspect: {percorso}: dato "{pezzo}", corrisponde a {len(ids)}: {elenco}; usa l\'id')
    elenco = ", ".join(f'{str(c["id"])[:8]}' for c in cose[:20])
    raise Errore(f"inspect: {percorso}: niente «{pezzo}» qui; c'è: {elenco}")


def v_inspect(opz, pos):
    if len(pos) > 1:
        raise _e8("«inspect» vuole un solo percorso")
    if "--dopo" in opz:
        raise _e8("--dopo vale solo per «eventi»")
    ctx = _carica(opz)
    valore = _naviga(ctx, pos[0] if pos else "")
    limite = 0 if opz.get("--full") else (LIMITE if _intero(opz, "--limite") is None else _intero(opz, "--limite"))
    nota = None
    if isinstance(valore, list):
        if "--campi" in opz:
            valore = _campi(valore, [c.strip() for c in opz["--campi"].split(",") if c.strip()], "inspect")
        valore, nota = _taglia(valore, limite)
    elif "--campi" in opz:
        raise _e8("--campi vale solo per le liste")
    _stampa_json(valore)
    if nota:
        print(nota, file=sys.stderr)


def v_stato(opz, pos):
    if pos:
        raise _e8(f"«stato» non vuole argomenti, dato {pos[0]}")
    if any(k in opz for k in ("--campi", "--limite", "--dopo")):
        raise _e8("--campi, --limite e --dopo non valgono per «stato»")
    ctx = _carica(opz)
    if opz.get("--json"):
        _stampa_json(riassunto(ctx))
    else:
        print("\n".join(righe_stato(ctx)))


def v_eventi(opz, pos):
    if pos:
        raise _e8(f"«eventi» non vuole argomenti, dato {pos[0]}")
    eventi = leggi_eventi(_cartella_dati(opz))
    limite = LIMITE if _intero(opz, "--limite") is None else _intero(opz, "--limite")
    dopo = _intero(opz, "--dopo")
    if dopo is not None:
        eventi = [e for e in eventi if int(e.get("n", 0)) > dopo]
        eventi, nota = _taglia(eventi, limite)
    else:
        eventi, nota = _taglia(eventi, limite, dall_ultimo=True)
    if "--campi" in opz:
        eventi = _campi(eventi, [c.strip() for c in opz["--campi"].split(",") if c.strip()], "eventi")
    if opz.get("--json"):
        _stampa_json(eventi)
        if nota:
            print(nota, file=sys.stderr)
        return
    for e in eventi:
        if "--campi" in opz:
            print(" ".join(f"{k}={json.dumps(v, ensure_ascii=False)}" for k, v in e.items()))
        else:
            print(f"{e.get('n')}  {e.get('quando')}  {e.get('comando')}  {e.get('testo')}")
    if nota:
        print(nota)


VERBI_FN = {"commands": v_commands, "describe": v_describe, "exec": v_exec, "run": v_run,
            "inspect": v_inspect, "stato": v_stato, "eventi": v_eventi}


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    js = "--json" in argv
    try:
        opz, pos = _analizza(argv)
        if not pos:
            raise _e8("manca il verbo")
        verbo = pos[0]
        if verbo in VERBI_FN:
            VERBI_FN[verbo](opz, pos[1:])
        elif "." in verbo:
            v_exec(opz, pos)  # exec si puo' omettere
        else:
            raise _e8(f"verbo sconosciuto «{verbo}»")
        return 0
    except ErroreUso as exc:
        _errore(str(exc), None, None, js)
    except Errore as exc:
        _errore(str(exc), exc.riga, exc.parametro, js)
    except ErroreComando as exc:
        _errore(str(exc), None, exc.parametro, js)
    return 1


def _errore(msg: str, riga, parametro, js: bool) -> None:
    if js:
        print(json.dumps({"ok": False, "errore": msg, "riga": riga, "parametro": parametro},
                         ensure_ascii=False), file=sys.stderr)
    else:
        print(msg, file=sys.stderr)


if __name__ == "__main__":
    raise SystemExit(main())
