"""Il cruscotto dei progetti: un solo file HTML, senza librerie ne' indirizzi esterni.

Filtri (ricerca, famiglia, solo con gravi, con novita' da ieri, con errori), ordinamento cliccando le colonne,
cosa e' cambiato da ieri, famiglie con il punteggio d'insieme, l'andamento di tutti i progetti in un grafico e
quello di ogni progetto nel suo dettaglio. I grafici sono SVG scritti da TCV; i nomi dei progetti entrano nella
pagina solo con escape (e nei suggerimenti con textContent).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any
from html import escape
from pathlib import Path

from tcv import __version__, progetti
from tcv.lingua import N_, inglese, tr
from tcv.voto import ROSSO, VERDE, non_valutabile, numero, per_colore, valore

# colori: prima e seconda serie della tavolozza validata (blu, arancio), grigio per i progetti non scelti
BLU, BLU_SCURO = "#257de0", "#338ced"
ARANCIO, ARANCIO_SCURO = "#f47230", "#e76624"
STATO = {"buono": "#0aac23", "attenzione": "#fbb315", "grave": "#dc3c3d"}
W, H, SX, DX, SU, GIU = 760, 230, 34, 70, 10, 26


def _stato(r: dict) -> tuple[str, str]:
    """Colore e parola del voto di sicurezza di un progetto o di una famiglia."""
    v = per_colore(r)
    if v is None:
        return "", "" if non_valutabile(r) else tr("non verificato")  # «non valutabile» sta gia' al posto del numero
    if v >= VERDE:
        return STATO["buono"], tr("buono")
    if v >= ROSSO:
        return STATO["attenzione"], tr("da guardare")
    return STATO["grave"], tr("a rischio")


def _scritto(v) -> str:
    """Il voto di una verifica passata: «non valutabile» dove non c'era."""
    return tr("non valutabile") if v is None else str(v)


def _num(v) -> int | float:
    """Un numero per ordinare la tabella: -1 dove non c'e'."""
    return v if isinstance(v, (int, float)) else -1


def _attr(v) -> str:
    """Un valore dentro un attributo HTML (JSON compatto con escape)."""
    return escape(json.dumps(v, ensure_ascii=False, separators=(",", ":")), quote=True)


def _quando(iso) -> datetime | None:
    try:
        d = datetime.fromisoformat(str(iso))
    except (TypeError, ValueError):
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _giorno(d: datetime) -> str:
    return d.astimezone().strftime("%d/%m")


Storia = list[tuple[datetime, int | float | None, int | float | None]]


def storia(p: dict, limite: int = 120) -> Storia:
    """(quando, sicurezza, difetti) delle verifiche di un progetto, dalla piu' vecchia; la sicurezza e' None dove non
    era valutabile (nel grafico non c'e' il punto)."""
    from tcv.history import load
    out = []
    for e in load(progetti.dati(p))[-limite:]:
        d = _quando(e.get("date"))
        if d and (valore(e) is not None or non_valutabile(e)):
            out.append((d, valore(e), e.get("quality") if isinstance(e.get("quality"), (int, float)) else None))
    return out


class _Scala:
    def __init__(self, t0: float, t1: float):
        self.t0, self.t1 = t0, t1

    def x(self, t: float) -> float:
        larg = W - SX - DX
        return SX + (larg * (t - self.t0) / (self.t1 - self.t0) if self.t1 > self.t0 else larg / 2)

    @staticmethod
    def y(v: float) -> float:
        return SU + (H - SU - GIU) * (1 - v / 100)


def _assi(scala: _Scala, tempi: list[float]) -> str:
    parti = []
    for v in (0, 50, 100):
        y = scala.y(v)
        parti.append(f"<line x1='{SX}' x2='{W - DX}' y1='{y:.1f}' y2='{y:.1f}' class='griglia'/>"
                     f"<text x='{SX - 6}' y='{y + 4:.1f}' class='asse' text-anchor='end'>{v}</text>")
    parti += [f"<text x='{x:.1f}' y='{H - 8}' class='asse' text-anchor='middle'>{escape(t)}</text>"
              for x, t in tacche(scala, tempi)]
    return "".join(parti)


def tacche(scala: _Scala, tempi: list[float], distanza: float = 48) -> list[tuple[float, str]]:
    """Le etichette dell'asse del tempo: un giorno per etichetta (l'ora, se e' tutto in un giorno), mai due
    piu' vicine di `distanza` punti; l'ultima c'e' sempre."""
    if not tempi:
        return []
    date = [datetime.fromtimestamp(t, timezone.utc).astimezone() for t in tempi]
    un_giorno = len({d.date() for d in date}) == 1
    candidati: list[tuple[float, str]] = []
    for t, d in zip(tempi, date, strict=True):
        testo = d.strftime("%H:%M") if un_giorno else d.strftime("%d/%m")
        if not candidati or candidati[-1][1] != testo:
            candidati.append((scala.x(t), testo))
    scelti: list[tuple[float, str]] = []
    for x, testo in candidati:
        if not scelti or x - scelti[-1][0] >= distanza:
            scelti.append((x, testo))
    ultima = candidati[-1]
    if scelti[-1] != ultima:
        while scelti and ultima[0] - scelti[-1][0] < distanza:
            scelti.pop()
        scelti.append(ultima)
    return scelti


def _svg(corpo: str, punti: list[dict], titolo: str) -> str:
    return (f"<div class='grafico'><svg viewBox='0 0 {W} {H}' role='img' aria-label='{escape(titolo, quote=True)}' "
            f"data-punti='{_attr(punti)}'>{corpo}<line class='mirino' x1='0' x2='0' y1='{SU}' y2='{H - GIU}'/>"
            f"<rect class='presa' x='{SX}' y='0' width='{W - SX - DX}' height='{H}'/></svg>"
            "<div class='suggerimento' hidden></div></div>")


def _polilinea(punti: list[tuple[float, float]], classe: str, extra: str = "") -> str:
    pts = " ".join(f"{x:.1f},{y:.1f}" for x, y in punti)
    return f"<polyline class='{classe}' points='{pts}' {extra}/>"


def _tratti(scala: _Scala, tempi: list[float], valori: list) -> list[list[tuple[float, float]]]:
    """I punti del grafico in tratti continui: dove il valore non c'e' la linea si interrompe."""
    tratti: list[list[tuple[float, float]]] = [[]]
    for t, v in zip(tempi, valori, strict=True):
        if v is None:
            tratti.append([])
        else:
            tratti[-1].append((scala.x(t), scala.y(v)))
    return [x for x in tratti if x]


def _linea(tratti: list[list[tuple[float, float]]], classe: str) -> str:
    """Una linea per tratto; un punto solo tra due vuoti e' un pallino, se no non si vedrebbe."""
    return "".join(_polilinea(x, f"serie {classe}") if len(x) > 1 else
                   f"<circle class='punto {classe}' cx='{x[0][0]:.1f}' cy='{x[0][1]:.1f}' r='3'/>" for x in tratti)


def _righe_punto(v, q) -> list[list[str]]:
    """Cosa dice una verifica al passaggio del mouse: i suoi due voti."""
    return [[tr("non valutabile") if v is None else str(v), tr("sicurezza"), "s1"],
            *([[str(q), tr("probabili difetti"), "s2"]] if q is not None else [])]


def grafico_progetto(s: Storia) -> str:
    """Sicurezza e probabili difetti di un progetto nel tempo."""
    if len(s) < 2:
        return ""
    tempi = [d.timestamp() for d, _, _ in s]
    scala = _Scala(tempi[0], tempi[-1])
    sic = _tratti(scala, tempi, [v for _, v, _ in s])
    dif_vals = [(t, q) for t, (_, _, q) in zip(tempi, s, strict=True) if q is not None]
    dif = [(scala.x(t), scala.y(q)) for t, q in dif_vals]
    corpo = _assi(scala, tempi) + _linea(sic, "s1") + (_polilinea(dif, "serie s2") if len(dif) > 1 else "")
    ultimo = sic[-1][-1] if s[-1][1] is not None else None  # l'etichetta solo se l'ultima verifica ha un voto
    if ultimo:
        corpo += (f"<text x='{ultimo[0] + 6:.1f}' y='{ultimo[1] + 4:.1f}' class='etichetta'>{tr('sicurezza')} "
                  f"{s[-1][1]}</text>")
    if dif and s[-1][2] is not None:
        dy = 12 if ultimo and abs(dif[-1][1] - ultimo[1]) < 12 else 0
        corpo += (f"<text x='{dif[-1][0] + 6:.1f}' y='{dif[-1][1] + 4 + dy:.1f}' class='etichetta'>{tr('difetti')} "
                  f"{s[-1][2]}</text>")
    punti = [{"x": round(scala.x(t), 1), "t": d.astimezone().strftime("%d/%m %H:%M"),
              "r": _righe_punto(v, q)}
             for t, (d, v, q) in zip(tempi, s, strict=True)]
    legenda = tr("<div class='legenda'><span><i class='k s1'></i>sicurezza</span>"
                 "<span><i class='k s2'></i>probabili difetti</span></div>")
    return legenda + _svg(corpo, punti, tr("andamento del progetto"))


def grafico_tutti(elenco: list[dict], storie: dict[str, list]) -> tuple[str, str]:
    """L'andamento della sicurezza di tutti i progetti: una linea grigia per progetto, la media in blu (giorno per
    giorno, con l'ultimo valore noto di ogni progetto). Restituisce (grafico, tabella)."""
    nomi = {p["id"]: p["nome"] for p in elenco}
    giorni: dict[str, dict[str, float | None]] = {}
    for pid, s in storie.items():
        for d, v, _ in s:
            giorni.setdefault(d.astimezone().date().isoformat(), {})[pid] = v  # l'ultima del giorno vince
    if len(giorni) < 2:
        return "", ""
    ordinati = sorted(giorni)
    tempi = [datetime.fromisoformat(g).replace(hour=12, tzinfo=timezone.utc).timestamp() for g in ordinati]
    scala = _Scala(tempi[0], tempi[-1])
    ultimo: dict[str, float] = {}
    medie: list[tuple[float, float]] = []
    punti: list[dict[str, Any]] = []
    for g, t in zip(ordinati, tempi, strict=True):
        ultimo.update({pid: v for pid, v in giorni[g].items() if v is not None})
        for pid in (pid for pid, v in giorni[g].items() if v is None):  # non valutabile: fuori dalla media
            ultimo.pop(pid, None)
        if not ultimo:
            continue
        media = round(sum(ultimo.values()) / len(ultimo))
        medie.append((scala.x(t), scala.y(media)))
        righe = [[str(media), tr("media di {n} progetti", n=len(ultimo)), "s1"]]
        righe += [[str(v), nomi.get(pid, pid), "s0"] for pid, v in sorted(ultimo.items(), key=lambda kv: kv[1])]
        punti.append({"x": round(scala.x(t), 1), "t": datetime.fromisoformat(g).strftime("%d/%m/%Y"), "r": righe[:16]})
    corpo = _assi(scala, tempi)
    for pid, s in storie.items():
        pts = []
        visti = {d.astimezone().date().isoformat(): v for d, v, _ in s if v is not None}
        for g, v in sorted(visti.items()):
            t = datetime.fromisoformat(g).replace(hour=12, tzinfo=timezone.utc).timestamp()
            pts.append((scala.x(t), scala.y(v)))
        if len(pts) >= 2:
            corpo += _polilinea(pts, "serie s0 linea", f"data-pid='{escape(pid, quote=True)}'")
        elif pts:
            corpo += (f"<circle class='punto s0 linea' data-pid='{escape(pid, quote=True)}' cx='{pts[0][0]:.1f}' "
                      f"cy='{pts[0][1]:.1f}' r='3'/>")
    if not medie:
        return "", ""
    corpo += _polilinea(medie, "serie s1 media")
    corpo += (f"<text x='{medie[-1][0] + 6:.1f}' y='{medie[-1][1] + 4:.1f}' class='etichetta'>{'average' if inglese() else 'media'} "
              f"{punti[-1]['r'][0][0]}</text>")
    legenda = tr("<div class='legenda'><span><i class='k s1'></i>media di tutti i progetti</span>"
                 "<span><i class='k s0'></i>un progetto</span><span><i class='k s2'></i>i progetti scelti con i filtri"
                 "</span></div>")
    righe_tab = "".join(
        f"<tr><td>{escape(nomi.get(pid, pid))}</td><td>{_scritto(s[0][1])}</td><td>{_scritto(s[-1][1])}</td><td>{len(s)}</td>"
        f"<td>{_giorno(s[0][0])} &ndash; {_giorno(s[-1][0])}</td></tr>"
        for pid, s in sorted(storie.items(), key=lambda kv: nomi.get(kv[0], kv[0]).lower()) if s)
    tabella = (tr("<details><summary>tabella dei valori</summary><table><tr><th>Progetto</th><th>Prima verifica</th>"
                  "<th>Ultima</th><th>Verifiche</th><th>Periodo</th></tr>") + f"{righe_tab}</table></details>")
    return legenda + _svg(corpo, punti, tr("andamento della sicurezza di tutti i progetti")), tabella


def _differenza(nome: str, coppia: list, forte: bool = False) -> list[str]:
    a, b = coppia
    if a is None or b is None or a == b:
        return []
    return [f"{nome} {a} &rarr; " + (f"<b>{b}</b>" if forte else f"{b}")]


def _differenza_voto(x: dict) -> list[str]:
    """Il voto di sicurezza prima e dopo, anche quando e' diventato (o non e' piu') parziale o non valutabile."""
    prima, dopo = (numero({"sicurezza": v, "security_state": s})
                   for v, s in zip(x["sicurezza"], x.get("security_state") or (None, None), strict=True))
    return [] if "-" in (prima, dopo) or prima == dopo else [f"{tr('sicurezza')} {prima} &rarr; <b>{dopo}</b>"]


def _voce_cambio(x: dict) -> str:
    """Un progetto in «cosa e' cambiato da ieri»: punteggi, nuovi (i primi cinque con dove sono) e risolti."""
    parti = [tr("aggiunto all'elenco")] if x["nuovo_progetto"] else []
    parti += _differenza_voto(x) + _differenza(tr("difetti"), x["difetti"])
    tornati = x.get("tornati") or []
    gravi = [y for y in x["nuovi"] + tornati if y["gravita"] in ("critical", "high")]
    if tornati:
        parti.append(tr("<b>{n} tornati</b>", n=len(tornati)))
    if x["nuovi"]:
        parti.append(tr("<b>{n} nuovi</b>", n=len(x['nuovi'])))
    if gravi:
        parti[-1] += tr(" ({n} gravi)", n=len(gravi))
    if x["risolti"]:
        parti.append(tr("{n} risolti", n=len(x['risolti'])))
    dettagli = "".join(
        f"<li><span class='sev-{escape(str(y['gravita']))}'>{escape(str(y['gravita']))}</span> "
        + (tr("<b>tornato</b> ") if y.get("novita") == "tornato" else "")
        + f"<code>{escape(str(y['file'] or '-'))}{':' + str(y['riga']) if y.get('riga') else ''}</code> "
        f"{escape(str(y['messaggio']))} <small>({escape(str(y['strumento']))} {escape(str(y['regola']))})</small></li>"
        for y in (tornati + x["nuovi"])[:5])
    return (f"<li data-pid='{escape(x['id'], quote=True)}'><b>{escape(str(x['nome']))}</b>: "
            f"{', '.join(parti) or tr('cambiato')}" + (f"<ul>{dettagli}</ul>" if dettagli else "") + "</li>")


def _da_ieri(c: dict) -> str:
    if c["senza_confronto"]:
        return tr("<p class='muted'>Ancora nessun confronto: lo stato si salva a ogni verifica, da domani qui c'e' "
                  "cosa e' cambiato.</p>")
    da = str(c.get("giorno") or "")
    if not c["progetti"] and not c["tolti"]:
        return tr("<p>Niente di nuovo rispetto al {giorno}.</p>", giorno=escape(da))
    voci = [_voce_cambio(x) for x in c["progetti"]]
    tolti = (tr("<p class='muted'>Tolti dall'elenco: {tolti}</p>", tolti=escape(', '.join(str(t) for t in c['tolti'])))
             if c["tolti"] else "")
    return tr("<p class='muted'>Rispetto al {giorno}.</p>", giorno=escape(da)) + f"<ul class='cambi'>{''.join(voci)}</ul>{tolti}"


def _famiglie(elenco: list[dict], righe: dict[str, dict], fam: dict[str, str | None]) -> str:
    gruppi: dict[str, list[dict]] = {}
    for p in elenco:
        if fam.get(p["id"]):
            gruppi.setdefault(str(fam[p["id"]]), []).append({"nome": p["nome"], **(righe.get(p["id"]) or {})})
    if not gruppi:
        return ""
    corpo = []
    for nome, membri in sorted(gruppi.items(), key=lambda kv: kv[0].lower()):
        i = progetti.insieme(membri)
        colore, parola = _stato(i)
        pallino = f"<i class='pallino' style='background:{colore}'></i>" if colore else ""
        corpo.append(
            f"<tr data-fam='{escape(nome.lower(), quote=True)}'><td><b>{escape(nome)}</b><br><small>"
            f"{escape(', '.join(sorted(m['nome'] for m in membri)))}</small></td>"
            f"<td>{pallino}<b>{numero(i)}</b> <small>{parola}</small></td>"
            f"<td>{progetti.voto_peggiore(i)} <small>{escape(str(i['peggiore_nome'] or ''))}"
            f"</small></td><td>{'-' if i['difetti'] is None else i['difetti']}</td><td>{i['gravi']}</td>"
            f"<td>{i['nuovi']}</td><td>{i['verificati']}/{i['progetti']}</td></tr>")
    return (tr("<h2>Famiglie</h2><p class='muted'>Progetti dello stesso gruppo (dal nome, o impostata con "
               "<code>tcv progetti cambia &lt;progetto&gt; --famiglia NOME</code>). Sicurezza d'insieme: la media dei "
               "progetti verificati; accanto il piu' debole, che e' quello da guardare.</p>")
            + "<div class='scorre'><table class='ordina'><thead>"
            + tr("<tr><th>Famiglia</th><th>Sicurezza d'insieme</th><th>Peggiore</th>"
                 "<th>Difetti (media)</th><th>Gravi</th><th>Nuovi</th><th>Verificati</th></tr>")
            + f"</thead><tbody>{''.join(corpo)}</tbody></table></div>")


def _dati_filtro(p: dict, r: dict, famiglia: str, novita: bool) -> str:
    """Gli attributi che i filtri della pagina leggono."""
    return (f"data-pid='{escape(p['id'], quote=True)}' data-nome='{escape(p['nome'].lower(), quote=True)}' "
            f"data-fam='{escape(famiglia.lower(), quote=True)}' data-gravi='{r.get('gravi') or 0}' "
            f"data-novita='{1 if novita else 0}' data-errore='{1 if r.get('errore') else 0}'")


def _report_e_guida(r: dict) -> tuple[str, str]:
    report = r.get("report")
    link = f"<a href='{escape(Path(report).as_uri())}'>report</a>" if report and Path(report).is_file() else "-"
    guida = "-" if r.get("guida") is None else ("ok" if r["guida"] == 0 else tr("{n} problemi", n=r['guida']))
    return link, guida


def _riga_progetto(p: dict, r: dict, famiglia: str, n: dict | None) -> str:
    """Una riga della tabella dei progetti; data-v e' il valore con cui si ordina la colonna."""
    link, guida = _report_e_guida(r)
    colore, parola = _stato(r)
    pallino = f"<i class='pallino' style='background:{colore}' title='{parola}'></i>" if colore else ""
    nuovi_ieri = len(n["nuovi"]) if n else 0
    verificato = r.get("verificato") or ""
    fam = ("<br><small class='fam'>" + tr("famiglia {nome}", nome=escape(famiglia)) + "</small>") if famiglia else ""
    errore = f"<td class='err'>{escape(r['errore'])}</td>" if r.get("errore") else "<td></td>"
    return (f"<tr {_dati_filtro(p, r, famiglia, n is not None)}>"
            f"<td data-v='{escape(p['nome'].lower(), quote=True)}'><b>{escape(p['nome'])}</b><br>"
            f"<small>{escape(p['sorgente'])}</small>{fam}</td>"
            f"<td data-v='{escape(verificato, quote=True)}'>{escape((verificato or tr('mai'))[:16].replace('T', ' '))}</td>"
            f"<td data-v='{_num(valore(r))}'>{pallino}<b>{numero(r)}</b></td>"
            f"<td data-v='{_num(r.get('difetti'))}'>{r.get('difetti', '-')}</td>"
            f"<td data-v='{r.get('gravi') or 0}'>{r.get('gravi', '-')}</td>"
            f"<td data-v='{r.get('attivi') or 0}'>{r.get('attivi', '-')}</td>"
            f"<td data-v='{_num(r.get('nuovi'))}'>{'-' if r.get('nuovi') is None else r['nuovi']}</td>"
            f"<td data-v='{nuovi_ieri}'>{nuovi_ieri if n else '-'}</td>"
            f"<td data-v='{r.get('da_rivedere') or 0}'>{r.get('da_rivedere', '-')}</td>"
            f"<td>{guida}</td><td>{escape(progetti.copertura(r))}</td><td>{link}</td>{errore}</tr>")


def _scheda(p: dict, r: dict, famiglia: str, novita: bool, aperta: bool, grafico: str) -> str:
    return (f"<div class='progetto' {_dati_filtro(p, r, famiglia, novita)}>"
            + progetti._dettaglio(p, r, aperta, grafico) + "</div>")


def _carte(righe: dict[str, dict], cambi: dict) -> str:
    """I numeri in cima: sicurezza media, gravi attivi, nuovi da ieri, progetti con novita' e, se ce ne sono, i
    problemi di sicurezza fuori SLA."""
    verificati = [v for r in righe.values() if (v := valore(r)) is not None]
    media = round(sum(verificati) / len(verificati)) if verificati else "-"
    gravi = sum(int(r.get("gravi") or 0) for r in righe.values())
    nuovi_ieri = "-" if cambi["senza_confronto"] else sum(len(x["nuovi"]) for x in cambi["progetti"])
    carte: tuple = ((N_("Sicurezza media"), media), (N_("Problemi gravi attivi"), gravi), (N_("Nuovi da ieri"), nuovi_ieri),
                    (N_("Progetti con novit&agrave;"), len(cambi["progetti"])))
    fuori = sum(int(r.get("fuori_sla") or 0) for r in righe.values())
    if fuori:  # solo quando c'e' qualcosa: con gli SLA spenti o rispettati la carta non serve
        carte += ((N_("Fuori SLA"), fuori),)
    return "\n".join(f' <div class="carta"><span>{tr(nome)}</span><b>{valore}</b></div>' for nome, valore in carte)


def _da_installare(righe: dict[str, dict]) -> str:
    """Gli strumenti che mancano ai progetti e che tcv setup installa da solo: una riga con il comando, solo se
    ce ne sono (senza, un punteggio alto vale meno: lychee mancante = documenti non controllati)."""
    from tcv.setup import installabili_dei_progetti
    nomi = installabili_dei_progetti(righe.values())
    if not nomi:
        return ""
    return ("<p>" + tr("Mancano strumenti che servono ai progetti: {nomi}. Li installa, dicendo quanto pesano e "
                       "chiedendo una volta sola:", nomi=escape(", ".join(nomi)))
            + " <code>tcv setup --progetti</code></p>")


def _js(testo: str) -> str:
    """Un testo come stringa JavaScript tra apici singoli (per lo script della pagina)."""
    return "'" + testo.replace("\\", "\\\\").replace("'", "\\'") + "'"


def _testi_pagina() -> dict[str, str]:
    """I testi fissi della pagina, nella lingua in uso."""
    return {
        "titolo": tr("cruscotto dei progetti"),
        "h1": tr("Cruscotto dei progetti"),
        "progetti": tr("{n} progetti &middot; aggiornato {adesso} UTC"),
        "cerca": tr("cerca un progetto"),
        "famiglia": tr("famiglia"),
        "tutte": tr("tutte"),
        "gravi": tr("solo con problemi gravi"),
        "novita": tr("solo con novit&agrave; da ieri"),
        "errori": tr("solo con verifiche non riuscite"),
        "cambiato": tr("Cosa &egrave; cambiato da ieri"),
        "h_progetti": tr("Progetti"),
        "spiega_progetti": tr(
            "<p class=\"muted\">Prima i progetti con il punteggio di sicurezza piu' basso; un clic su una colonna ordina.\n"
            "<i>Gravi</i>: problemi critical o high che contano nei numeri. <i>Nuovi</i>: rispetto alla verifica precedente;\n"
            "<i>da ieri</i>: problemi di sicurezza comparsi dall'ultimo stato di un giorno prima.\n"
            "<i>Guida</i>: controllo del sistema dei comandi. <i>Copertura</i>: un punteggio alto vale solo se gli strumenti\n"
            "adatti a quei linguaggi sono stati eseguiti; &laquo;mancano&raquo; = strumenti utili non installati (tcv setup).</p>"),
        "intestazioni": tr(
            "<tr><th>Progetto</th><th>Ultima verifica (UTC)</th><th>Sicurezza</th>\n"
            "<th>Difetti</th><th>Gravi</th><th>Attivi</th><th>Nuovi</th><th>Da ieri</th><th>Da rivedere</th><th>Guida</th>\n"
            "<th>Copertura</th><th>Report</th><th></th></tr>"),
        "uno_per_uno": tr("Progetto per progetto"),
        "spiega_uno": tr(
            "<p class=\"muted\">Cosa e' cambiato dall'ultima verifica, l'andamento, i problemi da guardare per primi (quelli che\n"
            "contano nel punteggio, in ordine di priorita') e i comandi per sistemarli. Aperti i tre piu' a rischio.</p>"),
        "js_di": _js(tr(" di ")),
        "js_progetti": _js(tr(" progetti")),
    }


def pagina(elenco: list[dict], righe: dict[str, dict]) -> str:
    from tcv import automazione
    fam = progetti.famiglie(elenco)
    ordinati = sorted(elenco, key=lambda p: (*progetti.ordine(righe.get(p["id"], {})), p["nome"].lower()))
    storie = {p["id"]: storia(p) for p in elenco}
    cambi = automazione.cambi_da_ieri(elenco, righe)
    novita = {x["id"]: x for x in cambi["progetti"]}
    corpo = [_riga_progetto(p, righe.get(p["id"], {}), fam.get(p["id"]) or "", novita.get(p["id"]))
             for p in ordinati]
    dettagli = "".join(_scheda(p, righe.get(p["id"], {}), fam.get(p["id"]) or "", p["id"] in novita, i < 3,
                               grafico_progetto(storie[p["id"]])) for i, p in enumerate(ordinati))
    grafico, tabella = grafico_tutti(elenco, storie)
    andamento = (tr('<h2>Andamento di tutti i progetti</h2><p class="muted">Il punteggio di sicurezza di ogni progetto a '
                    "ogni verifica (una linea per progetto) e la media di tutti, giorno per giorno. Passare sopra il "
                    "grafico per i valori; i filtri qui sopra colorano i progetti scelti.</p>") + grafico + tabella
                 if grafico else "")
    adesso = datetime.now(timezone.utc).isoformat(timespec="minutes").replace("T", " ")
    opzioni_fam = "".join(f"<option value='{escape(f.lower(), quote=True)}'>{escape(f)}</option>"
                          for f in sorted({f for f in fam.values() if f}, key=str.lower))
    vuoto = ("<tr><td colspan='13'>" + tr("Nessun progetto: tcv progetti aggiungi &lt;cartella o "
                                          "github:proprietario/nome&gt;") + "</td></tr>")
    T = _testi_pagina()
    return f"""<!DOCTYPE html>
<html lang="{'en' if inglese() else 'it'}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:">
<title>THE CODE VERIFIER - {T['titolo']}</title>
<style>
:root{{color-scheme:light;--pagina:#f9f9f9;--superficie:#fff;--testo:#191919;--testo2:#666;--riga:#e7e7e7;
--asse:#c2c2c2;--s1:{BLU};--s2:{ARANCIO};--s0:#c2c2c2;--code:#f3f4f6}}
@media (prefers-color-scheme: dark){{:root{{color-scheme:dark;--pagina:#0b0b0b;--superficie:#191919;--testo:#efefef;
--testo2:#9c9c9c;--riga:#303030;--asse:#474747;--s1:{BLU_SCURO};--s2:{ARANCIO_SCURO};--s0:#474747;--code:#262626}}}}
body{{font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;color:var(--testo);background:var(--pagina)}}
main{{max-width:1280px;margin:0 auto;padding:24px}} h1{{font-size:20px;margin:0 0 4px}} h2{{font-size:16px;margin:28px 0 8px}}
.muted,small{{color:var(--testo2)}} small{{font-size:12px}} .err{{color:{STATO['grave']};font-size:12px}}
table{{border-collapse:collapse;width:100%;background:var(--superficie);border:1px solid var(--riga)}}
th,td{{border-bottom:1px solid var(--riga);padding:7px 8px;text-align:left;vertical-align:middle}}
th{{font-size:13px;font-weight:600;white-space:nowrap}} td{{font-variant-numeric:tabular-nums}}
table.ordina th{{cursor:pointer;user-select:none}} table.ordina th[aria-sort=ascending]::after{{content:" \\25B2";font-size:10px}}
table.ordina th[aria-sort=descending]::after{{content:" \\25BC";font-size:10px}}
details{{border:1px solid var(--riga);border-radius:8px;margin:10px 0;padding:8px 14px;background:var(--superficie)}}
summary{{cursor:pointer}} code{{background:var(--code);padding:2px 6px;border-radius:4px;font-size:13px;display:inline-block;margin:2px 0}}
.sev-critical,.sev-high{{color:{STATO['grave']};font-weight:600}}.sev-medium{{color:#b45309}}.sev-low,.sev-info{{color:var(--testo2)}}
li{{margin:4px 0}} .carte{{display:flex;gap:12px;flex-wrap:wrap;margin:16px 0}}
.carta{{background:var(--superficie);border:1px solid var(--riga);border-radius:8px;padding:10px 16px;min-width:140px}}
.carta span{{color:var(--testo2);font-size:12px;display:block}} .carta b{{font-size:24px}}
.filtri{{display:flex;gap:14px;align-items:center;flex-wrap:wrap;margin:18px 0 6px}}
.filtri input[type=search]{{padding:5px 8px;min-width:220px}} .pallino{{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:6px}}
.riquadro{{background:var(--superficie);border:1px solid var(--riga);border-radius:8px;padding:6px 16px}}
.grafico{{position:relative;background:var(--superficie);border:1px solid var(--riga);border-radius:8px;margin:6px 0}}
.grafico svg{{width:100%;height:auto;display:block}} .griglia{{stroke:var(--riga);stroke-width:1}}
.asse{{font-size:11px;fill:var(--testo2)}} .etichetta{{font-size:11px;fill:var(--testo)}}
.serie{{fill:none;stroke-width:2;stroke-linejoin:round;stroke-linecap:round}} .s0{{stroke:var(--s0);stroke-width:1.5}}
.s1{{stroke:var(--s1)}} .s2{{stroke:var(--s2)}} .media{{stroke-width:2.5}} circle.s0{{fill:var(--s0);stroke:none}} circle.s1{{fill:var(--s1)}}
.linea.scelta{{stroke:var(--s2);stroke-width:2.5}} circle.linea.scelta{{fill:var(--s2)}} .linea.spenta{{opacity:.25}}
.mirino{{stroke:var(--asse);stroke-width:1;visibility:hidden}} .presa{{fill:transparent}}
.suggerimento{{position:absolute;top:8px;pointer-events:none;background:var(--superficie);border:1px solid var(--riga);
border-radius:6px;padding:6px 10px;font-size:12px;box-shadow:0 2px 8px rgba(0,0,0,.12);max-width:280px}}
.suggerimento .r{{display:flex;gap:8px;align-items:center}} .suggerimento b{{min-width:28px;text-align:right}}
.legenda{{display:flex;gap:16px;font-size:12px;color:var(--testo2);margin-top:6px}}
.k{{display:inline-block;width:14px;height:0;border-top:2px solid;vertical-align:middle;margin-right:5px}}
.k.s1{{border-color:var(--s1)}} .k.s2{{border-color:var(--s2)}} .k.s0{{border-color:var(--s0)}}
.cambi>li{{margin:6px 0}} [hidden]{{display:none!important}} .scorre{{overflow-x:auto}}
</style></head><body><main>
<h1>{T['h1']}</h1>
<div class="muted">{T['progetti'].format(n=len(elenco), adesso=adesso)} &middot; THE CODE VERIFIER {__version__}</div>
<div class="carte">
{_carte(righe, cambi)}
</div>
{_da_installare(righe)}
<div class="filtri" role="search">
 <input type="search" id="cerca" placeholder="{T['cerca']}" aria-label="{T['cerca']}">
 <label>{T['famiglia']} <select id="famiglia"><option value="">{T['tutte']}</option>{opzioni_fam}</select></label>
 <label><input type="checkbox" id="soloGravi"> {T['gravi']}</label>
 <label><input type="checkbox" id="soloNovita"> {T['novita']}</label>
 <label><input type="checkbox" id="soloErrori"> {T['errori']}</label>
 <span class="muted" id="conta"></span>
</div>
<h2>{T['cambiato']}</h2>
<div class="riquadro">{_da_ieri(cambi)}</div>
{andamento}
{_famiglie(elenco, righe, fam)}
<h2>{T['h_progetti']}</h2>
{T['spiega_progetti']}
<div class="scorre"><table class="ordina" id="tabella"><thead>{T['intestazioni']}</thead>
<tbody>{''.join(corpo) or vuoto}</tbody>
</table></div>
<h2>{T['uno_per_uno']}</h2>
{T['spiega_uno']}
{dettagli}
</main>
<script>
(function(){{
const $=s=>document.querySelector(s), $$=s=>[...document.querySelectorAll(s)];
function filtra(){{
 const q=$('#cerca').value.trim().toLowerCase(), f=$('#famiglia').value, g=$('#soloGravi').checked,
       nv=$('#soloNovita').checked, er=$('#soloErrori').checked, attivo=!!(q||f||g||nv||er);
 const va=el=>(!q||(el.dataset.nome||'').includes(q))&&(!f||el.dataset.fam===f)&&(!g||+el.dataset.gravi>0)
   &&(!nv||el.dataset.novita==='1')&&(!er||el.dataset.errore==='1');
 const scelti=new Set();
 $$('#tabella tbody tr[data-pid]').forEach(tr=>{{const ok=va(tr);tr.hidden=!ok;if(ok)scelti.add(tr.dataset.pid);}});
 $$('.progetto').forEach(d=>d.hidden=!scelti.has(d.dataset.pid));
 $$('.cambi>li[data-pid]').forEach(li=>li.hidden=!scelti.has(li.dataset.pid));
 $$('.linea').forEach(l=>{{const s=scelti.has(l.dataset.pid);l.classList.toggle('scelta',attivo&&s);
   l.classList.toggle('spenta',attivo&&!s);}});
 $$('table.ordina tr[data-fam]').forEach(tr=>{{if(tr.closest('#tabella'))return;tr.hidden=!!f&&tr.dataset.fam!==f;}});
 const tot=$$('#tabella tbody tr[data-pid]').length;
 $('#conta').textContent=attivo?(scelti.size+{T['js_di']}+tot+{T['js_progetti']}):'';
}}
['#cerca','#famiglia','#soloGravi','#soloNovita','#soloErrori'].forEach(s=>{{const e=$(s);e.oninput=filtra;e.onchange=filtra;}});
$$('table.ordina').forEach(t=>{{
 const ths=[...t.querySelectorAll('thead th')];
 ths.forEach((th,i)=>{{th.tabIndex=0;th.onclick=th.onkeydown=ev=>{{
  if(ev.type==='keydown'&&ev.key!=='Enter')return;
  const su=th.getAttribute('aria-sort')!=='ascending';ths.forEach(x=>x.removeAttribute('aria-sort'));
  th.setAttribute('aria-sort',su?'ascending':'descending');
  const tb=t.tBodies[0], righe=[...tb.rows];
  const val=r=>{{const c=r.cells[i];if(!c)return '';const v=c.dataset.v!==undefined?c.dataset.v:c.textContent.trim().toLowerCase();
    return v!==''&&!isNaN(v)?+v:v;}};
  righe.sort((a,b)=>{{const x=val(a),y=val(b);return (x<y?-1:x>y?1:0)*(su?1:-1);}});
  righe.forEach(r=>tb.appendChild(r));}};}});
}});
$$('.grafico').forEach(box=>{{
 const svg=box.querySelector('svg'), tip=box.querySelector('.suggerimento'), mir=svg.querySelector('.mirino');
 const punti=JSON.parse(svg.dataset.punti||'[]');
 if(!punti.length)return;
 svg.addEventListener('pointermove',ev=>{{
  const p=svg.createSVGPoint();p.x=ev.clientX;p.y=ev.clientY;const q=p.matrixTransform(svg.getScreenCTM().inverse());
  let m=punti[0];for(const x of punti)if(Math.abs(x.x-q.x)<Math.abs(m.x-q.x))m=x;
  mir.setAttribute('x1',m.x);mir.setAttribute('x2',m.x);mir.style.visibility='visible';
  tip.replaceChildren();const t=document.createElement('div');t.className='muted';t.textContent=m.t;tip.appendChild(t);
  for(const [v,nome,cl] of m.r){{const r=document.createElement('div');r.className='r';const k=document.createElement('i');
   k.className='k '+cl;const b=document.createElement('b');b.textContent=v;const s=document.createElement('span');
   s.textContent=nome;r.append(k,b,s);tip.appendChild(r);}}
  tip.hidden=false;const w=box.clientWidth, px=m.x/{W}*w;
  tip.style.left=(px>w/2?Math.max(0,px-tip.offsetWidth-12):px+12)+'px';
 }});
 svg.addEventListener('pointerleave',()=>{{tip.hidden=true;mir.style.visibility='hidden';}});
}});
filtra();
}})();
</script></body></html>
"""
