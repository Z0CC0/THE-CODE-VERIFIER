"""JSON and self-contained HTML reports."""

from __future__ import annotations

import json
import re
from html import escape
from pathlib import Path

from tcv.engine import ScanResult
from tcv.evidenzia import CSS, blocco, linguaggio
from tcv.lingua import N_, inglese, messaggio_di, note_di, percorso_di, riscrittura_di, tr
from tcv.models import Severity, ToolState
from tcv.pagine import ancora, trova
from tcv.pagine import html as pagina_html
from tcv.scoring import by_priority, priority
from tcv.letture import righe as letture_righe
from tcv.voto import avviso, in_cento, per_colore

_SEV_COLOR = {
    "critical": "#7f1d1d", "high": "#b91c1c", "medium": "#b45309",
    "low": "#4b5563", "info": "#6b7280",
}
_STATE_LABEL = {
    ToolState.OK: N_("eseguito"), ToolState.MISSING: N_("non installato"),
    ToolState.SKIPPED: N_("saltato"), ToolState.FAILED: N_("FALLITO"),
}


def write_json(result: ScanResult, path: Path) -> Path:
    _atomic_write(path, json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
    return path


def _atomic_write(path: Path, text: str) -> None:
    """Write to a temporary file and rename: a report is never left half written."""
    import os
    import tempfile

    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


MAX_FILE_PERCORSO = 2 * 1024 * 1024


def contesto(root: Path | None, percorso: str | None, riga: int | None, attorno: int = 2,
             segrete: set[int] | None = None) -> list[tuple[int, str]]:
    """Le righe attorno a una riga di un file del progetto: [(numero, testo)], vuoto se il file non si legge. Le
    righe in `segrete` (quelle dei risultati di tipo segreto del file, vedi enrich.righe_segrete) si coprono tutte."""
    if not root or not percorso or not riga:
        return []
    try:
        f = (Path(root) / percorso).resolve()
        if not f.is_relative_to(Path(root).resolve()) or not f.is_file() or f.stat().st_size > MAX_FILE_PERCORSO:
            return []
        righe = letture_righe(f.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return []
    da, a = max(1, riga - attorno), min(len(righe), riga + attorno)
    from tcv.tools.secrets import maschera, valori_nudi
    nudi = valori_nudi(percorso)
    from tcv.enrich import copri
    return copri([(n, maschera(righe[n - 1], nudi)) for n in range(da, a + 1)], segrete)


def ruolo_passo(i: int, n: int) -> str:
    """Il posto di un passo nel percorso dei dati, a parole."""
    if i == 0:
        return tr("da qui arriva l'input")
    if i == n - 1:
        return tr("finisce qui (il punto pericoloso)")
    return tr("passa di qui")


def _percorso_html(root, trace, segrete: dict[str, set[int]] | None = None) -> str:
    """Il percorso dei dati, navigabile passo per passo: ogni passo con il suo codice, se il file si legge."""
    passi = []
    for i, (percorso, ln, testo) in enumerate(trace):
        righe = contesto(root, str(percorso), ln if isinstance(ln, int) else None,
                         segrete=(segrete or {}).get(str(percorso)))
        if isinstance(ln, int) and ln in (segrete or {}).get(str(percorso), ()):
            from tcv.enrich import copri_riga
            testo = copri_riga(str(testo))
        codice = (blocco([t for _, t in righe], linguaggio(str(percorso)), [n for n, _ in righe], ln) if righe
                  else blocco([str(testo)], linguaggio(str(percorso))))
        passi.append(f"<li class='passo{' ora' if i == 0 else ''}'><span class='ruolo'>{ruolo_passo(i, len(trace))}</span>"
                     f"<span class='mono'>{escape(str(percorso))}:{escape(str(ln))}</span> {escape(str(testo))}"
                     f"<div class='ctx'>{codice}</div></li>")
    return ("<details open><summary>" + tr("percorso dei dati") + "</summary><div class='trace' data-i='0'><div class='nav'>"
            "<button type='button' class='prec'>&#9664;</button><span class='conta'>"
            + tr("passo 1 di {n}", n=len(trace)) + "</span>"
            "<button type='button' class='succ'>&#9654;</button>"
            "<button type='button' class='tutti-btn'>" + tr("mostra tutto il codice") + "</button></div>"
            f"<ol>{''.join(passi)}</ol></div></details>")


def _score_color(score: int | None) -> str:
    if score is None:  # non valutabile
        return "#6b7280"
    return "#15803d" if score >= 80 else "#b45309" if score >= 50 else "#b91c1c"


_NOVITA = {"new": N_("nuovo"), "tornato": N_("tornato")}


def _codice_html(f, root, pagine_usate: dict[str, dict], segrete: dict[str, set[int]] | None = None) -> str:
    """Il codice del risultato, il percorso dei dati e il collegamento alla pagina della regola (che entra in
    `pagine_usate`). `segrete`: le righe dei risultati di tipo segreto, per file, da coprire."""
    from tcv.enrich import copri
    segrete = segrete or {}
    snippet = ""
    if f.snippet:
        righe = copri(f.snippet, segrete.get(f.path))
        snippet = ("<details><summary>" + tr("codice") + "</summary>"
                   + blocco([str(t) for _, t in righe], linguaggio(f.path), [int(n) for n, _ in righe],
                            f.line) + "</details>")
    if f.trace:
        snippet = _percorso_html(root, percorso_di(f), segrete) + snippet
    pagina = trova(f.tool, f.rule_id)
    if pagina:
        pagine_usate[pagina["id"]] = pagina
        snippet += (f"<div class='muted'><a href='#{ancora(pagina)}'>"
                    + tr("cos'&egrave; questa regola e come si corregge") + "</a></div>")
    return snippet


def _badge_html(f, oggi) -> str:
    """Revisione, novita' rispetto al confronto, minacce e scadenza SLA di un risultato."""
    from tcv.eta import frase_sla, giorni_alla_scadenza
    rv = (" <span class='badge rv'>" + tr("rivisto: {verdetto}", verdetto=escape(str(f.review.get('verdict'))))
          + "</span>") if f.review else ""
    novita = tr(_NOVITA.get(f.baseline or "", N_("gia presente")))
    badge = rv + (f" <span class='badge {escape(f.baseline)}'>{novita}</span>" if f.baseline else "") \
        + _badge_minacce(f)
    if f.scade_sla and f.status.value == "active":
        frase = frase_sla(f.scade_sla, oggi)
        fuori = (giorni_alla_scadenza(f.scade_sla, oggi) or 0) < 0  # come "fuori" nella frase, in ogni lingua
        badge += f" <span class='badge {'sla-fuori' if fuori else 'sla'}'>{escape(frase)}</span>"
    return badge


def _riga_risultato(f, root, oggi, pagine_usate: dict[str, dict], segrete: dict[str, set[int]] | None = None) -> str:
    """La riga della tabella dei risultati per un risultato."""
    loc = escape(f.path or "-") + (f":{escape(str(f.line))}" if f.line else "")
    sev = f.severity.value
    orig = (" <span class='muted'>" + tr("(era {gravita})", gravita=f.original_severity.value) + "</span>"
            if f.original_severity else "")
    also = ("<div class='muted'>" + tr("anche da: {strumenti}", strumenti=escape(', '.join(f.also_reported_by)))
            + "</div>" if f.also_reported_by else "")
    notes = "".join(f"<div class='note'>{escape(n)}</div>" for n in note_di(f))
    cwe = escape(", ".join(f.cwe))
    snippet = _codice_html(f, root, pagine_usate, segrete)
    badge = _badge_html(f, oggi)
    eta_html = ("<div class='muted'>" + tr("visto la prima volta il {giorno}", giorno=escape(f.prima_vista)) + "</div>"
                if f.prima_vista and f.prima_vista != oggi else "")
    return (
        f"<tr data-status='{f.status.value}' data-sev='{sev}' data-cat='{f.category.value}' "
        f"data-base='{escape(f.baseline or '', quote=True)}'>"
        f"<td><span class='sev' style='background:{_SEV_COLOR[sev]}'>{sev}</span>{orig}</td>"
        f"<td>{escape(f.category.value)}</td><td class='mono'>{loc}</td>"
        f"<td>{escape(messaggio_di(f))}{badge}{eta_html}{notes}{also}{snippet}</td>"
        f"<td class='mono'>{escape(f.tool)}<br>{escape(f.rule_id)}<br>{cwe}</td></tr>"
    )


def _avvisi_html(result: ScanResult, d: dict) -> str:
    """I riquadri in cima: copertura incompleta, avvisi, scansione parziale, progetto non fidato, scadenze."""
    gaps = "".join(f"<li>{escape(g)}</li>" for g in d["coverage_gaps"])
    gaps_html = ("<div class='warn'><b>" + tr("Copertura incompleta") + f"</b><ul>{gaps}</ul></div>"
                 if gaps else "")
    warns = "".join(f"<li>{escape(w)}</li>" for w in d.get("warnings") or [])
    if warns:
        gaps_html += "<div class='warn'><b>" + tr("Avvisi") + f"</b><ul>{warns}</ul></div>"
    if d.get("changed"):
        base = d["changed"]["base"]
        quali = tr("nell'area di stage") if base == "stage" else tr("cambiati rispetto a {base}", base=escape(str(base)))
        gaps_html += tr("<div class='warn'><b>Scansione parziale</b>: solo i file {quali} ({file}).</div>",
                        quali=quali, file=d['changed']['files'])
    if d["project"].get("untrusted"):
        gaps_html += tr("<div class='warn'><b>Progetto non fidato</b>: saltati gli strumenti che eseguono "
                        "codice del progetto.</div>")
    return gaps_html + _scadenze_html(result)


def _confronto_html(result: ScanResult) -> str:
    """Il confronto con la scansione precedente, se c'e'."""
    if not result.baseline:
        return ""
    b = result.baseline
    res_rows = "".join(
        f"<li class='mono'>{escape(str(r.get('severity')))} {escape(str(r.get('tool')))}/"
        f"{escape(str(r.get('rule_id')))} {escape(str(r.get('path')))}:{escape(str(r.get('line') or ''))}</li>"
        for r in b.resolved[:200])
    return ("<h2>" + tr("Confronto con la scansione precedente") + "</h2>"
            f"<div class='muted'>{escape(b.source if not result.senza_percorsi else Path(b.source).name)}</div>"
            + tr("<p><b>{n}</b> nuovi &middot; ", n=b.new)
            + (tr("<b>{n}</b> tornati (c'erano, erano spariti) &middot; ", n=b.returned) if b.returned else "")
            + tr("<b>{gia}</b> gia presenti &middot; <b>{risolti}</b> risolti</p>", gia=b.existing,
                 risolti=len(b.resolved))
            + ("<details><summary>" + tr("risolti") + f"</summary><ul>{res_rows}</ul></details>" if res_rows else ""))


def _regole_html(pagine_usate: dict[str, dict]) -> str:
    """Le pagine delle regole citate nel report."""
    if not pagine_usate:
        return ""
    return (tr("<h2>Le regole di questo report</h2><p class='muted'>Cosa significa ogni regola, perch&eacute; "
               "&egrave; un problema e come si corregge (anche da terminale: <code>tcv regola &lt;id&gt;</code>; "
               "un risultato spiegato con il suo codice: <code>tcv spiega &lt;id&gt;</code>).</p>")
            + "".join(pagina_html(pg) for pg in pagine_usate.values()))


def render_html(result: ScanResult) -> str:
    d = result.to_dict()
    s = result.scores

    tool_rows = "".join(
        f"<tr class='st-{r.state.value}'><td>{escape(r.name)}</td>"
        f"<td>{tr(_STATE_LABEL[r.state])}</td><td>{r.found}</td>"
        f"<td>{escape(r.version or '')}</td><td>{escape(r.detail)}</td></tr>"
        for r in result.runs
    )

    from tcv.eta import giorno
    oggi = giorno(result.started) if result.started else None
    pagine_usate: dict[str, dict] = {}
    gruppi_html = _gruppi_html(result.findings)
    from tcv.enrich import righe_segrete
    segrete = righe_segrete(result.findings)
    rows = "".join(_riga_risultato(f, result.root, oggi, pagine_usate, segrete) for f in sorted(
        (f for f in result.findings if not f.da_semplificare),
        key=lambda f: (f.status.value, -priority(f), -f.severity.rank, f.path or "", f.line or 0),
    ))
    gaps_html = _avvisi_html(result, d)
    infra = ", ".join(sorted((d["project"].get("stack") or {}).get("infrastructure", {}))) or "-"
    base_html = _confronto_html(result)
    limits = "".join(f"<li>{escape(x)}</li>" for x in d["limits"])
    regole_html = _regole_html(pagine_usate)
    voto_html = f'<p class="note">{escape(avviso(s))}</p>' if avviso(s) else ""
    langs = ", ".join(f"{k} ({v})" for k, v in sorted(d["project"]["languages"].items(),
                                                      key=lambda kv: -kv[1])) or "-"
    sev_opts = "".join(f"<option value='{v.value}'>{v.value}</option>" for v in Severity)
    js_passo = (json.dumps(tr("passo "), ensure_ascii=False).replace('"', "'"),
                json.dumps(tr(" di "), ensure_ascii=False).replace('"', "'"))

    return f"""<!DOCTYPE html>
<html lang="{'en' if inglese() else 'it'}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:">
<title>THE CODE VERIFIER - {escape(result.root.name)}</title>
<style>
body{{font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif;margin:0;color:#111;background:#f6f7f9}}
main{{max-width:1200px;margin:0 auto;padding:24px}}
h1{{font-size:20px;margin:0 0 4px}} h2{{font-size:16px;margin:28px 0 8px}}
.muted{{color:#6b7280;font-size:12px}} .mono{{font-family:ui-monospace,Consolas,monospace;font-size:12px;word-break:break-all}}
.cards{{display:flex;gap:12px;flex-wrap:wrap;margin-top:16px}}
.card{{background:#fff;border:1px solid #e5e7eb;border-radius:8px;padding:12px 16px;min-width:150px}}
.card b{{font-size:26px;display:block}}
table{{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e5e7eb}}
th,td{{text-align:left;padding:6px 8px;border-bottom:1px solid #eef0f3;vertical-align:top}}
th{{background:#f1f3f6;font-weight:600}}
.sev{{color:#fff;border-radius:4px;padding:1px 6px;font-size:12px}}
.note{{font-size:12px;color:#374151;background:#f3f4f6;border-radius:4px;padding:2px 6px;margin-top:4px}}
tr[data-status=suppressed]{{opacity:.55}}
.st-failed td{{color:#b91c1c;font-weight:600}} .st-missing td,.st-skipped td{{color:#6b7280}}
.warn{{background:#fff7ed;border:1px solid #fdba74;border-radius:8px;padding:8px 16px;margin-top:16px}}
pre{{background:#0f172a;color:#e2e8f0;padding:8px;border-radius:6px;overflow:auto;font-size:12px;margin:4px 0}}
pre .hl{{background:#7c2d12;display:inline-block;width:100%}}
.badge{{font-size:11px;border-radius:4px;padding:0 5px;margin-left:4px;background:#e5e7eb}}
.badge.new,.badge.tornato{{background:#fee2e2;color:#991b1b}}
.badge.sla{{background:#fef3c7;color:#92400e}} .badge.sla-fuori{{background:#7f1d1d;color:#fff}}
.badge.rv{{background:#dbeafe;color:#1e3a8a}}
.badge.kev{{background:#7f1d1d;color:#fff}}
.badge.epss{{background:#ffedd5;color:#9a3412}}
.filters{{display:flex;gap:12px;align-items:center;margin-bottom:8px;flex-wrap:wrap}}
{CSS}
.trace{{border:1px solid #e5e7eb;border-radius:6px;padding:6px 10px;margin:6px 0;background:#fafafa}}
.trace ol{{margin:4px 0;padding-left:22px}} .trace li{{cursor:pointer;padding:2px 4px;border-radius:4px}}
.trace li.ora{{background:#e0e7ff}} .trace .ctx{{display:none}} .trace li.ora .ctx,.trace.tutti .ctx{{display:block}}
.trace .nav{{display:flex;gap:8px;align-items:center;font-size:12px}} .trace button{{font-size:12px;cursor:pointer}}
.trace .ruolo{{font-size:11px;color:#4338ca;margin-right:6px}} .trace pre{{white-space:pre-wrap;overflow-wrap:anywhere}}
.pagina{{background:#fff;border:1px solid #e5e7eb;border-radius:8px;padding:8px 16px;margin:10px 0}}
.pagina h3{{font-size:15px;margin:6px 0}} .pagina h4{{font-size:13px;margin:10px 0 2px}} .pagina p{{margin:2px 0}}
.esempi{{display:flex;gap:12px;flex-wrap:wrap}} .esempio{{flex:1;min-width:280px}}
.esempio.no b{{color:#b91c1c}} .esempio.si b{{color:#15803d}}
</style></head><body><main>
<h1>THE CODE VERIFIER &ndash; {escape(result.root.name)}</h1>
<div class="muted">{escape(d['started'])} &middot; {escape(d['platform'])} &middot; v{escape(d['version'])}
 &middot; {d['project']['files']} {tr("file &middot; linguaggi:")} {escape(langs)} &middot; {tr("infrastruttura:")} {escape(infra)}</div>
<div class="cards">
 <div class="card"><span class="muted">{tr("Sicurezza")}</span><b style="color:{_score_color(per_colore(s))}">{in_cento(s)}</b></div>
 <div class="card"><span class="muted">{tr("Probabili difetti")}</span><b style="color:{_score_color(s.quality)}">{s.quality}/100</b></div>
 <div class="card"><span class="muted">{tr("Risultati attivi")}</span><b>{d['summary']['active']}</b></div>
 <div class="card"><span class="muted">{tr("Soppressi con motivo")}</span><b>{d['summary']['suppressed']}</b></div>
 <div class="card"><span class="muted">{tr("Collaudi, esempi, codice morto (non contano)")}</span><b>{s.in_tests}</b></div>
</div>
{voto_html}<div class="muted" style="margin-top:6px">{tr("Punteggio:")} {escape(d['scores']['formula'])}</div>
{gaps_html}
{base_html}
<h2>{tr("Strumenti")}</h2>
{tr("<table><tr><th>Strumento</th><th>Stato</th><th>Risultati</th><th>Versione</th><th>Dettagli</th></tr>")}{tool_rows}</table>
{gruppi_html}
<h2>{tr("Risultati")}</h2>
<div class="filters">
 <label><input type="checkbox" id="showSup"> {tr("mostra soppressi")}</label>
 <label><input type="checkbox" id="onlyNew"> {tr("solo nuovi")}</label>
 <label>{tr("gravita' minima")} <select id="minSev"><option value="">{tr("tutte")}</option>{sev_opts}</select></label>
</div>
<table id="f">{tr("<tr><th>Gravita'</th><th>Categoria</th><th>Posizione</th><th>Descrizione</th><th>Fonte</th></tr>")}{rows}</table>{_semplifica_html(result)}
{regole_html}
<h2>{tr("Limiti")}</h2><ul>{limits}</ul>
</main>
<script>
const rank={{critical:4,high:3,medium:2,low:1,info:0}};
function apply(){{
 const sup=document.getElementById('showSup').checked;
 const min=document.getElementById('minSev').value;
 const onlyNew=document.getElementById('onlyNew').checked;
 document.querySelectorAll('#f tr[data-status]').forEach(tr=>{{
  let ok=sup||tr.dataset.status==='active';
  if(min) ok=ok&&rank[tr.dataset.sev]>=rank[min];
  if(onlyNew) ok=ok&&(tr.dataset.base==='new'||tr.dataset.base==='tornato');
  tr.style.display=ok?'':'none';
 }});
}}
document.getElementById('showSup').onchange=apply;
document.getElementById('minSev').onchange=apply;
document.getElementById('onlyNew').onchange=apply;
apply();
function passo(t,i){{
 const li=[...t.querySelectorAll('li.passo')];
 if(i<0||i>=li.length) return;
 t.dataset.i=i; li.forEach((x,k)=>x.classList.toggle('ora',k===i));
 t.querySelector('.conta').textContent={js_passo[0]}+(i+1)+{js_passo[1]}+li.length;
}}
document.querySelectorAll('.trace').forEach(t=>{{
 t.querySelector('.prec').onclick=()=>passo(t,+t.dataset.i-1);
 t.querySelector('.succ').onclick=()=>passo(t,+t.dataset.i+1);
 t.querySelector('.tutti-btn').onclick=()=>t.classList.toggle('tutti');
 t.querySelectorAll('li.passo').forEach((x,k)=>x.onclick=()=>passo(t,k));
 passo(t,0);
}});
</script></body></html>
"""


def _badge_minacce(f) -> str:
    """KEV (gia' sfruttata) ed EPSS (probabilita' di attacco nei 30 giorni) per gli avvisi delle dipendenze."""
    out = ""
    if f.kev:
        out += tr(" <span class='badge kev' title='catalogo CISA KEV, dal {dal}'>gia' sfruttata</span>",
                  dal=escape(str(f.kev)))
    if f.epss is not None:
        from tcv.minacce import percentuale
        out += (" <span class='badge epss' title='" + tr("EPSS di FIRST: probabilita di un attacco nei prossimi 30 giorni")
                + f"'>EPSS {escape(percentuale(f.epss))}</span>")
    return out


def _gruppi_html(findings) -> str:
    """Le dipendenze con piu' avvisi nella stessa versione: un aggiornamento solo li chiude."""
    from tcv.correzioni_dipendenze import gruppi
    righe = [g for g in gruppi(findings) if g["avvisi"] > 1]
    if not righe:
        return ""
    voci = "".join(f"<li><span class='sev' style='background:{_SEV_COLOR[g['gravita']]}'>{g['gravita']}</span> "
                   f"{escape(g['frase'])} <span class='muted mono'>{escape(g['percorso'])}</span></li>"
                   for g in righe)
    return (tr("<h2>Dipendenze: un aggiornamento per pacchetto</h2><p class='muted'>Gli avvisi della stessa versione di "
               "un pacchetto si chiudono con un aggiornamento solo (il punteggio li conta come uno).</p>")
            + f"<ul>{voci}</ul>")


# I caratteri che in Markdown (GitHub) diventano HTML, link, immagini, codice, enfasi o bordi di una tabella.
_MD_SPECIALI = re.compile(r"([\\`*_{}\[\]<>|~!#])")


def testo_md(testo) -> str:
    """Un testo che viene dal progetto (messaggio, nome di una regola o di una cartella) dentro una riga di
    Markdown: su una riga sola e con i caratteri speciali scappati, cosi' `<script>`, `<img onerror>`, un link o
    una | non diventano HTML, link o colonne in piu' della tabella."""
    return _MD_SPECIALI.sub(r"\\\1", " ".join(str(testo).split()))


def codice_md(testo, tabella: bool = False) -> str:
    """Un percorso come codice in linea: il recinto di backtick e' piu' lungo di ogni fila di backtick del testo.
    In una tabella la | si scrive \\| (GitHub la legge come bordo anche dentro il codice)."""
    testo = " ".join(str(testo).split())
    if tabella:
        testo = testo.replace("|", "\\|")
    fila = max((len(m) for m in re.findall(r"`+", testo)), default=0)
    spazio = " " if fila else ""
    return f"{'`' * (fila + 1)}{spazio}{testo}{spazio}{'`' * (fila + 1)}"


def gruppi_markdown(findings) -> list[str]:
    from tcv.correzioni_dipendenze import gruppi
    righe = [g for g in gruppi(findings) if g["avvisi"] > 1]
    if not righe:
        return []
    return ([tr("**Dipendenze: un aggiornamento per pacchetto**"), ""]
            + [f"- {g['gravita']}: {testo_md(g['frase'])} ({codice_md(g['percorso'])})" for g in righe] + [""])

def _scadenze_html(result: ScanResult) -> str:
    """Cio' che scade a breve (soppressioni, commenti tcv: ignore, verdetti) e i problemi fuori SLA."""
    from tcv import scadenze
    parti = ""
    voci = [scadenze.frase(v) for v in scadenze.ordina(result.in_scadenza)]
    if voci:
        parti += (tr("<div class='warn'><b>Scadono entro 10 giorni</b> (poi l'avviso torna)<ul>")
                  + "".join(f"<li>{escape(v)}</li>" for v in voci) + "</ul></div>")
    sla = result.sla or {}
    if sla.get("fuori") or sla.get("entro_7_giorni"):
        giorni = ", ".join(f"{k} {v}" for k, v in (sla.get("giorni") or {}).items())
        parti += tr("<div class='warn'><b>Scadenze per gravita' (SLA)</b>: {fuori} problemi di "
                    "sicurezza oltre la scadenza, {entro} scadono entro 7 giorni "
                    "<span class='muted'>(giorni dalla prima comparsa: {giorni})</span></div>",
                    fuori=sla.get('fuori', 0), entro=sla.get('entro_7_giorni', 0), giorni=escape(giorni))
    return parti


def _semplifica_html(result: ScanResult) -> str:
    """La sezione del codice che si puo' accorciare: quanti punti, quante righe, i primi con prima e dopo."""
    from tcv import esporta
    punti = result.semplificazioni
    if not punti:
        return ""
    voci = []
    for f in punti[:esporta.PRIMI_DA_SEMPLIFICARE]:
        r = riscrittura_di(f) or {}
        dopo = f"<h4>{tr('Dopo')}</h4><pre>{escape(r['after'])}</pre>" if r.get("after") else ""
        voci.append(f"<details class='pagina'><summary>{escape(esporta.semplificazione(f.to_dict()))}</summary>"
                    f"<h4>{tr('Prima')}</h4><pre>{escape(r['before'])}</pre>{dopo}"
                    + (f"<p>{escape(tr('Da controllare: {rischio}', rischio=r['risk']))}</p>" if r.get("risk") else "")
                    + "</details>")
    altri = len(punti) - len(voci)
    titolo = escape(tr("Si puo' semplificare"))
    resto = escape(tr("... e altri {n}: «tcv findings.list bucket=simplify» li elenca tutti.", n=altri))
    return (f"\n<h2 id='semplifica'>{titolo}</h2><p>{escape(esporta.frase_semplificazioni(punti))}</p>{''.join(voci)}"
            + (f"<p class='muted'>{resto}</p>" if altri else ""))


def _semplifica_markdown(result: ScanResult) -> list[str]:
    from tcv import esporta
    punti = result.semplificazioni
    if not punti:
        return []
    lines = ["", "### " + tr("Si puo' semplificare"), "", testo_md(esporta.frase_semplificazioni(punti)), ""]
    lines += [f"- {testo_md(esporta.semplificazione(f.to_dict()))}" for f in punti[:esporta.PRIMI_DA_SEMPLIFICARE]]
    return lines


def write_html(result: ScanResult, path: Path) -> Path:
    _atomic_write(path, render_html(result))
    return path


def _intestazione_markdown(result: ScanResult) -> list[str]:
    """Punteggi, confronto, scansione parziale e copertura incompleta, in Markdown."""
    s = result.scores
    lines = [
        f"## THE CODE VERIFIER - {testo_md(result.root.name)}",
        "",
        tr("| Sicurezza | Probabili difetti | Attivi | Soppressi | Collaudi, esempi, codice morto (non contano) |"),
        "|---|---|---|---|---|",
        f"| **{in_cento(s)}** | **{s.quality}/100** | {len(result.active)} | {len(result.suppressed)} | {s.in_tests} |",
        "",
    ]
    if avviso(s):
        lines += [testo_md(avviso(s)), ""]
    if result.baseline:
        b = result.baseline
        lines += [tr("Rispetto alla scansione precedente: **{n} nuovi**, ", n=b.new)
                  + (tr("**{n} tornati**, ", n=b.returned) if b.returned else "")
                  + tr("{gia} gia presenti, {risolti} risolti.", gia=b.existing, risolti=len(b.resolved)), ""]
    if result.changed:
        base = result.changed["base"]
        quali = tr("nell'area di stage") if base == "stage" else tr("cambiati rispetto a `{base}`",
                                                                     base=" ".join(str(base).replace("`", "'").split()))
        lines += [tr("Scansione parziale: solo i file {quali} ({file}).", quali=quali, file=result.changed['files']), ""]
    gaps = result.coverage_gaps()
    if gaps:
        lines += [tr("**Copertura incompleta:**"), ""] + [f"- {testo_md(g)}" for g in gaps] + [""]
    return lines


_NOVITA_MD = {"new": N_(" (nuovo)"), "tornato": N_(" (tornato)")}


def _segni_markdown(f) -> str:
    """Cio' che segue la gravita' nella tabella: nuovo o tornato, KEV, EPSS dal 10%, fuori SLA."""
    new = _NOVITA_MD.get(f.baseline or "", "")
    new = tr(new) if new else new
    if f.kev:
        new += tr(" (gia' sfruttata, CISA KEV)")
    if f.epss is not None and f.epss >= 0.10:
        from tcv.minacce import percentuale
        new += f" (EPSS {percentuale(f.epss)})"
    if f.scade_sla:
        from tcv.eta import frase_sla, giorni_alla_scadenza
        new += f" ({frase_sla(f.scade_sla)})" if (giorni_alla_scadenza(f.scade_sla) or 0) < 0 else ""
    return new


def _tabella_markdown(active: list, limit: int) -> list[str]:
    """I gruppi delle dipendenze e la tabella dei primi `limit` risultati."""
    lines = gruppi_markdown(active)
    lines += [tr("| Gravita | Posizione | Descrizione | Fonte |"), "|---|---|---|---|"]
    for f in active[:limit]:
        loc = codice_md(f"{f.path}:{f.line}" if f.line else f.path or "-", tabella=True)
        msg = testo_md(" ".join(messaggio_di(f).split())[:160])  # tagliato prima: una \\ a meta' romperebbe la riga
        lines.append(f"| {f.severity.value}{_segni_markdown(f)} | {loc} | {msg} | {testo_md(f.tool)}/{testo_md(f.rule_id)} |")
    if len(active) > limit:
        lines.append("\n" + tr("... e altri {n} (vedi report.html)", n=len(active) - limit))
    return lines


def render_markdown(result: ScanResult, limit: int = 25, solo_nuovi: bool = False) -> str:
    """Il riepilogo in Markdown. Con `solo_nuovi` e un confronto (`--baseline`), la tabella elenca solo i problemi
    nuovi: e' il testo del commento nelle pull request."""
    lines = _intestazione_markdown(result)
    active = by_priority(result.active)
    if solo_nuovi and result.baseline:
        gia = len([f for f in active if f.baseline not in ("new", "tornato")])
        active = [f for f in active if f.baseline in ("new", "tornato")]
        lines += [tr("**Problemi nuovi in questa modifica: {n}**", n=len(active))
                  + (tr(" ({gia} gia' presenti nei file toccati non sono elencati: sono nel report completo)", gia=gia)
                     if gia else ""), ""]
        if not active:
            lines.append(tr("Nessun problema nuovo."))
            return "\n".join(lines) + "\n"
    if active:
        lines += _tabella_markdown(active, limit)
    else:
        lines.append(tr("Nessun risultato attivo."))
    if not solo_nuovi:  # nel commento di una pull request solo i problemi
        lines += _semplifica_markdown(result)
    return "\n".join(lines) + "\n"


def write_markdown(result: ScanResult, path: Path) -> Path:
    _atomic_write(path, render_markdown(result))
    return path


def write_markdown_pr(result: ScanResult, path: Path) -> Path:
    _atomic_write(path, render_markdown(result, solo_nuovi=True))
    return path
