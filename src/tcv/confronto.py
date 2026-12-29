"""Il confronto tra due versioni di un progetto: due tag, due commit, un ramo, o due cartelle.

Ogni versione si verifica in una copia provvisoria (un clone locale che prende gli oggetti dal repository
dell'utente senza scriverci niente, poi il checkout del commit voluto): la cartella dell'utente non cambia
mai, nemmeno le modifiche non salvate. La seconda versione si confronta con la prima come fa `--baseline`:
nuovi (peggiorato), risolti (migliorato), punteggi prima e dopo.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import tempfile
from dataclasses import dataclass, field
from html import escape
from pathlib import Path
from typing import TYPE_CHECKING, Any

from tcv.lingua import N_, inglese, messaggio_di, tr
from tcv.runner import first_line, run, which
from tcv.voto import avviso, in_cento, numero

if TYPE_CHECKING:
    from tcv.engine import ScanResult

GRAVITA = ("critical", "high", "medium", "low", "info")
# l'esito resta in italiano nei dati (riassunto); nei testi per persone si traduce
ESITI = {"peggiorato": N_("peggiorato"), "migliorato": N_("migliorato"), "invariato": N_("invariato"),
         "misto": N_("misto")}


def _esito(valore: str) -> str:
    return tr(ESITI[valore]) if valore in ESITI else valore


class ErroreVersione(ValueError):
    """Una versione che non si trova: ne' un riferimento Git del progetto ne' una cartella."""


@dataclass
class Versione:
    etichetta: str
    tipo: str              # "git" o "cartella"
    commit: str | None = None
    cartella: Path | None = None


@dataclass
class Confronto:
    prima: Versione
    dopo: Versione
    risultato_prima: ScanResult | Any = None
    risultato_dopo: ScanResult | Any = None
    nuovi: list = field(default_factory=list)
    risolti: list = field(default_factory=list)
    uguali: int = 0


def _rimuovi(cartella: Path) -> None:
    """Cancella una copia provvisoria anche con i file in sola lettura (gli oggetti di git su Windows)."""
    def sblocca(funzione, percorso, _errore):
        try:
            os.chmod(percorso, stat.S_IWRITE)
            funzione(percorso)
        except OSError:
            pass
    shutil.rmtree(cartella, onerror=sblocca)  # tcv: ignore[B110] la copia e' provvisoria: cio' che resta lo pulisce il sistema


def versione(progetto: Path, valore: str, da: Path | None = None) -> Versione:
    """Un riferimento Git del progetto (tag, commit, ramo, HEAD~1) o, se non lo e', una cartella (relativa alla
    cartella da cui si lancia)."""
    valore = str(valore).strip()
    if not valore:
        raise ErroreVersione("vuota")
    git = which("git")
    if git and (progetto / ".git").exists() and not valore.startswith("-"):
        res = run([git, "rev-parse", "--verify", "--quiet", f"{valore}^{{commit}}"], cwd=progetto, timeout=60)
        sha = res.stdout.strip()
        if res.returncode == 0 and sha:
            return Versione(valore, "git", commit=sha)
    cartella = Path(valore)
    if not cartella.is_absolute():
        cartella = (da or Path.cwd()) / cartella
    if cartella.is_dir():
        return Versione(valore, "cartella", cartella=cartella.resolve())
    raise ErroreVersione(valore)


def copia(progetto: Path, v: Versione) -> tuple[Path, bool]:
    """La cartella da verificare per una versione e se e' una copia da cancellare dopo."""
    if v.cartella is not None:  # una cartella si verifica dov'e', senza copiarla
        return v.cartella, False
    git = which("git")
    if not git:
        raise ErroreVersione(tr("serve git"))
    dest = Path(tempfile.mkdtemp(prefix="tcv-versione-"))
    for args, cwd in ((["clone", "--quiet", "--shared", "--no-checkout", "-c", "core.autocrlf=false",
                        str(progetto), str(dest / "v")], None),
                      (["checkout", "--quiet", "--detach", str(v.commit)], dest / "v")):
        res = run([git, *args], cwd=cwd, timeout=900)
        if res.returncode != 0:
            _rimuovi(dest)
            raise RuntimeError(f"git {args[0]}: {first_line(res.stderr) or res.returncode}")
    return dest / "v", True


def confronta(progetto: Path, prima: str, dopo: str = "HEAD", strumenti: list[str] | None = None,
              fidato: bool = False, da: Path | None = None) -> Confronto:
    """Verifica le due versioni (senza eseguire il codice del progetto, salvo fidato=True) e le confronta."""
    from tcv.engine import scan
    progetto = Path(progetto).resolve()
    c = Confronto(versione(progetto, prima, da), versione(progetto, dopo, da))
    lavoro = Path(tempfile.mkdtemp(prefix="tcv-confronto-"))
    try:
        cartella, provvisoria = copia(progetto, c.prima)
        try:
            c.risultato_prima = scan(cartella, only=strumenti, untrusted=not fidato, cache=False)
        finally:
            if provvisoria:
                _rimuovi(cartella.parent)
        base = lavoro / "prima.json"
        base.write_text(json.dumps(c.risultato_prima.to_dict(), ensure_ascii=False), encoding="utf-8")
        cartella, provvisoria = copia(progetto, c.dopo)
        try:
            c.risultato_dopo = scan(cartella, only=strumenti, untrusted=not fidato, cache=False, baseline_path=base)
        finally:
            if provvisoria:
                _rimuovi(cartella.parent)
    finally:
        _rimuovi(lavoro)
    b = c.risultato_dopo.baseline
    from tcv.scoring import by_priority
    c.nuovi = [f.to_dict() for f in by_priority(c.risultato_dopo.active) if f.baseline in ("new", "tornato")]
    c.risolti = list(b.resolved) if b else []
    c.uguali = b.existing if b else 0
    return c


def _conta(result) -> dict:
    per = {g: 0 for g in GRAVITA}
    for f in result.active:
        per[f.severity.value] += 1
    return per


def riassunto(c: Confronto) -> dict:
    """I numeri del confronto (per il comando e per i report)."""
    def lato(v: Versione, r) -> dict:
        return {"versione": v.etichetta, "tipo": v.tipo, "commit": (v.commit or "")[:12] or None,
                "sicurezza": r.scores.security, "security_state": r.scores.security_state,
                "not_checked": r.scores.not_checked, "difetti": r.scores.quality, "attivi": len(r.active), "per_gravita": _conta(r),
                "strumenti": sorted(x.name for x in r.runs if x.state.value == "ok")}
    p, d = lato(c.prima, c.risultato_prima), lato(c.dopo, c.risultato_dopo)
    # senza un voto da una delle due parti il cambio non c'e', e l'esito lo dicono i problemi
    cambio = None if p["sicurezza"] is None or d["sicurezza"] is None else d["sicurezza"] - p["sicurezza"]
    return {"prima": p, "dopo": d, "cambio_sicurezza": cambio,
            "cambio_difetti": d["difetti"] - p["difetti"], "nuovi": len(c.nuovi), "risolti": len(c.risolti),
            "uguali": c.uguali,
            "esito": ("peggiorato" if (cambio or 0) < 0 or (c.nuovi and not c.risolti) else
                      "migliorato" if (cambio or 0) > 0 or (c.risolti and not c.nuovi) else
                      "invariato" if not c.nuovi and not c.risolti else "misto")}


def _riga(f: dict) -> str:
    """Un risultato in una riga di confronto.md: i testi del progetto scappati (niente HTML o link nel Markdown)."""
    from tcv.report import codice_md, testo_md
    dove = f"{f.get('path')}:{f['line']}" if f.get("line") else str(f.get("path") or "-")
    msg = " ".join(messaggio_di(f).split())[:160]
    return f"{testo_md(f.get('severity'))} {codice_md(dove)} {testo_md(msg)} ({testo_md(f.get('tool'))} {testo_md(f.get('rule_id'))})"


def _avvisi_voto(p: dict, d: dict, modello: str) -> list[str]:
    """Cosa non e' stato guardato nelle due versioni, una riga per versione (dopo una riga vuota)."""
    righe = [modello.format(versione=x["versione"], avviso=avviso(x)) for x in (p, d) if avviso(x)]
    return ["", *righe] if righe else []


def markdown(c: Confronto) -> str:
    r = riassunto(c)
    p, d = r["prima"], r["dopo"]
    righe = [tr("## Confronto: {prima} -> {dopo}", prima=p['versione'], dopo=d['versione']), "",
             tr("Esito: **{esito}**. {nuovi} problemi nuovi (peggiorato), {risolti} risolti (migliorato), "
                "{uguali} uguali.", esito=_esito(r['esito']), nuovi=r['nuovi'], risolti=r['risolti'],
                uguali=r['uguali']), "",
             "| | " + p["versione"].replace("|", "\\|") + " | " + d["versione"].replace("|", "\\|") + " |",
             "|---|---|---|",
             f"| {tr('Sicurezza')} | {in_cento(p)} | {in_cento(d)} |",
             f"| {tr('Probabili difetti')} | {p['difetti']}/100 | {d['difetti']}/100 |",
             f"| {tr('Attivi')} | {p['attivi']} | {d['attivi']} |"]
    righe += [f"| {g} | {p['per_gravita'][g]} | {d['per_gravita'][g]} |" for g in GRAVITA]
    righe += _avvisi_voto(p, d, "- {versione}: {avviso}")
    if c.nuovi:
        righe += ["", tr("### Peggiorato: {n} nuovi", n=len(c.nuovi)), ""] + [f"- {_riga(f)}" for f in c.nuovi[:100]]
        if len(c.nuovi) > 100:
            righe.append(tr("- ... e altri {n}", n=len(c.nuovi) - 100))
    if c.risolti:
        righe += ["", tr("### Migliorato: {n} risolti", n=len(c.risolti)), ""] + [f"- {_riga(f)}" for f in c.risolti[:100]]
        if len(c.risolti) > 100:
            righe.append(tr("- ... e altri {n}", n=len(c.risolti) - 100))
    righe += ["", tr("Le due versioni sono state verificate in copie provvisorie con gli stessi strumenti")
              + ("" if c.risultato_prima.config.untrusted is False else
                 tr(", senza eseguire il codice del progetto")) + "."]
    return "\n".join(righe) + "\n"


def html(c: Confronto) -> str:
    from tcv.evidenzia import CSS, blocco, linguaggio
    r = riassunto(c)
    p, d = r["prima"], r["dopo"]

    from tcv.enrich import copri, righe_segrete
    segrete = righe_segrete([*c.nuovi, *c.risolti])

    def elenco(voci: list[dict], con_codice: bool) -> str:
        out = []
        for f in voci[:200]:
            codice = ""
            if con_codice and f.get("snippet"):
                righe = copri(f["snippet"], segrete.get(f.get("path")))
                codice = ("<details><summary>" + tr("codice") + "</summary>"
                          + blocco([str(t) for _, t in righe], linguaggio(f.get("path")),
                                   [int(n) for n, _ in righe], f.get("line")) + "</details>")
            out.append(f"<li><span class='sev sev-{escape(str(f.get('severity')))}'>{escape(str(f.get('severity')))}"
                       f"</span> <code>{escape(str(f.get('path') or '-'))}{':' + str(f['line']) if f.get('line') else ''}"
                       f"</code> {escape(' '.join(messaggio_di(f).split()))} <small>({escape(str(f.get('tool')))} "
                       f"{escape(str(f.get('rule_id')))})</small>{codice}</li>")
        resto = "<li>" + tr("... e altri {n}", n=len(voci) - 200) + "</li>" if len(voci) > 200 else ""
        return f"<ul>{''.join(out)}{resto}</ul>"

    def cella(a, b, alto_meglio=True) -> str:
        if a == b:
            return f"<td>{b}</td>"
        meglio = (b > a) == alto_meglio
        return f"<td class='{'meglio' if meglio else 'peggio'}'>{b} <small>({b - a:+d})</small></td>"

    voto = (cella(p["sicurezza"], d["sicurezza"]) if r["cambio_sicurezza"] is not None and numero(d) == str(d["sicurezza"])
            else f"<td>{numero(d)}</td>")
    righe = (f"<tr><th>{tr('Sicurezza')}</th><td>{numero(p)}</td>{voto}</tr>"
             f"<tr><th>{tr('Probabili difetti')}</th><td>{p['difetti']}</td>{cella(p['difetti'], d['difetti'])}</tr>"
             f"<tr><th>{tr('Attivi')}</th><td>{p['attivi']}</td>{cella(p['attivi'], d['attivi'], False)}</tr>"
             + "".join(f"<tr><th>{g}</th><td>{p['per_gravita'][g]}</td>"
                       f"{cella(p['per_gravita'][g], d['per_gravita'][g], False)}</tr>" for g in GRAVITA))
    niente = "<p>" + tr("Niente.") + "</p>"
    h_peggio, h_meglio = tr("Peggiorato: {n} nuovi", n=len(c.nuovi)), tr("Migliorato: {n} risolti", n=len(c.risolti))
    esito = tr("<p>Esito: <b>{esito}</b>. {nuovi} problemi nuovi (peggiorato), {risolti} risolti (migliorato),\n"
               "{uguali} uguali. Versioni verificate in copie provvisorie, con gli stessi strumenti; la cartella del "
               "progetto non\ne' stata toccata.</p>", esito=escape(_esito(r['esito'])), nuovi=r['nuovi'],
               risolti=r['risolti'], uguali=r['uguali'])
    return f"""<!DOCTYPE html>
<html lang="{'en' if inglese() else 'it'}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>{tr("Confronto")} {escape(p['versione'])} - {escape(d['versione'])}</title>
<style>
body{{font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;color:#191919;background:#f9f9f9}}
main{{max-width:1100px;margin:0 auto;padding:24px}} h1{{font-size:20px}} h2{{font-size:16px;margin-top:24px}}
table{{border-collapse:collapse;background:#fff;border:1px solid #e7e7e7}} th,td{{padding:6px 12px;border-bottom:1px solid #e7e7e7;text-align:left}}
td{{font-variant-numeric:tabular-nums}} .meglio{{color:#006c10;font-weight:600}} .peggio{{color:#b91c1c;font-weight:600}}
small{{color:#666}} code{{background:#f3f4f6;padding:1px 5px;border-radius:4px;font-size:12px}} li{{margin:4px 0}}
.sev{{color:#fff;border-radius:4px;padding:0 6px;font-size:12px;background:#4b5563}}
.sev-critical{{background:#7f1d1d}} .sev-high{{background:#b91c1c}} .sev-medium{{background:#b45309}}
pre{{background:#0f172a;color:#e2e8f0;padding:8px;border-radius:6px;overflow:auto;font-size:12px}}
pre .hl{{background:#7c2d12;display:inline-block;width:100%}} {CSS}
</style></head><body><main>
<h1>{tr("Confronto:")} {escape(p['versione'])} &rarr; {escape(d['versione'])}</h1>
{esito}
<table><tr><th></th><th>{escape(p['versione'])}{' <small>' + escape(str(p['commit'])) + '</small>' if p['commit'] else ''}</th>
<th>{escape(d['versione'])}{' <small>' + escape(str(d['commit'])) + '</small>' if d['commit'] else ''}</th></tr>{righe}</table>
{"".join(f"<p>{escape(x)}</p>" for x in _avvisi_voto(p, d, "{versione}: {avviso}") if x)}
<h2>{h_peggio}</h2>{elenco(c.nuovi, True) if c.nuovi else niente}
<h2>{h_meglio}</h2>{elenco(c.risolti, False) if c.risolti else niente}
</main></body></html>
"""
