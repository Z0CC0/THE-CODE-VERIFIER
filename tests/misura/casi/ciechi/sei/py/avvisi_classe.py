"""Prepara gli avvisi per le famiglie a partire dal testo scritto in segreteria."""
import html
from datetime import date

from aiohttp import web
from jinja2 import Environment, TemplateError

ambiente = Environment(autoescape=True)

CORNICE = """<article class="avviso">
<h1>{oggetto}</h1>
<p>Alle famiglie della classe {{{{ classe }}}}</p>
<div>{testo}</div>
<footer>{{{{ data.strftime("%d/%m/%Y") }}}} - La segreteria</footer>
</article>"""


def prepara_modello(oggetto: str, testo: str):
    paragrafi = "".join(
        f"<p>{html.escape(riga)}</p>" for riga in testo.splitlines() if riga.strip()
    )
    return ambiente.from_string(
        CORNICE.format(oggetto=html.escape(oggetto), testo=paragrafi)
    )


async def crea_avvisi(request: web.Request) -> web.Response:
    dati = await request.json()
    classi = [str(c) for c in dati.get("classi", [])][:40]
    try:
        modello = prepara_modello(str(dati["oggetto"]), str(dati["testo"]))
        avvisi = {c: modello.render(classe=c, data=date.today()) for c in classi}
    except KeyError as errore:
        raise web.HTTPBadRequest(reason=f"Manca il campo {errore.args[0]}")
    except TemplateError:
        raise web.HTTPBadRequest(reason="Testo non valido")
    return web.json_response(avvisi)


app = web.Application()
app.router.add_post("/avvisi", crea_avvisi)
