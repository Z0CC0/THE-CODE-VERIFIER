from django.http import HttpResponse
from django.template import Context, Template

PAGINA = Template(
    """<!doctype html>
<title>Risultati</title>
<form><input name="q" value="{{ termine }}"><button>Cerca</button></form>
<h2>Risultati per "{{ termine }}"</h2>
<ul>{% for voce in voci %}<li>{{ voce }}</li>{% empty %}<li>Nessun risultato</li>{% endfor %}</ul>
"""
)

ARTICOLI = ["Lampada da tavolo", "Sedia in legno", "Libreria modulare"]


def ricerca(request):
    termine = request.GET.get("q", "")
    voci = [a for a in ARTICOLI if termine.lower() in a.lower()]
    return HttpResponse(PAGINA.render(Context({"termine": termine, "voci": voci})))
