"""Disponibilita' a magazzino per un gruppo di codici articolo."""
from django.db import connection
from django.http import JsonResponse
from django.views.decorators.http import require_GET

CODICI_MASSIMI = 100

BASE = """
    SELECT a.codice, a.descrizione, SUM(g.quantita) AS pezzi
    FROM articoli a
    JOIN giacenze g ON g.articolo_id = a.id
    WHERE a.visibile = %s AND a.codice IN ({segnaposti})
    GROUP BY a.codice, a.descrizione
    ORDER BY a.codice
"""


def righe_come_dizionari(cursore):
    nomi = [colonna[0] for colonna in cursore.description]
    return [dict(zip(nomi, riga)) for riga in cursore.fetchall()]


def giacenze_per(codici):
    segnaposti = ", ".join("%s" for _ in codici)
    interrogazione = BASE.format(segnaposti=segnaposti)
    with connection.cursor() as cursore:
        cursore.execute(interrogazione, [True, *codici])
        return righe_come_dizionari(cursore)


@require_GET
def disponibilita(request):
    codici = [c.strip() for c in request.GET.getlist("codice") if c.strip()]
    if not codici:
        return JsonResponse({"articoli": []})
    if len(codici) > CODICI_MASSIMI:
        return JsonResponse({"errore": "troppi codici"}, status=400)
    trovati = giacenze_per(codici)
    presenti = {articolo["codice"] for articolo in trovati}
    mancanti = [codice for codice in codici if codice not in presenti]
    return JsonResponse({"articoli": trovati, "sconosciuti": mancanti})
