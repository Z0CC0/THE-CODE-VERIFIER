from django.db import connection
from django.http import JsonResponse
from django.views.decorators.http import require_GET


def righe_come_dizionari(cursor):
    colonne = [c[0] for c in cursor.description]
    return [dict(zip(colonne, riga)) for riga in cursor.fetchall()]


@require_GET
def vendite_per_regione(request):
    regione = request.GET.get("regione", "")
    anno = request.GET.get("anno", "2026")
    sql = (
        "SELECT prodotto, SUM(importo) AS totale "
        "FROM vendite WHERE regione = %s AND strftime('%%Y', data) = %s "
        "GROUP BY prodotto ORDER BY totale DESC"
    )
    with connection.cursor() as cursor:
        cursor.execute(sql, [regione, anno])
        dati = righe_come_dizionari(cursor)
    return JsonResponse({"regione": regione, "righe": dati})
