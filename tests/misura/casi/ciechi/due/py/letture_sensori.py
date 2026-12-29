import re
import sqlite3

from django.http import HttpRequest, HttpResponseBadRequest, JsonResponse
from django.urls import path
from django.views.decorators.http import require_GET

PERIODO = re.compile(r"(20[0-9]{2})_(0[1-9]|1[0-2])")


def tabella_del_periodo(valore):
    trovato = PERIODO.fullmatch(valore)
    if trovato is None:
        return False, "periodo non valido"
    return True, "letture_" + trovato.group(1) + "_" + trovato.group(2)


@require_GET
def letture(request: HttpRequest):
    ok, esito = tabella_del_periodo(request.GET.get("periodo", ""))
    if not ok:
        return HttpResponseBadRequest(esito)
    conn = sqlite3.connect("sensori.db")
    try:
        righe = conn.execute("SELECT sensore, valore FROM " + esito + " LIMIT 500").fetchall()
    finally:
        conn.close()
    return JsonResponse({"letture": righe})


urlpatterns = [path("letture/", letture)]
