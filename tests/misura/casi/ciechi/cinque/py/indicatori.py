"""Viste Django per gli indicatori di bilancio."""
import math

from django.http import Http404, JsonResponse
from django.views.decorators.http import require_GET

FORMULE = {
    "margine": ("ricavi, costi", "(ricavi - costi) / ricavi * 100"),
    "rotazione": ("ricavi, scorte", "ricavi / scorte"),
    "indebitamento": ("debiti, capitale", "debiti / (debiti + capitale)"),
    "liquidita": ("cassa, crediti, debiti", "(cassa + crediti) / debiti"),
}


class Indicatore:
    def __init__(self, nome):
        try:
            campi, self.espressione = FORMULE[nome]
        except KeyError:
            raise Http404("indicatore inesistente")
        self.campi = [campo.strip() for campo in campi.split(",")]

    def leggi(self, parametri):
        valori = {}
        for campo in self.campi:
            numero = float(parametri.get(campo, ""))
            if not math.isfinite(numero):
                raise ValueError(campo)
            valori[campo] = numero
        return valori

    def valuta(self, valori):
        return eval(self.espressione, {"__builtins__": {}}, valori)


@require_GET
def calcola_indicatore(request, nome):
    indicatore = Indicatore(nome)
    try:
        risultato = indicatore.valuta(indicatore.leggi(request.GET))
    except (ValueError, ArithmeticError):
        return JsonResponse({"errore": "valori non validi"}, status=400)
    if not math.isfinite(risultato):
        return JsonResponse({"errore": "risultato fuori scala"}, status=400)
    return JsonResponse({"indicatore": nome, "valore": risultato})
