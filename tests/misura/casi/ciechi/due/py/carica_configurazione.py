import yaml
from django.http import JsonResponse
from django.urls import path
from django.views.decorators.http import require_POST


@require_POST
def carica_configurazione(request):
    try:
        configurazione = yaml.safe_load(request.body.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError):
        return JsonResponse({"errore": "YAML non valido"}, status=400)

    if not isinstance(configurazione, dict) or "passi" not in configurazione:
        return JsonResponse({"errore": "manca la chiave passi"}, status=400)

    passi = configurazione["passi"]
    return JsonResponse({"passi": len(passi) if isinstance(passi, list) else 0})


urlpatterns = [path("flussi/configurazione/", carica_configurazione)]
