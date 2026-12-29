import os

from django.conf import settings
from django.http import JsonResponse
from django.urls import path
from django.views.decorators.http import require_POST


@require_POST
def importa(request):
    documento = request.FILES.get("documento")
    if documento is None or documento.size > 5_000_000:
        return JsonResponse({"errore": "file mancante o troppo grande"}, status=400)

    cartella = os.path.join(settings.MEDIA_ROOT, "importati")
    os.makedirs(cartella, exist_ok=True)
    destinazione = os.path.join(cartella, request.POST.get("nome") or documento.name)

    with open(destinazione, "wb") as uscita:
        for blocco in documento.chunks():
            uscita.write(blocco)
    return JsonResponse({"salvato": os.path.basename(destinazione)}, status=201)


urlpatterns = [path("documenti/importa/", importa)]
