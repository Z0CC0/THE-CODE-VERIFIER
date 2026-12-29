import os

from django.conf import settings
from django.http import FileResponse, Http404


def pulisci(nome):
    return nome.replace("../", "").replace("..\\", "")


def apri_documento(request):
    nome = request.GET.get("doc")
    if not nome:
        raise Http404("documento mancante")
    percorso = os.path.join(settings.MEDIA_ROOT, "documenti", pulisci(nome))
    if not os.path.exists(percorso):
        raise Http404("documento inesistente")
    return FileResponse(open(percorso, "rb"))
