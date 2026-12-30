"""Caricamento delle planimetrie di un museo (un archivio zip per piano)."""
import shutil
import zipfile
from pathlib import Path

from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.shortcuts import get_object_or_404
from django.views.decorators.http import require_POST

from musei.models import Museo, Planimetria


def cartella_museo(museo):
    cartella = Path(settings.MEDIA_ROOT) / "planimetrie" / str(museo.pk)
    cartella.mkdir(parents=True, exist_ok=True)
    return cartella


def scompatta(archivio, cartella):
    salvati = []
    with zipfile.ZipFile(archivio) as contenuto:
        for voce in contenuto.infolist():
            if voce.is_dir():
                continue
            destinazione = cartella / voce.filename
            destinazione.parent.mkdir(parents=True, exist_ok=True)
            with contenuto.open(voce) as origine, destinazione.open("wb") as uscita:
                shutil.copyfileobj(origine, uscita)
            salvati.append(voce.filename)
    return salvati


@login_required
@require_POST
def carica_planimetrie(request, museo_id):
    museo = get_object_or_404(Museo, pk=museo_id, curatori=request.user)
    file = request.FILES.get("archivio")
    if file is None:
        return JsonResponse({"errore": "archivio mancante"}, status=400)
    nomi = scompatta(file, cartella_museo(museo))
    Planimetria.objects.bulk_create(
        [Planimetria(museo=museo, file=nome) for nome in nomi]
    )
    return JsonResponse({"museo": museo.pk, "file": len(nomi)}, status=201)
