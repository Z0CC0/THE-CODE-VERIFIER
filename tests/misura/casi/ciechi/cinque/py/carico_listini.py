"""Carico dei listini dei fornitori, spediti come archivio tar."""
import shutil
import tarfile
import tempfile
from pathlib import Path

from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.views.decorators.http import require_POST

ARRIVI = Path("/srv/listini/arrivi")
PESO_ARCHIVIO = 30 * 1024 * 1024
PESO_ESTRATTO = 60 * 1024 * 1024
VOCI_MASSIME = 500


class ArchivioRifiutato(Exception):
    pass


def estrai_listini(caricato, destinazione):
    nomi, totale = [], 0
    with tarfile.open(fileobj=caricato, mode="r:") as archivio:
        for numero, voce in enumerate(archivio):
            if numero >= VOCI_MASSIME:
                raise ArchivioRifiutato("troppe voci")
            if voce.isdir():
                continue
            if not voce.isfile():
                raise ArchivioRifiutato("sono ammessi solo file normali")
            totale += voce.size
            finale = (destinazione / voce.name).resolve()
            if totale > PESO_ESTRATTO or not finale.is_relative_to(destinazione):
                raise ArchivioRifiutato(voce.name)
            finale.parent.mkdir(parents=True, exist_ok=True)
            with finale.open("wb") as uscita:
                shutil.copyfileobj(archivio.extractfile(voce), uscita)
            nomi.append(voce.name)
    return nomi


@login_required
@require_POST
def carica_listino(request):
    caricato = request.FILES.get("archivio")
    if caricato is None or caricato.size > PESO_ARCHIVIO:
        return JsonResponse({"errore": "archivio mancante o troppo grande"}, status=400)
    destinazione = Path(tempfile.mkdtemp(prefix="listino-", dir=ARRIVI)).resolve()
    try:
        nomi = estrai_listini(caricato, destinazione)
    except (ArchivioRifiutato, tarfile.TarError, OSError, ValueError):
        shutil.rmtree(destinazione, ignore_errors=True)
        return JsonResponse({"errore": "archivio rifiutato"}, status=400)
    return JsonResponse({"lotto": destinazione.name, "file": nomi})
