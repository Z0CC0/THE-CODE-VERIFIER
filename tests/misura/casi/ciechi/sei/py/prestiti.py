"""Viste dei prestiti della biblioteca scolastica."""
from datetime import timedelta

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import HttpResponseRedirect
from django.shortcuts import get_object_or_404
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST

from biblioteca.models import Prestito

PROROGHE_MASSIME = 2


def indirizzo_di_ritorno(request):
    richiesto = request.POST.get("next") or request.headers.get("Referer", "")
    if url_has_allowed_host_and_scheme(
        richiesto,
        allowed_hosts={request.get_host()},
        require_https=request.is_secure(),
    ):
        return richiesto
    return reverse("biblioteca:miei-prestiti")


@login_required
@require_POST
def proroga(request, prestito_id):
    prestito = get_object_or_404(
        Prestito, pk=prestito_id, socio__utente=request.user, restituito=False
    )
    if prestito.proroghe >= PROROGHE_MASSIME:
        messages.warning(request, "Hai gia' usato tutte le proroghe.")
    else:
        prestito.scadenza += timedelta(days=15)
        prestito.proroghe += 1
        prestito.save(update_fields=["scadenza", "proroghe"])
        messages.success(request, "Prestito prorogato di 15 giorni.")
    return HttpResponseRedirect(indirizzo_di_ritorno(request))
