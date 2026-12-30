"""Avvisi dell'area riservata: segna come letto e torna alla pagina di prima."""
from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import HttpResponseRedirect
from django.shortcuts import get_object_or_404
from django.urls import reverse
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.views import View

from .models import Avviso


class RitornoMixin:
    campo_ritorno = "torna_a"

    def pagina_di_ritorno(self):
        richiesta = self.request.POST.get(self.campo_ritorno, "")
        ammessa = url_has_allowed_host_and_scheme(
            url=richiesta,
            allowed_hosts={self.request.get_host()},
            require_https=self.request.is_secure(),
        )
        return richiesta if ammessa else reverse("avvisi:elenco")


class SegnaLetto(LoginRequiredMixin, RitornoMixin, View):
    http_method_names = ["post"]

    def post(self, request, pk):
        avviso = get_object_or_404(Avviso, pk=pk, destinatario=request.user)
        if avviso.letto_il is None:
            avviso.letto_il = timezone.now()
            avviso.save(update_fields=["letto_il"])
        return HttpResponseRedirect(self.pagina_di_ritorno())
