"""Ricerca approssimata dei manufatti (serve l'estensione pg_trgm)."""
from django.db.models import FloatField, Q
from django.db.models.expressions import RawSQL
from django.http import JsonResponse
from django.views import View

from collezioni.models import Manufatto


class RicercaManufatti(View):
    soglia = 0.2
    per_pagina = 30

    def interrogazione(self, testo, epoca):
        vicinanza = RawSQL(
            "GREATEST(similarity(nome, %s), similarity(provenienza, %s))",
            (testo, testo),
            output_field=FloatField(),
        )
        manufatti = Manufatto.objects.filter(pubblico=True).annotate(vicinanza=vicinanza)
        condizione = Q(vicinanza__gt=self.soglia) | Q(inventario__iexact=testo)
        if epoca:
            condizione &= Q(epoca__slug=epoca)
        return manufatti.filter(condizione).order_by("-vicinanza", "pk")

    def get(self, request):
        testo = request.GET.get("q", "").strip()[:80]
        if len(testo) < 3 or "\x00" in testo:
            return JsonResponse({"errore": "scrivi almeno tre lettere"}, status=400)
        righe = self.interrogazione(testo, request.GET.get("epoca", "")[:40])
        return JsonResponse({
            "ricerca": testo,
            "manufatti": list(
                righe.values("inventario", "nome", "provenienza", "vicinanza")[: self.per_pagina]
            ),
        })
