from django.db import models
from django.http import HttpResponseBadRequest, JsonResponse


class Ticket(models.Model):
    title = models.CharField(max_length=200)
    priority = models.IntegerField(default=3)
    closed = models.BooleanField(default=False)

    class Meta:
        app_label = "helpdesk"


def open_tickets(request):
    priority = request.GET.get("priority", "3")
    strict = request.GET.get("strict") == "1"

    if strict and not priority.isdigit():
        return HttpResponseBadRequest("priority must be a number")

    qs = Ticket.objects.filter(closed=False).extra(where=[f"priority <= {priority}"])
    return JsonResponse({"tickets": list(qs.values("id", "title", "priority"))})
