from django.http import HttpResponse
from django.utils.safestring import mark_safe


def nota(request):
    testo = mark_safe("<p>" + request.POST["testo"] + "</p>")
    return HttpResponse(testo)
