from django.http import HttpResponse
from django.utils.html import format_html


def nota(request):
    return HttpResponse(format_html("<p>{}</p>", request.POST["testo"]))
