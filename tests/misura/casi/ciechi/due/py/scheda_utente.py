from django.http import HttpResponse
from django.urls import path
from django.utils.html import format_html, format_html_join


def scheda(request):
    soprannome = request.GET.get("soprannome", "")
    interessi = request.GET.getlist("interesse")
    voci = format_html_join("", "<li>{}</li>", ((i,) for i in interessi))
    corpo = format_html(
        '<section class="scheda" data-nome="{}"><h2>{}</h2><ul>{}</ul></section>',
        soprannome,
        soprannome or "Senza nome",
        voci,
    )
    return HttpResponse(corpo)


urlpatterns = [path("profilo/anteprima/", scheda)]
