from django.shortcuts import redirect
from django.urls import path
from django.utils.http import url_has_allowed_host_and_scheme


def destinazione_locale(request, valore):
    return url_has_allowed_host_and_scheme(
        url=valore,
        allowed_hosts={request.get_host()},
        require_https=request.is_secure(),
    )


def continua(request):
    avanti = request.GET.get("next", "")
    if not destinazione_locale(request, avanti):
        avanti = "/pannello/"
    return redirect(avanti)


urlpatterns = [path("accesso/continua/", continua)]
