from django.contrib.auth import logout
from django.http import HttpResponseRedirect
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST


@require_POST
def esci(request):
    logout(request)
    ritorno = request.POST.get("ritorno", "/")
    if not url_has_allowed_host_and_scheme(
        ritorno,
        allowed_hosts={request.get_host()},
        require_https=request.is_secure(),
    ):
        ritorno = "/"
    return HttpResponseRedirect(ritorno)
