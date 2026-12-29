from django.contrib.auth import logout
from django.http import HttpResponseRedirect
from django.urls import path
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST

HOME = "/"


def next_page(request):
    target = request.POST.get("next", "")
    allowed = url_has_allowed_host_and_scheme(
        target,
        allowed_hosts={request.get_host()},
        require_https=request.is_secure(),
    )
    return target if allowed else HOME


@require_POST
def logout_user(request):
    target = next_page(request)
    logout(request)
    return HttpResponseRedirect(target)


urlpatterns = [path("logout/", logout_user, name="logout")]
