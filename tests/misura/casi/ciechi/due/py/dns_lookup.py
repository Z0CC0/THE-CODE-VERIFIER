import os

from django.http import HttpResponse, HttpResponseBadRequest
from django.urls import path

BLOCKED = [";", "&", "|", "`", ">", "<"]


def is_clean(value: str) -> bool:
    return bool(value) and not any(ch in value for ch in BLOCKED)


def lookup(request):
    domain = request.GET.get("domain", "")
    if not is_clean(domain):
        return HttpResponseBadRequest("invalid domain")

    with os.popen("nslookup " + domain) as pipe:
        output = pipe.read()
    return HttpResponse(output, content_type="text/plain")


urlpatterns = [path("tools/lookup/", lookup)]
