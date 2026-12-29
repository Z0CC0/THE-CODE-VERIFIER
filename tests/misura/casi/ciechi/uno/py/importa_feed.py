import ipaddress
import socket
from urllib.parse import urlparse

import requests
from django.http import HttpResponseBadRequest, JsonResponse


def is_public(url):
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    address = ipaddress.ip_address(socket.gethostbyname(parsed.hostname))
    return address.is_global


def import_feed(request):
    feed_url = request.GET.get("feed", "")
    if not is_public(feed_url):
        return HttpResponseBadRequest("feed not allowed")
    response = requests.get(feed_url, timeout=8)
    return JsonResponse({"length": len(response.content), "preview": response.text[:800]})
