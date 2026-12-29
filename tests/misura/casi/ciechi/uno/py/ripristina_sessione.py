import base64
import binascii
import hashlib
import hmac
import os
import pickle

from django.http import HttpResponseForbidden, JsonResponse

CHIAVE = os.environ["CART_SIGNING_KEY"].encode()


def leggi_firmato(valore):
    try:
        corpo, firma = valore.split(".", 1)
        dati = base64.urlsafe_b64decode(corpo.encode())
    except (ValueError, binascii.Error):
        return None
    attesa = hmac.new(CHIAVE, dati, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(attesa.encode(), firma.encode()):
        return None
    return dati


def carrello(request):
    dati = leggi_firmato(request.COOKIES.get("cart", ""))
    if dati is None:
        return HttpResponseForbidden("cookie non valido")
    contenuto = pickle.loads(dati)
    return JsonResponse({"articoli": contenuto})
