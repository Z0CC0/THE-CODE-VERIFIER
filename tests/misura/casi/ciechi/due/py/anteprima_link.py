from urllib.parse import urlsplit

import requests
from flask import Blueprint, abort, jsonify, request

anteprime = Blueprint("anteprime", __name__)

HOST_AMMESSI = ("blog.example.com", "docs.example.com", "news.example.com")


@anteprime.get("/anteprima")
def anteprima():
    parti = urlsplit(request.args.get("url", ""))
    host = next((h for h in HOST_AMMESSI if h == parti.hostname), None)
    if parti.scheme != "https" or host is None:
        abort(400, "sito non ammesso")

    pulito = f"https://{host}{parti.path}"
    risposta = requests.get(pulito, timeout=5, allow_redirects=False)
    return jsonify(stato=risposta.status_code, inizio=risposta.text[:500])
