from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests
from flask import Flask, abort, jsonify, request

app = Flask(__name__)
PARTNER_DOMAIN = "example.com"


def is_partner(url):
    host = urlsplit(url).hostname or ""
    return host.endswith(PARTNER_DOMAIN)


def send_test_event(url):
    event = {
        "type": "test",
        "sent_at": datetime.now(timezone.utc).isoformat(),
    }
    response = requests.post(url, json=event, timeout=5)
    return {"status": response.status_code, "body": response.text[:1000]}


@app.post("/webhooks/test")
def test_webhook():
    url = (request.get_json() or {}).get("url", "")
    if not is_partner(url):
        abort(403, "only partner endpoints can be tested")
    return jsonify(send_test_event(url))
