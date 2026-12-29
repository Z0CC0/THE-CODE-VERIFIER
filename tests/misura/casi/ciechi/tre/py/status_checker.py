import requests
from flask import Flask, jsonify, request
from marshmallow import Schema, ValidationError, fields, validate

app = Flask(__name__)


class CheckSchema(Schema):
    service = fields.String(
        required=True,
        validate=validate.OneOf(["billing", "catalog", "search"]),
    )
    deep = fields.Boolean(load_default=False)


check_schema = CheckSchema()


@app.errorhandler(ValidationError)
def invalid_payload(error):
    return jsonify(errors=error.messages), 400


@app.post("/checks")
def run_check():
    data = check_schema.load(request.get_json())
    page = "health/deep" if data["deep"] else "health"
    url = f"https://{data['service']}.internal.example.com/{page}"
    try:
        response = requests.get(url, timeout=5, allow_redirects=False)
    except requests.RequestException:
        return jsonify(service=data["service"], up=False)
    return jsonify(service=data["service"], up=response.ok)
