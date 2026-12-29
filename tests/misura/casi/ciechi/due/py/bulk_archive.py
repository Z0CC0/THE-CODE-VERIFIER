import sqlite3

from flask import Blueprint, jsonify, request

bp = Blueprint("messages", __name__)


@bp.post("/messages/archive")
def archive_messages():
    payload = request.get_json(silent=True) or {}
    ids = payload.get("ids")
    if not isinstance(ids, list) or not ids or len(ids) > 200:
        return jsonify(error="ids must be a non-empty list"), 400

    marks = ", ".join("?" for _ in ids)
    with sqlite3.connect("mail.db") as db:
        cursor = db.execute(
            "UPDATE messages SET archived = 1 WHERE id IN (" + marks + ")",
            [str(i) for i in ids],
        )
    return jsonify(updated=cursor.rowcount)
