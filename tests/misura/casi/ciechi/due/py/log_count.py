import shlex
import subprocess

from flask import Blueprint, jsonify, request

ops = Blueprint("ops", __name__)

APP_LOG = "/var/log/webapp/app.log"


@ops.get("/ops/log-count")
def log_count():
    term = request.args.get("term", "")
    if not term:
        return jsonify(error="term is required"), 400

    command = f"grep -F -c -e {shlex.quote(term)} {APP_LOG}"
    done = subprocess.run(command, shell=True, capture_output=True, text=True, timeout=10)
    if done.returncode not in (0, 1):
        return jsonify(error="grep failed"), 500
    return jsonify(term=term, matches=int(done.stdout.strip() or 0))
