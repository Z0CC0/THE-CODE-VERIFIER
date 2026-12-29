import subprocess

from flask import Blueprint, Flask, jsonify, request

REPOSITORY = "/srv/git/website"

history = Blueprint("history", __name__)


def read_options(args):
    return {
        "branch": args.get("branch", "main"),
        "limit": int(args.get("limit", 20)),
    }


def build_command(options):
    parts = ["git", "-C", REPOSITORY, "log", "--oneline"]
    parts.append(f"-n{options['limit']}")
    parts.append(options["branch"])
    return " ".join(parts)


def run(command):
    return subprocess.check_output(command, shell=True, text=True, timeout=15)


@history.get("/commits")
def commits():
    output = run(build_command(read_options(request.args)))
    entries = [line.split(" ", 1) for line in output.splitlines() if line]
    return jsonify([{"id": e[0], "subject": e[-1]} for e in entries])


def create_app():
    app = Flask(__name__)
    app.register_blueprint(history, url_prefix="/history")
    return app
