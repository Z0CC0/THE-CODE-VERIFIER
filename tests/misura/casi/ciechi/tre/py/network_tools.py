import subprocess

from flask import Flask, jsonify, request

app = Flask(__name__)


class Diagnostics:
    def __init__(self, count=3, timeout=20):
        self.count = count
        self.timeout = timeout

    def _run(self, command):
        result = subprocess.run(
            command,
            shell=True,
            capture_output=True,
            text=True,
            timeout=self.timeout,
        )
        return {"code": result.returncode, "output": result.stdout}

    def ping(self, host):
        return self._run(f"ping -c {self.count} {host}")

    def uptime(self):
        return self._run("uptime")


diagnostics = Diagnostics()


@app.post("/tools/ping")
def ping():
    payload = request.get_json()
    return jsonify(diagnostics.ping(payload["host"]))


@app.get("/tools/uptime")
def uptime():
    return jsonify(diagnostics.uptime())
