import re
import subprocess

from flask import Blueprint, abort, jsonify, request

video = Blueprint("video", __name__)

NOME_VALIDO = re.compile(r"[\w-]+\.(mp4|mov|avi)")


@video.post("/video/converti")
def converti():
    nome = request.form.get("file", "")
    if not NOME_VALIDO.match(nome):
        abort(400, "nome file non valido")

    comando = f"ffmpeg -y -i /srv/video/in/{nome} -vcodec libx264 /srv/video/out/output.mp4"
    esito = subprocess.run(comando, shell=True, capture_output=True, timeout=600)
    return jsonify(ok=esito.returncode == 0)
