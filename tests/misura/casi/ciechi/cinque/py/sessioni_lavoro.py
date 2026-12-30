"""Ripristina una sessione di lavoro esportata dal client da tavolo."""
import base64
import binascii
import io
import pickle

import tornado.web

MODULI_AMMESSI = {"builtins", "collections", "datetime", "decimal"}


class LettoreSessione(pickle.Unpickler):
    """Accetta solo i tipi della libreria standard che il client usa davvero."""

    def find_class(self, module, name):
        if module.split(".")[0] not in MODULI_AMMESSI:
            raise pickle.UnpicklingError(f"tipo non ammesso: {module}.{name}")
        return super().find_class(module, name)


def apri_sessione(testo):
    contenuto = base64.b64decode(testo, validate=True)
    return LettoreSessione(io.BytesIO(contenuto)).load()


class SessioneHandler(tornado.web.RequestHandler):
    def post(self):
        try:
            sessione = apri_sessione(self.get_body_argument("sessione"))
        except (binascii.Error, pickle.UnpicklingError, EOFError):
            raise tornado.web.HTTPError(400, "sessione illeggibile")
        if not isinstance(sessione, dict):
            raise tornado.web.HTTPError(400, "sessione illeggibile")
        self.write({
            "documenti": len(sessione.get("documenti", [])),
            "salvata": str(sessione.get("salvata", "")),
        })


def crea_app():
    return tornado.web.Application([(r"/sessioni/importa", SessioneHandler)])
