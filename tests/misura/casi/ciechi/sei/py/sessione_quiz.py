"""Quiz della visita scolastica: lo stato della partita viaggia con il client."""
import base64
import hmac
import os
import pickle
from dataclasses import dataclass, field

from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse

CHIAVE = os.environ["QUIZ_CHIAVE"].encode()
if len(CHIAVE) < 32:
    raise RuntimeError("QUIZ_CHIAVE deve avere almeno 32 caratteri")

SOLUZIONI = {1: "b", 2: "d", 3: "a", 4: "c"}


@dataclass
class Partita:
    classe: str
    risposte: dict = field(default_factory=dict)

    def punti(self) -> int:
        return sum(SOLUZIONI.get(n) == r for n, r in self.risposte.items())


def sigilla(partita: Partita) -> str:
    corpo = pickle.dumps(partita)
    return base64.urlsafe_b64encode(hmac.digest(CHIAVE, corpo, "sha256") + corpo).decode()


def apri(gettone: str) -> Partita:
    grezzo = base64.urlsafe_b64decode(gettone)
    firma, corpo = grezzo[:32], grezzo[32:]
    if not hmac.compare_digest(firma, hmac.digest(CHIAVE, corpo, "sha256")):
        raise ValueError("gettone alterato")
    return pickle.loads(corpo)


async def inizia(request):
    dati = await request.json()
    return JSONResponse({"gettone": sigilla(Partita(classe=str(dati.get("classe", ""))[:40]))})


async def rispondi(request):
    dati = await request.json()
    try:
        partita = apri(str(dati["gettone"]))
        partita.risposte[int(dati["domanda"])] = str(dati["risposta"])[:1]
    except (KeyError, ValueError, TypeError):
        raise HTTPException(400, "Richiesta non valida")
    return JSONResponse({"punti": partita.punti(), "gettone": sigilla(partita)})


app = Starlette()
app.add_route("/quiz", inizia, methods=["POST"])
app.add_route("/quiz/risposta", rispondi, methods=["POST"])
