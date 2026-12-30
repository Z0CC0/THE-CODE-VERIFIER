"""API per riprendere una simulazione salvata dal notebook."""
from dataclasses import dataclass, field

import jsonpickle
from fastapi import FastAPI, Request

app = FastAPI(title="Simulazioni")


@dataclass
class Simulazione:
    nome: str
    passi: int = 0
    parametri: dict = field(default_factory=dict)

    def avanza(self, quanti: int) -> None:
        self.passi += quanti


class Registro:
    def __init__(self) -> None:
        self._attive: dict[str, Simulazione] = {}

    def riprendi(self, testo: str) -> Simulazione:
        simulazione = jsonpickle.decode(testo)
        self._attive[simulazione.nome] = simulazione
        return simulazione

    def elenco(self) -> list[str]:
        return sorted(self._attive)


registro = Registro()


@app.post("/simulazioni/riprendi")
async def riprendi(request: Request):
    corpo = await request.body()
    simulazione = registro.riprendi(corpo.decode("utf-8"))
    simulazione.avanza(1)
    return {"nome": simulazione.nome, "passi": simulazione.passi}


@app.get("/simulazioni")
async def elenco():
    return {"attive": registro.elenco()}
