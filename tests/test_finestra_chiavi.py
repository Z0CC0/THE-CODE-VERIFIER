"""Le chiavi che la finestra legge ci sono davvero nelle risposte dei comandi (punto 42 della 1.1.7).

`finestra/chiavi.json` elenca, comando per comando, le chiavi delle risposte che il Rust della finestra legge (il
collaudo Rust `finestra/src/collaudi_chiavi.rs` controlla che l'elenco sia completo). Qui ogni comando si lancia
come lo lancia la finestra (`tcv run - --json` e `tcv exec ... --json`, in un processo a parte, coi nomi inglesi di
--json) su un progetto di prova controllato, e ogni chiave dell'elenco deve esserci. Senza questo, una chiave
rinominata in tcv resta vecchia nella finestra e il suo numero sparisce senza errori (`cambio_sicurezza`, 1.1.6).
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

RADICE = Path(__file__).resolve().parents[1]
ELENCO = json.loads((RADICE / "finestra" / "chiavi.json").read_text(encoding="utf-8"))


def _ambiente(casa: Path) -> dict:
    env = dict(os.environ, TCV_HOME=str(casa), PYTHONUTF8="1", TCV_TERMINALE="1", PYTHONDONTWRITEBYTECODE="1")
    env["PYTHONPATH"] = os.pathsep.join([str(RADICE / "src"), env.get("PYTHONPATH", "")]).rstrip(os.pathsep)
    for nome in ("TCV_LANG", "TCV_PROGETTI_DIR"):
        env.pop(nome, None)
    return env


class Tcv:
    """tcv lanciato come lo lancia la finestra (src/tcv.rs): Python con -P, in una cartella neutra."""

    def __init__(self, casa: Path, neutra: Path):
        self.env = _ambiente(casa)
        self.neutra = neutra

    def _lancia(self, argomenti: list[str], dati: Path | None, ingresso: str | None = None):
        cmd = [sys.executable, "-P", "-m", "tcv.cli", *argomenti]
        if dati is not None:
            cmd += ["--data", str(dati)]
        return subprocess.run(cmd, input=ingresso, capture_output=True, text=True, encoding="utf-8", env=self.env,
                              cwd=self.neutra, timeout=600)

    def esegui(self, comando: str, parametri: dict, dati: Path | None = None) -> dict:
        argomenti = ["exec", comando, "--json"] + (["--params", json.dumps(parametri)] if parametri else [])
        r = self._lancia(argomenti, dati)
        assert r.returncode == 0, f"{comando}: {r.stderr[-2000:]}"
        return json.loads(r.stdout)

    def leggi(self, righe: list[tuple[str, dict]], dati: Path) -> list[dict]:
        script = "".join(json.dumps({"id": c, "params": p}) + "\n" for c, p in righe)
        r = self._lancia(["run", "-", "--json"], dati, script)
        assert r.returncode == 0, f"{[c for c, _ in righe]}: {r.stderr[-2000:]}"
        return json.loads(r.stdout)

    def rifiuto(self, comando: str, parametri: dict, dati: Path) -> dict:
        r = self._lancia(["exec", comando, "--json", "--params", json.dumps(parametri)], dati)
        assert r.returncode != 0, r.stdout
        righe = [json.loads(x) for x in r.stderr.splitlines() if x.strip().startswith("{")]
        assert righe, r.stderr
        return righe[-1]

    def stato(self, dati: Path) -> dict:
        r = self._lancia(["status", "--json"], dati)
        assert r.returncode == 0, r.stderr
        return json.loads(r.stdout)


def mancanti(valore, percorso: str) -> bool:
    """True se `percorso` (chiavi separate da punti, [] = elementi di una lista) non c'e' in `valore`. In una lista
    basta che un elemento abbia il resto del percorso; una lista vuota non lo prova, e conta come mancante."""
    def c_e(v, pezzi: list[str]) -> bool:
        if not pezzi:
            return True
        pezzo, resto = pezzi[0], pezzi[1:]
        lista = pezzo.endswith("[]")
        nome = pezzo[:-2] if lista else pezzo
        if nome:
            if not isinstance(v, dict) or nome not in v:
                return False
            v = v[nome]
        if lista:
            return isinstance(v, list) and any(c_e(x, resto) for x in v)
        return c_e(v, resto)
    return not c_e(valore, percorso.split("."))


def test_il_controllo_dei_percorsi():
    v = {"a": [{"b": 1}, {"c": {"d": None}}], "e": []}
    assert not mancanti(v, "a[].b") and not mancanti(v, "a[].c.d")
    assert mancanti(v, "a[].x") and mancanti(v, "e[].x") and mancanti(v, "z")
    assert not mancanti([{"id": 1}], "[].id") and mancanti([], "[].id")


@pytest.fixture(scope="module")
def risposte(tmp_path_factory):
    """Le risposte vere di ogni comando di chiavi.json, su un progetto di prova controllato due volte, con un
    verdetto, una correzione da proporre e un pezzo da semplificare; e un secondo progetto, non fidato, col report rovinato."""
    base = tmp_path_factory.mktemp("chiavi")
    casa, neutra, progetto = base / "casa", base / "neutra", base / "piccolo"
    for c in (casa / "progetti", neutra, progetto):
        c.mkdir(parents=True)
    (progetto / "app.py").write_text(
        "import os\nimport subprocess\n\nimport requests\n\n\ndef lancia():\n    os.system(input())\n\n\n"
        "def calcola(x):\n    return eval(x)\n\n\ndef esegui(c):\n    subprocess.call(c, shell=True)\n\n\n"
        "def stato():\n    subprocess.run(\"git status\", shell=True)\n\n\ndef prendi(u):\n    return requests.get(u)\n\n\n"
        # un pezzo che si accorcia (gruppo simplify): return any(r.attiva for r in righe)
        "def c_e_una_attiva(righe):\n    for r in righe:\n        if r.attiva:\n            return True\n    return False\n\n\n"
        "if __name__ == \"__main__\":\n    lancia()\n    calcola(input())\n    esegui(input())\n    stato()\n    prendi(input())\n",
        encoding="utf-8")
    t = Tcv(casa, neutra)
    progetti = casa / "progetti"
    r: dict[str, object] = {}
    r["projects.add"] = t.esegui("projects.add", {"source": str(progetto)}, progetti)["data"]
    pid = r["projects.add"]["id"]
    t.esegui("projects.verify", {"project": pid, "all": True}, progetti)
    r["projects.verify"] = t.esegui("projects.verify", {"all": True}, progetti)["data"]   # tutti: anche il riepilogo
    # la finestra ricordata (la scrive la finestra quando si chiude): perche' preferences.read dia window.*
    t.esegui("preferences.change", {"window": {"x": 10, "y": 20, "width": 1600, "height": 970, "maximized": False}},
             progetti)
    lista, preferenze = t.leggi([("projects.list", {}), ("preferences.read", {})], progetti)
    r["projects.list"], r["preferences.read"] = lista["data"], preferenze["data"]
    letto, riassunto, report = t.leggi([("projects.read", {"project": pid}), ("summary.read", {"project": pid}),
                                        ("report.read", {"project": pid})], progetti)
    r["projects.read"], r["summary.read"], r["report.read"] = letto["data"], riassunto["data"], report["data"]
    dati = Path(r["projects.read"]["data_folder"])
    primi = t.leggi([("findings.list", {"status": "all"})], dati)[0]["data"]
    assert primi, "il progetto di prova deve avere dei problemi"
    scelto = next((f for f in primi if f["category"] == "security"), primi[0])
    t.esegui("verdicts.add", {"finding": scelto["id"], "verdict": "false_positive", "reason": "solo per la prova"}, dati)
    trovati, verdetti = t.leggi([("findings.list", {"status": "all"}), ("verdicts.list", {})], dati)
    r["findings.list"], r["verdicts.list"] = trovati["data"], verdetti["data"]
    dettaglio, spiegazione = t.leggi([("findings.read", {"finding": scelto["id"]}),
                                      ("findings.explain", {"finding": scelto["id"]})], dati)
    r["findings.read"], r["findings.explain"] = dettaglio["data"], spiegazione["data"]
    # uno che si puo' semplificare: la proposta (rewrite) con tutti i suoi campi. Se tcv non ne trova, l'elenco e'
    # vuoto e cade solo il controllo di queste chiavi
    corto = next((f for f in trovati["data"] if f.get("bucket") == "simplify"), None)
    r["findings.read (da semplificare)"] = (
        t.leggi([("findings.read", {"finding": corto["id"]})], dati)[0]["data"] if corto else {})
    impostazioni, correzioni = t.leggi([("settings.read", {}), ("fixes.list", {})], progetto)
    r["settings.read"], r["fixes.list"] = impostazioni["data"], correzioni["data"]
    richieste = t.leggi([("prompt.list", {})], progetti)[0]
    r["prompt.list"] = richieste["data"]
    # una richiesta con le scelte di quanto e quanti (scope, count), come «results»
    con_scelte = next(a["id"] for a in r["prompt.list"] if {f["name"] for f in a.get("fields", [])} >= {"scope", "count"})
    r["prompt.build"] = t.leggi([("prompt.build", {"activity": con_scelte, "project": pid})], progetti)[0]["data"]
    r["report.write"] = t.esegui("report.write", {"project": pid, "formats": "txt,pdf"}, progetti)["data"]
    # il report rovinato (report_unreadable): un secondo progetto, non fidato, controllato e poi col report.json rotto
    altro = base / "rovinato"
    altro.mkdir()
    (altro / "main.py").write_text("print(eval(input()))\n", encoding="utf-8")
    rid = t.esegui("projects.add", {"source": str(altro), "untrusted": True}, progetti)["data"]["id"]
    t.esegui("projects.verify", {"project": rid, "all": True}, progetti)
    dati_rovinato = Path(t.leggi([("projects.read", {"project": rid})], progetti)[0]["data"]["data_folder"])
    (dati_rovinato / "tcv-report" / "report.json").write_text("{rovinato", encoding="utf-8")
    r["projects.read (report rovinato)"] = t.leggi([("projects.read", {"project": rid})], progetti)[0]["data"]
    # la busta: data e text di ogni risposta, ok ed error di un rifiuto, version di tcv status
    busta = dict(preferenze)
    busta.update(t.rifiuto("verdicts.add", {"finding": scelto["id"], "verdict": "confirmed", "reason": ""}, dati))
    busta.update(t.stato(neutra))
    r["(busta)"] = busta
    return r


@pytest.mark.parametrize("comando", sorted(c for c in ELENCO if not c.startswith("_")))
def test_le_chiavi_lette_dalla_finestra_ci_sono(risposte, comando):
    assert comando in risposte, f"il collaudo non lancia {comando}: aggiungilo a risposte()"
    via = [p for p in ELENCO[comando] if mancanti(risposte[comando], p)]
    assert not via, f"{comando}: la finestra legge {via}, che la risposta non ha"


def test_la_chiave_vecchia_della_variazione_non_c_e_piu(risposte):
    """Il difetto della 1.1.6: la finestra leggeva cambio_sicurezza, la risposta ha security_change."""
    assert "security_change" in risposte["projects.read"]
    assert "cambio_sicurezza" not in risposte["projects.read"]
