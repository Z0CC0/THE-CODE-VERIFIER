"""Strumento interno `compose`: le impostazioni pericolose dei file Docker Compose.

Un servizio di compose decide quanto il contenitore e' separato dal computer che lo ospita.
Si guarda, servizio per servizio:

- `privileged: true`, `cap_add` con ALL o SYS_ADMIN, `security_opt` con seccomp o apparmor
  `unconfined`: il contenitore puo' uscire verso il computer;
- il socket di Docker montato (`/var/run/docker.sock`): chi comanda il contenitore comanda
  Docker, quindi il computer;
- `network_mode`, `pid` o `ipc` a `host`: niente separazione di rete o di processi;
- porte di database (Postgres, MySQL, Redis, MongoDB...) pubblicate senza indirizzo, quindi su
  tutte le interfacce e non solo su 127.0.0.1;
- password e chiavi scritte in chiaro in `environment` invece che in un file `.env` o nei
  `secrets`.

Il file si legge riga per riga seguendo il rientro (niente libreria YAML): ancore e testi su
piu' righe non si seguono.
"""

from __future__ import annotations

import re
from pathlib import Path

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.tools.base import Tool
from tcv.tools.sorgente import leggi, pulito_yaml, righe_yaml
from tcv.lingua import M_, N_, tr, tr_n

# porte dei database e dei servizi che di solito non hanno una password di serie
_PORTE_DB = {"5432": "PostgreSQL", "3306": "MySQL", "33060": "MySQL", "27017": "MongoDB", "6379": "Redis",
             "9200": "Elasticsearch", "9300": "Elasticsearch", "11211": "Memcached", "5984": "CouchDB",
             "8086": "InfluxDB", "9042": "Cassandra", "2379": "etcd", "1433": "SQL Server", "1521": "Oracle",
             "5672": "RabbitMQ", "15672": "RabbitMQ", "9000": "MinIO", "8529": "ArangoDB", "7687": "Neo4j",
             "26257": "CockroachDB", "8123": "ClickHouse", "6333": "Qdrant", "19530": "Milvus"}
_NOME_SEGRETO = re.compile(r"(?i)(?:passw(?:or)?d|pwd|secret|token|api_?key|access_?key|private_?key|credential)"
                           r"(?!_?(?:file|path|length|min|max|policy|reset|hash_rounds))\b|_pass$")
_SEGNAPOSTO = re.compile(r"^(?:\$\{?[\w:?-]+\}?|changeme|change_?me|example|password|secret|xxx+|\*+|<[^>]*>|"
                         r"your[_-]?\w*|todo|none|null|true|false)$", re.IGNORECASE)
def _f(regola: str, msg: str, rel: str, riga: int, sev: Severity, cwe: str) -> Finding:
    return Finding(tool="compose", rule_id=f"compose-{regola}", message=msg, severity=sev,
                   category=Category.SECURITY, path=rel, line=riga, cwe=[cwe])


def _lista_in_riga(valore: str) -> list[str]:
    """[a, "b"] -> [a, b]"""
    if valore.startswith("[") and valore.endswith("]"):
        return [pulito_yaml(x) for x in valore[1:-1].split(",") if x.strip()]
    return []


def _porta_pubblicata(voce: str) -> tuple[str | None, str | None]:
    """'127.0.0.1:5432:5432' -> ('127.0.0.1', '5432'); '5432:5432' -> (None, '5432'); '5432' -> (None, None)."""
    voce = voce.split("/")[0]
    pezzi = voce.rsplit(":", 2) if voce.count(":") >= 2 and not voce.startswith("[") else voce.split(":")
    if voce.startswith("["):  # [::1]:5432:5432
        m = re.match(r"^\[([^\]]+)\]:(\d+(?:-\d+)?):(\d+)", voce)
        return (m.group(1), m.group(2)) if m else (None, None)
    if len(pezzi) == 3:
        return pezzi[0] or None, pezzi[1]
    if len(pezzi) == 2:
        return None, pezzi[0]
    return None, None  # solo la porta del contenitore: Docker ne sceglie una a caso, sempre su tutte le interfacce


_HOST = {"network_mode": M_("la rete"), "pid": M_("i processi"), "ipc": M_("la memoria condivisa"),
         "userns_mode": M_("gli utenti"), "uts": M_("il nome del computer")}
_CAPACITA_PERICOLOSE = ("ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH")


def _voci(nome: str, chiave: str | None, valore: str, trattino: bool) -> list[str]:
    """Le voci di una lista del servizio: scritta in riga (cap_add: [a, b]) o una per riga con il trattino."""
    return _lista_in_riga(valore) if chiave == nome else [valore] if trattino else []


def _cap_add(out: list[Finding], rel: str, n: int, servizio: str, chiave: str | None, valore: str,
             trattino: bool) -> None:
    for cap in _voci("cap_add", chiave, valore, trattino):
        if cap.upper().removeprefix("CAP_") in _CAPACITA_PERICOLOSE:
            out.append(_f("capacita", M_("il servizio {servizio} aggiunge la capacita' {cap}: con questa il "
                          "contenitore puo' uscire verso il computer che lo ospita", servizio=servizio, cap=cap), rel, n,
                          Severity.HIGH if cap.upper() in ("ALL", "SYS_ADMIN") else Severity.MEDIUM, "CWE-250"))


def _security_opt(out: list[Finding], rel: str, n: int, servizio: str, chiave: str | None, valore: str,
                  trattino: bool) -> None:
    for opz in _voci("security_opt", chiave, valore, trattino):
        if re.match(r"(?i)(?:seccomp|apparmor|label)[:=]\s*(?:unconfined|disable)", opz) or \
                re.match(r"(?i)no-new-privileges[:=]\s*false", opz):
            out.append(_f("senza-protezioni", M_("il servizio {servizio} toglie una protezione del kernel "
                          "({opz}): un difetto nel contenitore arriva piu' facilmente al computer",
                          servizio=servizio, opz=opz), rel, n,
                          Severity.MEDIUM, "CWE-693"))


def _volumi(out: list[Finding], rel: str, n: int, servizio: str, chiave: str | None, valore: str,
            trattino: bool) -> None:
    sorgente = valore.split(":")[0] if (trattino and not chiave) else valore if chiave == "source" else ""
    if re.search(r"(?:^|/)docker\.sock$|^//\./pipe/docker_engine$", sorgente):
        out.append(_f("socket-docker", M_("il servizio {servizio} monta il socket di Docker ({sorgente}): chi "
                      "comanda il contenitore comanda Docker, quindi tutto il computer", servizio=servizio,
                      sorgente=sorgente), rel, n,
                      Severity.HIGH, "CWE-250"))


def _porte(out: list[Finding], lunghe: list[tuple[str, dict[str, tuple[int, str]]]], rel: str, n: int,
           servizio: str, chiave: str | None, valore: str, trattino: bool) -> None:
    if trattino and not chiave:
        ip, porta = _porta_pubblicata(valore)
        _porta_db(out, rel, n, servizio, ip, porta)
    elif chiave:
        if trattino or not lunghe or lunghe[-1][0] != servizio:
            lunghe.append((servizio, {}))  # "- target: 5432" comincia una porta scritta per esteso
        lunghe[-1][1][chiave] = (n, valore)


def _impostazione_host(out: list[Finding], rel: str, n: int, servizio: str, chiave: str | None,
                       valore: str) -> bool:
    """privileged: true e network_mode/pid/ipc/userns_mode/uts: host scritti direttamente nel servizio."""
    if chiave == "privileged" and valore.lower() in ("true", "yes"):
        out.append(_f("privilegiato", M_("il servizio {servizio} gira con privileged: true: il contenitore vede "
                      "tutti i dispositivi e puo' prendere il controllo del computer che lo ospita",
                      servizio=servizio), rel, n,
                      Severity.HIGH, "CWE-250"))
        return True
    if chiave in _HOST and valore.lower() == "host":
        out.append(_f("host", M_("il servizio {servizio} usa {chiave}: host, quindi condivide {cosa} del "
                      "computer che lo ospita invece di averne di suoi", servizio=servizio, chiave=chiave,
                      cosa=_HOST[chiave]), rel, n,
                      Severity.MEDIUM if chiave in ("network_mode", "pid") else Severity.LOW, "CWE-653"))
        return True
    return False


_CAMPI_LISTA = {"cap_add": _cap_add, "security_opt": _security_opt, "volumes": _volumi}


def _riga_servizio(out: list[Finding], lunghe: list[tuple[str, dict[str, tuple[int, str]]]], rel: str, n: int,
                   percorso: tuple[str, ...], chiave: str | None, valore: str, trattino: bool) -> None:
    servizio = percorso[1]
    dove = percorso[2:]  # dentro il servizio
    campo = dove[0] if dove else chiave
    if not dove and _impostazione_host(out, rel, n, servizio, chiave, valore):
        return
    if campo in _CAMPI_LISTA:
        _CAMPI_LISTA[campo](out, rel, n, servizio, chiave, valore, trattino)
    elif campo == "ports":
        _porte(out, lunghe, rel, n, servizio, chiave, valore, trattino)
    elif campo == "environment":
        _ambiente(out, rel, n, servizio, chiave, valore, trattino, len(dove))


def analizza(rel: str, testo: str) -> list[Finding]:
    out: list[Finding] = []
    lunghe: list[tuple[str, dict[str, tuple[int, str]]]] = []  # porte scritte per esteso: (servizio, campi)
    for n, percorso, chiave, valore, trattino in righe_yaml(testo):
        if len(percorso) < 2 or percorso[0] != "services":
            continue
        _riga_servizio(out, lunghe, rel, n, percorso, chiave, valore, trattino)
    for servizio, campi in lunghe:
        if "published" in campi:
            n, porta = campi["published"]
            _porta_db(out, rel, n, servizio, campi.get("host_ip", (0, ""))[1] or None, porta)
    return out


def _porta_db(out: list[Finding], rel: str, n: int, servizio: str, ip: str | None, porta: str | None) -> None:
    if not porta or (ip and ip not in ("0.0.0.0", "::", "*")):  # tcv: ignore[B104] confronto, nessun ascolto
        return
    nome = _PORTE_DB.get(porta.strip("\"'"))
    if nome:
        out.append(_f("porta-aperta", M_("il servizio {servizio} pubblica la porta {porta} ({nome}) su tutte le "
                      "interfacce: chiunque raggiunga il computer (la rete di casa, un Wi-Fi pubblico, internet su "
                      "un server) arriva al database. Scrivere 127.0.0.1:{porta}:... se serve solo da questo "
                      "computer", servizio=servizio, porta=porta, nome=nome), rel, n, Severity.MEDIUM, "CWE-668"))


def _ambiente(out: list[Finding], rel: str, n: int, servizio: str, chiave: str | None, valore: str, trattino: bool,
              profondita: int) -> None:
    """environment: - NOME=valore oppure NOME: valore."""
    if trattino and not chiave and "=" in valore:
        nome, _, val = valore.partition("=")
    elif chiave and profondita == 1 and not trattino:
        nome, val = chiave, valore
    else:
        return
    val = pulito_yaml(val)
    if not _NOME_SEGRETO.search(nome) or not val or _SEGNAPOSTO.match(val) or "${" in val or val.startswith("$"):
        return
    out.append(_f("segreto-in-chiaro", M_("il servizio {servizio} ha {nome} scritto in chiaro nel file: finisce "
                  "nel repository e in docker inspect. Metterlo in un file .env (fuori dal repository) e scrivere "
                  "{nome}: ${{{nome}}}, oppure usare i secrets di compose", servizio=servizio, nome=nome), rel, n,
                  Severity.LOW, "CWE-798"))


class Compose(Tool):
    name = "compose"
    description = (N_("Interno: Docker Compose, contenitori privilegiati, socket di Docker montato, rete o processi "
                   "dell'host, porte dei database aperte a tutti, protezioni del kernel tolte, password in chiaro"))
    builtin = True
    cacheable = True

    def applicable(self, ctx: ProjectContext):
        return bool(ctx.iac.get("compose")), tr("nessun file Docker Compose")

    def relevant(self, ctx: ProjectContext) -> bool:
        return ctx.touches(list(ctx.iac.get("compose", [])))

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        out: list[Finding] = []
        file = [r for r in ctx.iac.get("compose", []) if r in set(ctx.scan_files)]
        for rel in file:
            out += analizza(rel, leggi(ctx.root / rel))
        return out, tr_n(N_("un file compose"), N_("{n} file compose"), n=len(file))
