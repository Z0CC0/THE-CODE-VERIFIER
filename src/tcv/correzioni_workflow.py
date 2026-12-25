"""Correzioni dei workflow di GitHub che hanno una sola soluzione sicura.

- `template-injection`: `${{ github.event.issue.title }}` dentro `run:` viene incollato nello script prima che
  la shell lo legga, quindi un titolo come `"; curl ... | sh #` diventa un comando. Si sposta il valore in una
  variabile d'ambiente del passo (`env:`) e lo script la legge come variabile: stesso valore, mai eseguito.
- `permessi-workflow`: un workflow senza `permissions:` riceve i permessi predefiniti del repository (a volte
  scrittura su tutto). Si scrive il minimo che serve a cio' che il workflow fa, letto dai passi.
"""

from __future__ import annotations

import re

from tcv.lingua import N_, tr

# contesti che chi apre una issue o una pull request puo' scegliere (o che arrivano da passi e input)
_PERICOLOSI = re.compile(r"\b(?:github\.event\.|github\.head_ref\b|inputs\.|steps\.[\w-]+\.outputs\.|"
                         r"needs\.[\w-]+\.outputs\.|github\.event\[)")
_ESPRESSIONE = re.compile(r"\$\{\{\s*(?P<expr>.+?)\s*\}\}")
_RUN = re.compile(r"^(?P<ind>\s*)(?P<dash>-\s+)?run:\s*(?P<val>.*)$")
_BLOCCO = re.compile(r"^[|>][+-]?\d*\s*(?:#.*)?$")


def _rientro(riga: str) -> int:
    return len(riga) - len(riga.lstrip())


def _passo(righe: list[str], i: int, chiave: int) -> tuple[int, int]:
    """Inizio e fine (esclusa) del passo che contiene la riga i, le cui chiavi hanno rientro `chiave`."""
    inizio = i
    while inizio >= 0:
        r = righe[inizio]
        m = re.match(r"^(\s*)(-\s+)", r)
        if m and len(m.group(1)) + len(m.group(2)) == chiave:
            break
        if r.strip() and _rientro(r) < chiave and not r.lstrip().startswith("#"):
            return i, i + 1  # struttura che non capisco
        inizio -= 1
    fine = i + 1
    while fine < len(righe) and (not righe[fine].strip() or _rientro(righe[fine]) >= chiave):
        fine += 1
    return max(inizio, 0), fine


def _shell(righe: list[str], inizio: int, fine: int, chiave: int, job: tuple[int, int]) -> str | None:
    """La shell del passo: quella scritta nel passo, poi quella dei `defaults` del job o del file, poi quella del
    sistema del job (`runs-on`). None se non si puo' sapere (runs-on da un'espressione o da una matrice)."""
    for k in range(inizio, fine):
        m = re.match(r"^\s*(?:-\s+)?shell:\s*['\"]?([\w-]+)", righe[k])
        if m and (_rientro(righe[k]) == chiave or k == inizio):
            return m.group(1)

    def dai_defaults(da: int, a: int) -> str | None:
        for k in range(da, a):
            if re.match(r"^\s*defaults:\s*(?:#.*)?$", righe[k]):
                for r in righe[k + 1:min(a, k + 6)]:
                    m = re.match(r"^\s+shell:\s*['\"]?([\w-]+)", r)
                    if m:
                        return m.group(1)
        return None
    a, b = job
    shell = dai_defaults(a, b)
    if shell is None:
        cima = next((k for k, r in enumerate(righe) if re.match(r"^defaults:", r)), None)
        shell = dai_defaults(cima, cima + 1) if cima is not None else None
    if shell:
        return shell
    runs_on = next((m.group(1) for r in righe[a:b] if (m := re.match(r"^\s+runs-on:\s*(.+?)\s*(?:#.*)?$", r))), None)
    if runs_on is None or "${{" in runs_on:
        return None
    return "pwsh" if "windows" in runs_on.lower() else "bash"


def _nome(expr: str, usati: set[str]) -> str:
    m = re.search(r"[A-Za-z_][\w.-]*(?:\[[^\]]*\])?(?:\.[\w-]+)*", expr)
    parti = [p for p in re.split(r"[.\[\]'\"]+", m.group(0) if m else "valore")
             if p and p not in ("github", "event", "outputs", "inputs", "steps", "needs")]
    base = re.sub(r"[^A-Za-z0-9]+", "_", "_".join(parti[-2:]) or "VALORE").strip("_").upper()
    if base[:1].isdigit():
        base = "V_" + base
    nome, n = base, 2
    while nome in usati:
        nome, n = f"{base}_{n}", n + 1
    return nome


def _dentro(riga: str, pos: int, apice: str) -> bool:
    """La posizione pos e' dentro una stringa con quell'apice? (conta gli apici prima, senza quelli sfuggiti)."""
    prima = riga[:pos]
    if apice == '"':
        prima = prima.replace('\\"', "")
    return prima.count(apice) % 2 == 1


def _corpo_run(righe: list[str], i: int, fine: int, chiave: int, val: str) -> tuple[list[int], int]:
    """Le righe dello script di `run:` alla riga i (la riga stessa, o il blocco | o > che segue) e l'ultima."""
    if not _BLOCCO.match(val):
        return [i], i
    corpo = [i + 1 + k for k, r in enumerate(righe[i + 1:fine]) if not r.strip() or _rientro(r) > chiave]
    ultimo = i
    for k in range(i + 1, fine):
        if righe[k].strip() and _rientro(righe[k]) <= chiave:
            break
        ultimo = k
    return [k for k in corpo if k <= ultimo], ultimo


def _riga_env(righe: list[str], inizio: int, fine: int, chiave: int) -> int | None:
    """La riga `env:` del passo, se c'e' gia'."""
    return next((k for k in range(inizio, fine)
                 if re.match(rf"^\s{{{chiave}}}env:\s*(?:#.*)?$", righe[k])
                 or (k == inizio and re.match(r"^\s*-\s+env:\s*(?:#.*)?$", righe[k]))), None)


def _env_su_una_riga(righe: list[str], inizio: int, fine: int, chiave: int) -> bool:
    return any(re.match(rf"^\s{{{chiave}}}env:\s*\S", righe[k]) and not righe[k].split("env:", 1)[1].strip()
               .startswith("#") for k in range(inizio, fine))


def _env_esistenti(righe: list[str], env_riga: int | None, fine: int, chiave: int) -> dict[str, str]:
    esistenti: dict[str, str] = {}
    if env_riga is None:
        return esistenti
    for k in range(env_riga + 1, fine):
        mm = re.match(r"^\s+([A-Za-z_]\w*):\s*(.*?)\s*$", righe[k])
        if not mm or _rientro(righe[k]) <= chiave:
            break
        esistenti[mm.group(1)] = mm.group(2)
    return esistenti


class _Env:
    """Le variabili d'ambiente del passo: quelle gia' scritte e quelle da aggiungere, una per espressione."""

    def __init__(self, esistenti: dict[str, str]):
        self.esistenti = esistenti
        self.usati = set(esistenti)
        self.nuove: dict[str, str] = {}
        self.per_espressione: dict[str, str] = {}

    def nome(self, expr: str) -> str:
        valore = "${{ " + expr + " }}"
        nome = next((n for n, v in self.esistenti.items() if v.strip("'\"") == valore), None) \
            or self.per_espressione.get(expr)
        if nome is None:
            nome = _nome(expr, self.usati)
            self.usati.add(nome)
            self.nuove[nome] = valore
            self.per_espressione[expr] = nome
        return nome


def _riferimento(riga: str, pos: int, nome: str, shell: str, prima_riga: bool) -> str:
    """Come lo script legge la variabile al posto dell'espressione che sta in pos."""
    if shell in ("pwsh", "powershell"):
        return "${env:" + nome + "}"
    if _dentro(riga, pos, '"') or (prima_riga and not riga[:pos].split("run:", 1)[-1].strip()):
        # tra virgolette, o all'inizio del valore su una riga (le virgolette le leggerebbe YAML)
        return "${" + nome + "}"
    return '"${' + nome + '}"'


_MOTIVO_ENV = N_("il valore arriva allo script come variabile d'ambiente: la shell non lo esegue mai")


class _Iniezioni:
    def __init__(self, rel: str, righe: list[str], Correzione, note: list[str], blocchi: list[tuple[int, int]]):
        self.rel, self.righe, self.Correzione, self.note, self.blocchi = rel, righe, Correzione, note, blocchi

    def passo(self, i: int, m: re.Match) -> tuple[list, int]:
        """Le correzioni del passo con `run:` alla riga i e l'ultima riga del suo script."""
        righe = self.righe
        chiave = len(m.group("ind")) + (len(m.group("dash")) if m.group("dash") else 0)
        inizio, fine = _passo(righe, i, chiave)
        corpo, ultimo = _corpo_run(righe, i, fine, chiave, m.group("val"))
        righe_script = [k for k in corpo if _ESPRESSIONE.search(righe[k]) and _PERICOLOSI.search(righe[k])]
        if not righe_script:
            return [], ultimo
        job = next(((a, b) for a, b in self.blocchi if a <= i < b), (0, len(righe)))
        shell = _shell(righe, inizio, fine, chiave, job)
        if shell not in ("bash", "sh", "pwsh", "powershell"):
            self.note.append(tr("{rel}:{n}: espressione dentro run con shell {shell}: da spostare in env a mano",
                                rel=self.rel, n=i + 1, shell=shell or tr("non nota (runs-on da una matrice)")))
            return [], ultimo
        env_riga = _riga_env(righe, inizio, fine, chiave)
        if _env_su_una_riga(righe, inizio, fine, chiave):
            self.note.append(tr("{rel}:{n}: env del passo scritto su una riga: da spostare in env a mano",
                                rel=self.rel, n=i + 1))
            return [], ultimo
        env = _Env(_env_esistenti(righe, env_riga, fine, chiave))
        cambi: dict[int, str] = {}
        for k in righe_script:
            nuova = self.riscrivi(k, k == i, shell, env)
            if nuova is None:
                return [], ultimo
            cambi[k] = nuova
        return self.correzioni(cambi, env, env_riga, ultimo, chiave), ultimo

    def riscrivi(self, k: int, prima_riga: bool, shell: str, env: _Env) -> str | None:
        """La riga k con le espressioni pericolose lette da variabili; None se una e' tra apici singoli."""
        riga = self.righe[k]
        nuova, pos = "", 0
        for e in _ESPRESSIONE.finditer(riga):
            nuova += riga[pos:e.start()]
            pos = e.end()
            expr = e.group("expr")
            if not _PERICOLOSI.search(expr):
                nuova += e.group(0)
                continue
            if _dentro(riga, e.start(), "'"):
                self.note.append(tr("{rel}:{n}: ${{{{ {expr} }}}} tra apici singoli: da spostare in env a mano",
                                    rel=self.rel, n=k + 1, expr=expr))
                return None
            nuova += _riferimento(riga, e.start(), env.nome(expr), shell, prima_riga)
        return nuova + riga[pos:]

    def correzioni(self, cambi: dict[int, str], env: _Env, env_riga: int | None, ultimo: int, chiave: int) -> list:
        rel, righe, Correzione = self.rel, self.righe, self.Correzione
        motivo = tr(_MOTIVO_ENV)
        out = [Correzione(rel, k + 1, righe[k], nuova, "template-injection", motivo) for k, nuova in cambi.items()]
        sp = " " * chiave
        voci = "\n".join(f"{sp}  {n}: {v}" for n, v in env.nuove.items())
        if env_riga is not None:
            out.append(Correzione(rel, env_riga + 1, righe[env_riga], voci, "template-injection", motivo,
                                  dopo_la_riga=True))
        else:
            out.append(Correzione(rel, ultimo + 1, righe[ultimo], f"{sp}env:\n{voci}", "template-injection",
                                  motivo, dopo_la_riga=True))
        return out


def iniezioni(rel: str, righe: list[str], Correzione, note: list[str], blocchi_job) -> list:
    out = []
    lavoro = _Iniezioni(rel, righe, Correzione, note, blocchi_job(righe))
    i = 0
    while i < len(righe):
        m = _RUN.match(righe[i])
        if not m:
            i += 1
            continue
        correzioni, ultimo = lavoro.passo(i, m)
        out += correzioni
        i = ultimo + 1
    return out


# ------------------------------------------------------------------ permessi
# (cosa riconosce, permessi che servono). Le azioni ufficiali di lettura (checkout, setup-*, cache,
# upload-artifact...) non chiedono niente oltre `contents: read`.
_BISOGNI: list[tuple[str, dict[str, str]]] = [
    (r"softprops/action-gh-release|ncipollo/release-action|actions/create-release|actions/upload-release-asset"
     r"|svenstaro/upload-release-action|goreleaser/goreleaser-action|\bgh\s+release\s+(?:create|upload|edit|delete)",
     {"contents": "write"}),
    (r"\bgit\s+push\b|stefanzweifel/git-auto-commit-action|EndBug/add-and-commit|ad-m/github-push-action"
     r"|JamesIves/github-pages-deploy-action|peaceiris/actions-gh-pages", {"contents": "write"}),
    (r"peter-evans/create-pull-request|changesets/action|release-drafter/release-drafter"
     r"|googleapis/release-please-action|google-github-actions/release-please-action",
     {"contents": "write", "pull-requests": "write"}),
    (r"\bgh\s+pr\s+(?:comment|review|edit|merge|close|create)|marocchino/sticky-pull-request-comment"
     r"|thollander/actions-comment-pull-request|peter-evans/create-or-update-comment|actions/labeler",
     {"pull-requests": "write"}),
    (r"\bgh\s+issue\s+(?:create|comment|edit|close)|actions/stale|peter-evans/create-issue-from-file",
     {"issues": "write", "pull-requests": "write"}),
    (r"github/codeql-action/(?:upload-sarif|analyze|init)", {"security-events": "write", "actions": "read"}),
    (r"actions/deploy-pages", {"pages": "write", "id-token": "write"}),
    (r"actions/attest-build-provenance|actions/attest\b", {"id-token": "write", "attestations": "write"}),
    (r"aws-actions/configure-aws-credentials|google-github-actions/auth|azure/login|pypa/gh-action-pypi-publish"
     r"|npm\s+publish\s+.*--provenance|sigstore/", {"id-token": "write"}),
    (r"ghcr\.io", {"packages": "write"}),
    (r"mikepenz/action-junit-report|dorny/test-reporter", {"checks": "write"}),
    (r"EnricoMi/publish-unit-test-result-action", {"checks": "write", "pull-requests": "write"}),
    (r"Z0CC0/THE-CODE-VERIFIER@", {"pull-requests": "write", "security-events": "write"}),
]
# usi del token che TCV non sa leggere: il workflow si lascia com'e'
_TOKEN_IGNOTO = re.compile(r"actions/github-script|\bgh\s+api\b|api\.github\.com|semantic-release"
                           r"|(?:token|github-token|GITHUB_TOKEN|GH_TOKEN):\s*\$\{\{\s*(?:secrets\.GITHUB_TOKEN|github\.token)")


def _job_senza_permessi(righe: list[str], blocchi: list[tuple[int, int]]) -> list[tuple[int, int]]:
    return [(a, b) for a, b in blocchi
            if not any(re.match(r"^\s+permissions:", righe[k]) and _rientro(righe[k]) > _rientro(righe[a])
                       and _rientro(righe[k]) <= _rientro(righe[a]) + 4 for k in range(a + 1, b))]


def _da_scrivere_a_mano(rel: str, testo: str) -> str | None:
    """La nota per un workflow i cui permessi TCV non sa dedurre dai passi, o None."""
    if re.search(r"^\s*(?:-\s+)?uses:\s*['\"]?[\w.-]+/[\w.-]+(?:/[^@\s]*)?/\.github/workflows/", testo, re.M):
        return tr("{rel}: chiama un workflow riutilizzabile: i permessi li decide lui, da scrivere a mano", rel=rel)
    ignoto = _TOKEN_IGNOTO.search(testo)
    if ignoto:
        return tr("{rel}: usa il token di GitHub in un modo che TCV non sa leggere ({uso}): "
                  "permessi da scrivere a mano", rel=rel, uso=ignoto.group(0).strip())
    return None


def _permessi_che_servono(testo: str) -> dict[str, str]:
    serve = {"contents": "read"}
    for regola, permesso in _BISOGNI:
        if re.search(regola, testo):
            for k, v in permesso.items():
                if serve.get(k) != "write":
                    serve[k] = v
    return serve


def permessi(rel: str, righe: list[str], Correzione, note: list[str], blocchi_job) -> list:
    if not rel.startswith(".github/workflows/") or any(re.match(r"^permissions:", r) for r in righe):
        return []
    jobs = next((k for k, r in enumerate(righe) if re.match(r"^jobs:\s*(?:#.*)?$", r)), None)
    if jobs is None:
        return []
    senza = _job_senza_permessi(righe, blocchi_job(righe))
    if not senza:
        return []
    testo = "\n".join("\n".join(righe[a:b]) for a, b in senza)
    testo_senza_commenti = "\n".join(r.split(" #")[0] for r in testo.splitlines() if not r.lstrip().startswith("#"))
    a_mano = _da_scrivere_a_mano(rel, testo_senza_commenti)
    if a_mano:
        note.append(a_mano)
        return []
    return _blocco_permessi(rel, righe, jobs, _permessi_che_servono(testo_senza_commenti), Correzione)


def _blocco_permessi(rel: str, righe: list[str], jobs: int, serve: dict[str, str], Correzione) -> list:
    """Il blocco `permissions:` da scrivere prima di `jobs:` (alla riga jobs, contata da 0)."""
    rientro = next((_rientro(r) for r in righe[jobs + 1:] if r.strip() and not r.lstrip().startswith("#")), 2)
    sp = " " * rientro
    voci = "\n".join(f"{sp}{k}: {v}" for k, v in sorted(serve.items(), key=lambda kv: (kv[0] != "contents", kv[0])))
    motivo = tr("solo i permessi che servono a cio' che fa il workflow ({permessi}), non quelli predefiniti del "
                "repository", permessi=", ".join(f"{k} {v}" for k, v in serve.items()))
    prima = jobs - 1
    while prima >= 0 and (righe[prima].strip() == "" or righe[prima].startswith("#")):
        prima -= 1
    if prima < 0:  # `jobs:` e' la prima riga: i permessi vanno prima di lei
        return [Correzione(rel, jobs + 1, righe[jobs], f"permissions:\n{voci}\n\n{righe[jobs]}", "permessi-workflow",
                           motivo)]
    blocco = f"\npermissions:\n{voci}" + ("\n" if prima + 1 < len(righe) and righe[prima + 1].strip() else "")
    return [Correzione(rel, prima + 1, righe[prima], blocco, "permessi-workflow", motivo, dopo_la_riga=True)]
