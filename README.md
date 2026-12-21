# THE CODE VERIFIER

Orchestratore di analisi statica. Lancia piu' scanner, poi **filtra il rumore usando il contesto del progetto** e produce un report con un punteggio pesato sulla gravita'.

Nasce da un problema concreto: un report con 7.671 segnalazioni e voto di sicurezza 3/100, in cui quasi nulla era un problema reale. Le cause:

| Problema dei report "grezzi" | Cosa fa THE CODE VERIFIER |
|---|---|
| Regole per librerie che il progetto non usa (es. SQLAlchemy su un progetto `sqlite3`) | Legge gli import del progetto e sopprime le regole fuori contesto, spiegando il motivo |
| `assert` segnalati nei file di test | Riconosce i test e li tratta come tali |
| MD5/SHA1 sempre "alti" | Abbassa a "low" con nota di verifica; sopprime se `usedforsecurity=False` |
| Lo stesso problema riportato da piu' tool | Unisce i duplicati (stessa posizione + stesso CWE) |
| Un tool che non riesce a girare produce "errori" | Un fallimento del tool e' riportato come **copertura incompleta**, mai come difetto (es. `clippy` su un crate solo-Windows aperto dal Mac) |
| Voto basato sul numero di segnalazioni | Voto pesato sulla gravita'; lo stile non tocca il punteggio di sicurezza |
| Analisi riga per riga, senza sapere da dove arrivano i dati | Segue i dati esterni tra funzioni, classi e file Python (`flow`, incluso) e mostra il percorso; con Opengrep anche negli altri linguaggi |

Nessun risultato viene nascosto: i soppressi restano nel report con la motivazione.

## Strumenti

| Nome | Ruolo | Installazione |
|---|---|---|
| `opengrep` | SAST multi-linguaggio con taint tra funzioni (`--taint-intrafile`) + regole incluse. Se manca usa `semgrep` CE | [github.com/opengrep/opengrep/releases](https://github.com/opengrep/opengrep/releases) |
| `pysa` | Taint analysis Python tra funzioni e file (sperimentale: non verificato, richiede configurazione manuale) | `pip install pyre-check` (Windows: solo WSL) |
| `bandit` | SAST Python | `pip install bandit` |
| `ruff` | Solo probabili difetti Python (non lo stile) | `pip install ruff` |
| `mypy` | Controllo dei tipi su tutto il progetto: errori tra file diversi, valori `None` usati come numeri | `pip install mypy` |
| `vulture` | Codice irraggiungibile e funzioni mai usate | `pip install vulture` |
| `clippy` | Linter Rust, consapevole della piattaforma | [rustup.rs](https://rustup.rs) + `rustup component add clippy` |
| `eslint` | JS/TS, solo se il progetto ha una configurazione ESLint | `npm install --save-dev eslint` |
| `cppcheck` | C/C++ | Windows: `winget install Cppcheck.Cppcheck` - macOS: `brew install cppcheck` |
| `golangci-lint` | Go, incluso gosec | Windows: `winget install GolangCI.golangci-lint` - macOS: `brew install golangci-lint` |
| `shellcheck` | Script sh/bash | Windows: `winget install koalaman.shellcheck` - macOS: `brew install shellcheck` |
| `gitleaks` | Segreti nei file e nella storia Git (il segreto non viene mai copiato nel report) | Windows: `winget install Gitleaks.Gitleaks` - macOS: `brew install gitleaks` |
| `trivy` | Vulnerabilita' note nelle dipendenze | macOS: `brew install trivy` - Windows: `winget install AquaSecurity.Trivy` |
| `osv-scanner` | Vulnerabilita' note (database OSV) | Windows: `winget install Google.OSVScanner` - macOS: `brew install osv-scanner` |
| `pip-audit` | Vulnerabilita' note nei pacchetti Python | `pip install pip-audit` |
| `checkov` | Infrastruttura come codice (Terraform, Kubernetes, Docker, CI) | `pip install checkov` |
| `hadolint` | Dockerfile | Windows: `winget install hadolint.hadolint` - macOS: `brew install hadolint` |
| `secrets` | Interno: password, chiavi e token scritti nei file, senza la storia Git. Il segreto non viene mai copiato nel report; nei file ignorati da Git la gravita' scende a "info" | incluso |
| `flow` | Interno: segue i dati esterni tra funzioni, classi e file Python fino alle operazioni pericolose | incluso |
| `supplychain` | Interno: versioni non fissate, lockfile mancanti, azioni CI e immagini Docker non bloccate | incluso |
| `complexity` | Interno: complessita' ciclomatica delle funzioni Python | incluso |
| `dependencies` | Interno: licenze copyleft o non commerciali, nomi simili a pacchetti famosi (typosquatting), pacchetti abbandonati o ritirati (online, opzionale) | incluso |
| `logic` | Interno: errori di logica Python (risultati scartati, `==` tra decimali, liste modificate mentre si scorrono) | incluso |
| `tests` | Esegue i test del progetto con la copertura (opzionale) | `pip install pytest coverage` nel progetto |

`tcv tools` mostra cosa e' installato e come installare il resto. `tcv setup` li installa da solo (vedi sotto). Gli strumenti non pertinenti al progetto (es. cppcheck senza file C) vengono saltati. Le stesse vulnerabilita' trovate da trivy, osv-scanner e pip-audit vengono unite in una sola voce (stesso pacchetto + stesso CVE/GHSA).

### Percorso dei dati (`flow`)

Non richiede programmi esterni. Un dato entra in un file, passa per funzioni e classi di altri file e finisce in un comando: ogni riga da sola sembra innocua, il percorso intero no. Il report lo mostra passo per passo.

La gravita' dipende da chi controlla il dato:

| Dove finisce | Richieste web, messaggi in chat | Risposte di rete | Utente, argomenti, ambiente |
|---|---|---|---|
| Comando di sistema, `eval`, pickle o YAML non sicuro | critica | alta | media |
| Testo di una query SQL | alta | alta | media |
| Percorso di un file | alta | media | non segnalato |
| Indirizzo da contattare | media | - | - |

Riconosce i controlli gia' presenti: conversioni a numero, `shlex.quote`, `os.path.basename`, parametri `?`, confronto con un elenco di valori ammessi, `isalnum`, `fullmatch`, `is_relative_to`.

Riconosce anche la pulizia carattere per carattere (`c if c.isalnum() or c in "_-" else "_"`, `re.sub(r"[^\w-]", "_", nome)`) e guarda quali simboli restano: un nome con `-` e' innocuo come file, non dentro una query SQL, dove `--` apre un commento. Se restano `/`, `\` o `:` il percorso continua a essere segnalato.

Limiti: solo Python; non segue le chiamate decise durante l'esecuzione (`getattr`, callback) ne' gli elementi modificati attraverso un secondo nome. Un risultato e' un percorso possibile, da confermare in revisione.

### Regole incluse

`src/tcv/rules/python-taint.yml` segue i dati che arrivano da fuori (input, argomenti, variabili d'ambiente, risposte di rete, socket) fino a:

- comandi di shell (CWE-78)
- `eval`/`exec`, `pickle`, `yaml.load` non sicuro (CWE-94, CWE-502)
- testo di una query SQL (CWE-89); i parametri `?`/`%s` non vengono segnalati
- percorsi di file (CWE-22)

Piu' due controlli semplici: richieste di rete senza `timeout` e verifica TLS disattivata. `int()`, `float()`, `shlex.quote()` sono considerati sanificanti. Con Opengrep il percorso viene seguito anche attraverso le funzioni dello stesso file.

## Installazione

Serve Python 3.11 o superiore ([python.org](https://www.python.org/downloads/); su Windows spuntare "Add Python to PATH").

1. Scarica il repository (GitHub Desktop: *Clone repository*, oppure *Code > Download ZIP*).
2. Apri un terminale nella cartella del repository (Windows: tasto destro nella cartella > *Apri nel terminale*; macOS: Terminale, poi `cd ` e trascina la cartella).
3. Esegui:

```
python -m pip install ".[scanners]"
```

Su macOS il comando puo' chiamarsi `python3`.

### Installare gli strumenti: `tcv setup`

```
tcv setup             # elenca i mancanti e chiede conferma per ognuno
tcv setup --dry-run   # mostra solo i comandi
tcv setup --yes       # installa tutto senza chiedere
tcv setup --only gitleaks,trivy
```

Usa `pip` per gli strumenti Python, `winget` su Windows e `brew` su macOS. Quelli senza un pacchetto disponibile (es. Opengrep) vengono indicati con il link per l'installazione manuale. Dopo l'installazione puo' servire riaprire il terminale.

## Uso

```
tcv tools                              # strumenti disponibili
tcv init                               # crea un .tcv.toml commentato nel progetto
tcv scan C:\percorso\progetto          # analizza una cartella
tcv scan . --only bandit,gitleaks      # solo alcuni strumenti
tcv scan . --format json,html,sarif,md # formati del report
tcv scan . --baseline vecchio/report.json          # segna nuovi / gia presenti / risolti
tcv scan . --baseline vecchio/report.json --fail-on high --only-new   # blocca solo i problemi nuovi
```

Il report finisce in `<progetto>/tcv-report/`:

| File | Uso |
|---|---|
| `report.html` | da aprire nel browser: filtri, codice attorno a ogni risultato, confronto |
| `report.json` | dati completi; serve anche come `--baseline` per la scansione successiva |
| `report.sarif` | formato standard: GitHub code scanning, estensione SARIF di VS Code |
| `report.md` | riepilogo da incollare in una pull request o in una nota |
| `review.md` | documento per la revisione assistita (vedi sotto) |
| `dashboard.html` | andamento di punteggi e risultati tra le scansioni, con `--format dashboard` o `tcv dashboard` |
| `sbom.cdx.json` | elenco di tutte le dipendenze con versione e licenza (CycloneDX 1.5), con `--format sbom` |

Il confronto riconosce lo stesso problema anche se il codice si e' spostato di riga.

### Andamento nel tempo

Ogni `tcv scan` aggiunge una riga a `.tcv-history.jsonl` nel progetto (punteggi, risultati per gravita', commit Git, strumenti eseguiti). `tcv dashboard` o `--format dashboard` produce `dashboard.html`: grafici dei punteggi e dei risultati per gravita', variazioni rispetto alla scansione precedente, regole piu' frequenti. Il file e' autonomo e si apre anche senza connessione. `--no-history` esclude una scansione dallo storico. Tenere `.tcv-history.jsonl` nel repository permette di conservare lo storico tra computer diversi.

### Dipendenze e licenze

Lo strumento `dependencies` legge `requirements*.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `package-lock.json`, `Cargo.lock` e `go.mod`, e segnala:

| Controllo | Perche' conta |
|---|---|
| Licenze GPL/AGPL/SSPL | se il programma viene venduto o distribuito, possono obbligare a pubblicarne il codice |
| Licenze non commerciali | vietano la vendita |
| Nomi a una lettera da un pacchetto famoso (`reqests`) | errore di battitura o pacchetto malevolo |
| Pacchetti senza versioni da oltre 2 anni, versioni ritirate, pacchetti deprecati | solo con `[dependencies] online = true` (interroga PyPI e npm) |

Le licenze Python vengono lette dai pacchetti installati nel Python del progetto: quelli non installati risultano "licenza sconosciuta" nei dettagli dello strumento. `--format sbom` produce l'inventario completo in formato CycloneDX.

### Errori di logica

L'analisi statica classica cerca vulnerabilita'; gli errori di logica richiedono altro. THE CODE VERIFIER combina:

| Controllo | Esempio di errore trovato |
|---|---|
| `logic` | `s.strip()` su una riga da sola (non fa nulla), `if prezzo == 0.1`, `orders.remove(o)` dentro `for o in orders` |
| `ruff` (regole aggiunte) | `except: pass` che nasconde i fallimenti, `datetime.now()` senza fuso orario, task asyncio persi |
| `tests` (opzionale) | test che falliscono; funzioni complesse che nessun test esegue mai |

`tests` esegue la suite del progetto: e' **disattivato di default** perche' i test eseguono il codice (per un bot di trading possono contattare broker o API). Per abilitarlo:

```toml
[tests]
enabled = true
command = ["pytest", "-q", "tests/unit"]   # facoltativo, default: pytest -q
```

Usa il Python del progetto (`.venv`, `venv` o `env` se presenti) e, se installato, `coverage` per sapere quali funzioni non vengono mai eseguite.

### Revisione assistita

Gli strumenti non sanno se una segnalazione e' reale nel tuo contesto. La revisione serve a deciderlo una volta, in modo che resti valida finche' il codice non cambia.

1. `tcv scan . --format json,html,review` produce anche `review.md`: ogni risultato da rivedere con il suo id, il codice attorno e il formato della risposta.
2. Una persona o un assistente IA lo legge e scrive i verdetti in un file JSON:

```json
{"reviews": [
  {"fingerprint": "9e6e6d85fcb3643534d0", "verdict": "false_positive",
   "reason": "col e' verificato contro l'elenco fisso ALLOWED; il valore passa come ?"},
  {"fingerprint": "2f6e1bb3742adc6631b2", "verdict": "confirmed", "severity": "high",
   "reason": "la variabile d'ambiente entra nel testo della query",
   "fix": "conn.execute(\"SELECT ... WHERE s = ?\", (sym,))"}
]}
```

3. `tcv review apply verdetti.json` li salva in `.tcv-reviews.json` nel progetto (da tenere nel repository).
4. Dalla scansione successiva i falsi positivi sono soppressi con il motivo, i confermati mostrano la correzione proposta e il report indica quanti risultati restano da rivedere.

Se il codice segnalato cambia, il suo id cambia e il risultato torna da rivedere. Verdetti: `false_positive`, `confirmed`, `uncertain`; il motivo e' obbligatorio.

### Soppressioni nel codice

```python
sql = f"SELECT {col} FROM t WHERE id = ?"  # tcv: ignore[B608] colonne da elenco fisso, valori parametrizzati
```

Il commento vale per la sua riga o per quella sotto. Accetta id della regola, CWE (`CWE-89`), nome dello strumento o `*`. **Il motivo e' obbligatorio**: senza motivo il commento viene ignorato e segnalato.

## Integrazione con GitHub e Git

### Azione per i workflow

Nei tuoi altri repository:

```yaml
# .github/workflows/tcv.yml
name: Verifica codice
on: [push, pull_request]
permissions:
  contents: read
  pull-requests: write   # per il commento sulle pull request
jobs:
  tcv:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: Z0CC0/THE-CODE-VERIFIER@main
        with:
          fail-on: high              # facoltativo: fa fallire il job
          extra-tools: semgrep,pip-audit
```

Fa: installazione, scansione, riepilogo nella pagina del workflow, commento aggiornato sulla pull request, report come artifact, errori annotati sulle righe del codice. Uscite: `security`, `quality`, `active`, `report-dir`.

Poiche' questo repository e' privato, gli altri repository possono usare l'azione solo dopo aver abilitato in questo repository: Settings > Actions > General > Access > "Accessible from repositories owned by the user".

### Hook prima del commit

```
tcv hook install              # blocca i commit con nuovi problemi di sicurezza >= high
tcv hook install --fail-on medium
tcv hook uninstall
```

Usa solo gli strumenti veloci. Se esiste `tcv-report/report.json`, blocca solo i problemi **nuovi** rispetto a quel report. Per saltarlo una volta: `git commit --no-verify`. In alternativa e' disponibile l'hook per il framework pre-commit (`id: tcv`).

## Configurazione per progetto (`.tcv.toml`)

File opzionale nella cartella del progetto analizzato:

```toml
[scan]
exclude = ["vendor/", "legacy/"]   # cartelle o glob da ignorare
disable = ["ruff"]                 # strumenti da non eseguire

[semgrep]
config = ["p/python", "regole/nostre.yml"]   # regole Opengrep/Semgrep (default: p/default)

[gate]
fail_on = "high"   # tcv scan esce con codice 1 se ci sono problemi di sicurezza >= high
only_new = true    # con --baseline, solo quelli nuovi

[complexity]
threshold = 15

[[suppress]]
rule = "B608"
path = "src/db.py"
reason = "i nomi di colonna vengono da un elenco fisso; i valori passano come ?"
```

Ogni soppressione richiede un `reason`, che compare nel report.

### Pysa (opzionale)

Pysa parte solo se il progetto contiene `.pyre_configuration`. Esempio minimo:

```json
{ "source_directories": ["."], "taint_models_path": ["stubs/taint"] }
```

Le sorgenti (dove entrano i dati) e i punti pericolosi vanno definiti nei file `.pysa`: vedi [documentazione Pysa](https://pyre-check.org/docs/pysa-basics/).

## Punteggio

```
punteggio = 100 / (1 + W / 20)
W = somma dei pesi dei risultati attivi: critical 25, high 10, medium 3, low 0.5, info 0
```

Due problemi "high" danno 50/100. Mille note "low" soppresse non contano nulla. Il punteggio di sicurezza e quello dei probabili difetti sono separati.

## Limiti

- L'analisi statica non vede gli errori di logica (calcoli sbagliati, ordini rifiutati, condizioni di mercato non gestite): servono test che eseguono il programma.
- Il punteggio dipende dagli strumenti effettivamente eseguiti: controllare la sezione "Copertura incompleta" del report.
- Le regole Opengrep/Semgrep dal registry (`p/...`) richiedono connessione al primo avvio.

## Sviluppo

```
python -m pip install -e ".[dev,scanners]"
python -m pytest
```

La CI esegue i test su Linux, Windows e macOS a ogni push. Il workflow "Strumenti reali" installa gli scanner sulle macchine di GitHub e verifica che ognuno trovi un difetto noto: parte quando cambia un adattatore e si puo' avviare a mano da *Actions > Strumenti reali > Run workflow*. Non coperto: Pysa.

## Prossimi passi previsti

- Regole Opengrep specifiche per i progetti (sorgenti e punti pericolosi propri)
