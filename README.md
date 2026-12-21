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
| Analisi riga per riga, senza sapere da dove arrivano i dati | Usa Opengrep con taint analysis tra funzioni e, se configurato, Pysa |

Nessun risultato viene nascosto: i soppressi restano nel report con la motivazione.

## Strumenti

| Nome | Ruolo | Installazione |
|---|---|---|
| `opengrep` | SAST multi-linguaggio, taint tra funzioni (`--taint-intrafile`). Se manca usa `semgrep` CE | binario da [github.com/opengrep/opengrep/releases](https://github.com/opengrep/opengrep/releases) |
| `pysa` | Taint analysis Python tra funzioni e file (sperimentale) | `pip install pyre-check` (Windows: solo WSL) |
| `bandit` | SAST Python | `pip install bandit` |
| `ruff` | Solo probabili difetti Python (non lo stile) | `pip install ruff` |
| `clippy` | Linter Rust, consapevole della piattaforma | [rustup.rs](https://rustup.rs) + `rustup component add clippy` |
| `gitleaks` | Segreti nei file e nella storia Git (il segreto non viene mai copiato nel report) | Windows: `winget install Gitleaks.Gitleaks` - macOS: `brew install gitleaks` |
| `trivy` | Vulnerabilita' note nelle dipendenze | macOS: `brew install trivy` - Windows: [releases](https://github.com/aquasecurity/trivy/releases) |
| `supplychain` | Interno: versioni non fissate, lockfile mancanti, azioni CI e immagini Docker non bloccate | incluso |

`tcv tools` mostra cosa e' installato e come installare il resto.

## Installazione

Serve Python 3.11 o superiore ([python.org](https://www.python.org/downloads/); su Windows spuntare "Add Python to PATH").

1. Scarica il repository (GitHub Desktop: *Clone repository*, oppure *Code > Download ZIP*).
2. Apri un terminale nella cartella del repository (Windows: tasto destro nella cartella > *Apri nel terminale*; macOS: Terminale, poi `cd ` e trascina la cartella).
3. Esegui:

```
python -m pip install ".[scanners]"
```

Su macOS il comando puo' chiamarsi `python3`.

## Uso

```
tcv tools                          # strumenti disponibili
tcv scan C:\percorso\progetto      # analizza una cartella
tcv scan . --only bandit,gitleaks  # solo alcuni strumenti
tcv scan . --fail-on high          # esce con codice 1 se ci sono problemi di sicurezza >= high (utile in CI)
```

Il report finisce in `<progetto>/tcv-report/`: `report.html` (da aprire nel browser) e `report.json`.

## Configurazione per progetto (`.tcv.toml`)

File opzionale nella cartella del progetto analizzato:

```toml
[scan]
exclude = ["vendor/", "legacy/"]   # cartelle o glob da ignorare
disable = ["ruff"]                 # strumenti da non eseguire

[semgrep]
config = ["p/python", "regole/nostre.yml"]   # regole Opengrep/Semgrep (default: p/default)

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

La CI esegue i test su Linux, Windows e macOS a ogni push.

## Prossimi passi previsti

- Revisione dei risultati con Claude (lettura del codice attorno a ogni segnalazione)
- Regole Opengrep specifiche per i progetti (sorgenti e punti pericolosi propri)
- Confronto tra due scansioni (nuovi / risolti)
