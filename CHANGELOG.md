# Changelog

Numerazione: `0.1.1 ... 0.1.9 -> 0.2.1 ... 0.2.9 -> ... -> 0.9.9 -> 1.1.0`
(l'ultima cifra va da 1 a 9; dopo il 9 sale quella centrale e l'ultima riparte da 1;
dopo X.9.9 sale la prima e si riparte da X+1.1.0). Calcolo automatico:
`python scripts/bump_version.py`.

Ogni voce `## [X.Y.Z]` di questo file diventa una Release su GitHub dopo che la CI
ha passato i collaudi su `main` (workflow `release.yml`). La riga `Commit:` facoltativa indica il commit da etichettare;
senza, viene usato il commit del push.

## [0.1.4] - 2026-12-21

### Aggiunto
- Strumento interno `logic`: risultati di funzioni pure scartati (`s.strip()` da solo),
  confronti esatti con numeri decimali, collezioni modificate mentre si scorrono.
- Regole ruff aggiuntive: `try/except/pass` e `continue` silenziosi, datetime senza fuso
  orario, task asyncio non conservati.
- Strumento `tests` (opzionale, `[tests] enabled = true`): esegue la suite del progetto con
  pytest e coverage; test falliti e funzioni complesse mai eseguite dai test diventano risultati.

## [0.1.3] - 2026-12-21

### Aggiunto
- `tcv setup`: installa gli strumenti mancanti con pip, winget (Windows) o brew (macOS),
  chiedendo conferma per ognuno; opzioni `--yes`, `--dry-run`, `--only`. Gli strumenti
  senza pacchetto disponibile vengono indicati con il link per l'installazione manuale.

## [0.1.2] - 2026-12-21

### Aggiunto
- Revisione assistita: `tcv scan --format review` produce `review.md` con ogni risultato
  da rivedere, il suo id e il codice attorno; `tcv review apply <verdetti.json>` salva i
  verdetti (`false_positive`, `confirmed`, `uncertain`, motivo obbligatorio, gravita' e
  correzione facoltative) in `.tcv-reviews.json`.
- Le scansioni successive applicano i verdetti finche' il codice segnalato non cambia;
  report HTML, JSON e SARIF mostrano il verdetto, il riepilogo indica i risultati da rivedere.

## [0.1.1] - 2026-12-21

### Aggiunto
- Esecuzione degli strumenti in parallelo (`--jobs`, default fino a 4).
- Soppressioni nel codice: `# tcv: ignore[regola] motivo`, motivo obbligatorio.
- Confronto con una scansione precedente (`--baseline`): nuovi / gia presenti / risolti,
  resistente agli spostamenti di riga; `--only-new` per bloccare solo i problemi nuovi.
- Output SARIF 2.1.0 e riepilogo Markdown (`--format json,html,sarif,md`).
- Codice attorno a ogni risultato nel report (mai per i segreti).
- Regole Opengrep/Semgrep incluse: taint su Python verso shell, eval/exec/pickle/yaml,
  testo SQL, percorsi di file; richieste senza timeout; TLS disattivato.
- Complessita' ciclomatica delle funzioni Python (strumento interno).
- Nuovi strumenti: shellcheck, hadolint, checkov, osv-scanner, pip-audit, eslint,
  cppcheck, golangci-lint.
- Unione delle stesse vulnerabilita' trovate da trivy, osv-scanner e pip-audit.
- Sezione `[gate]` e `[complexity]` in `.tcv.toml`; comando `tcv init`.
- Release automatiche da questo file e script `scripts/bump_version.py`.

### Corretto
- clippy non lascia piu' un `Cargo.lock` nel progetto analizzato.
- Gli strumenti non pertinenti vengono saltati prima di controllare se sono installati.

## [0.1.0] - 2026-12-21

Commit: d2fb216

### Aggiunto
- Prima versione: orchestratore di opengrep/semgrep, pysa, bandit, ruff, clippy,
  gitleaks, trivy e controlli interni sulla supply chain.
- Filtri di contesto (regole per librerie non usate, assert nei test, hash deboli),
  deduplica tra strumenti, punteggio pesato sulla gravita', report JSON e HTML.
- CI su Linux, Windows e macOS.
