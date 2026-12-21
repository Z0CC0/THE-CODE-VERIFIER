# Changelog

Numerazione: `0.1.1 ... 0.1.9 -> 0.2.1 ... 0.2.9 -> ... -> 0.9.9 -> 1.1.0`
(l'ultima cifra va da 1 a 9; dopo il 9 sale quella centrale e l'ultima riparte da 1;
dopo X.9.9 sale la prima e si riparte da X+1.1.0). Calcolo automatico:
`python scripts/bump_version.py`.

Ogni voce `## [X.Y.Z]` di questo file diventa una Release su GitHub dopo che la CI
ha passato i collaudi su `main` (workflow `release.yml`). La riga `Commit:` facoltativa indica il commit da etichettare;
senza, viene usato il commit del push.

## [0.1.9] - 2026-12-21

Prima verifica con gli scanner reali su Windows 11: semgrep, bandit, ruff, mypy,
vulture e checkov.

### Corretto
- Gli strumenti installati con pip vengono trovati anche se la loro cartella non e' nel PATH
  (ambiente virtuale non attivato, Python installato senza "Add Python to PATH"): prima
  risultavano mancanti anche subito dopo `tcv setup`.
- semgrep su Windows: il report veniva scritto con la codifica del sistema e un carattere
  accentato bastava a far fallire lo strumento; ora viene richiesto in UTF-8.

### Aggiunto
- `tcv setup` installa hadolint su Windows con winget (`hadolint.hadolint`). Verificata
  l'esistenza nel catalogo di tutti gli identificativi winget usati.

### Modificato
- Le Release vengono create sui tag gia' pubblicati con Git, senza bisogno del secret
  `RELEASE_TOKEN`.

## [0.1.8] - 2026-12-21

Commit: 7d3e831

### Aggiunto
- Azione GitHub (`action.yml`) riutilizzabile negli altri repository: installazione,
  scansione, riepilogo nel workflow, commento aggiornato sulle pull request, report come
  artifact, annotazioni sulle righe e soglia di blocco; uscite `security`, `quality`,
  `active`, `report-dir`. Verificata nella CI di questo repository.
- `tcv hook install|uninstall`: hook Git pre-commit che blocca i commit con nuovi problemi
  di sicurezza, confrontando con l'ultimo report salvato.
- Hook per il framework pre-commit (`.pre-commit-hooks.yaml`).

## [0.1.7] - 2026-12-21

Commit: 61c0468

### Aggiunto
- Storico: ogni scansione aggiunge una riga a `.tcv-history.jsonl` (punteggi, risultati per
  gravita' e categoria, commit Git, strumenti eseguiti, risultati da rivedere);
  `--no-history` per escluderla.
- Dashboard `dashboard.html` (`tcv dashboard` o `--format dashboard`): grafici SVG
  dell'andamento, variazioni rispetto alla scansione precedente, regole piu' frequenti.
  Nessuna risorsa esterna.

## [0.1.6] - 2026-12-21

Commit: 557a00b

### Aggiunto
- Strumento interno `dependencies`: legge manifest e lockfile Python, npm, Cargo e Go;
  segnala licenze copyleft (GPL, AGPL, SSPL, LGPL, MPL, EPL) e non commerciali, nomi a una
  lettera da pacchetti molto diffusi (typosquatting).
- Controllo online opzionale (`[dependencies] online = true`): pacchetti senza nuove versioni
  da oltre 2 anni, versioni ritirate su PyPI, pacchetti deprecati su npm.
- `--format sbom`: inventario delle dipendenze in CycloneDX 1.5 (`sbom.cdx.json`) con
  versione, licenza e origine.

## [0.1.5] - 2026-12-21

Commit: 5a513b8

### Aggiunto
- `mypy`: controllo dei tipi su tutto il progetto Python, anche nelle funzioni senza
  annotazioni (`[types] check_untyped`); trova errori tra file diversi (funzioni chiamate
  con argomenti sbagliati, valori che possono essere None usati come numeri o oggetti).
  Usa il Python del progetto per trovare le librerie installate.
- `vulture`: codice irraggiungibile (gravita' media) e funzioni o classi mai usate
  (informativo, non pesa sul punteggio).
- `tcv setup` installa anche mypy e vulture.

### Note
- Pysa resta sperimentale: in prova le chiamate non venivano risolte e non produceva
  risultati; non viene configurato in automatico.

## [0.1.4] - 2026-12-21

Commit: fcb90f3

### Aggiunto
- Strumento interno `logic`: risultati di funzioni pure scartati (`s.strip()` da solo),
  confronti esatti con numeri decimali, collezioni modificate mentre si scorrono.
- Regole ruff aggiuntive: `try/except/pass` e `continue` silenziosi, datetime senza fuso
  orario, task asyncio non conservati.
- Strumento `tests` (opzionale, `[tests] enabled = true`): esegue la suite del progetto con
  pytest e coverage; test falliti e funzioni complesse mai eseguite dai test diventano risultati.

## [0.1.3] - 2026-12-21

Commit: 20027ef

### Aggiunto
- `tcv setup`: installa gli strumenti mancanti con pip, winget (Windows) o brew (macOS),
  chiedendo conferma per ognuno; opzioni `--yes`, `--dry-run`, `--only`. Gli strumenti
  senza pacchetto disponibile vengono indicati con il link per l'installazione manuale.

## [0.1.2] - 2026-12-21

Commit: 4cddee1

### Aggiunto
- Revisione assistita: `tcv scan --format review` produce `review.md` con ogni risultato
  da rivedere, il suo id e il codice attorno; `tcv review apply <verdetti.json>` salva i
  verdetti (`false_positive`, `confirmed`, `uncertain`, motivo obbligatorio, gravita' e
  correzione facoltative) in `.tcv-reviews.json`.
- Le scansioni successive applicano i verdetti finche' il codice segnalato non cambia;
  report HTML, JSON e SARIF mostrano il verdetto, il riepilogo indica i risultati da rivedere.

## [0.1.1] - 2026-12-21

Commit: b750b60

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
