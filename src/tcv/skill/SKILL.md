---
name: the-code-verifier
description: THE CODE VERIFIER (tcv), l'analizzatore di codice dell'utente. Usala quando l'utente chiede di verificare, controllare o analizzare il codice di un progetto (sicurezza, vulnerabilita', segreti, dipendenze, probabili difetti), di correggere cio' che trova, di rivedere i risultati, di controllare tutti i suoi progetti con il cruscotto, di controllare il sistema dei comandi di un programma, o quando nomina THE CODE VERIFIER, TCV o "il verifier".
---

# THE CODE VERIFIER

THE CODE VERIFIER (TCV) lancia molti strumenti di analisi (Opengrep, bandit, gitleaks, trivy, mypy...), toglie il
rumore con il contesto del progetto e da' due punteggi: sicurezza e probabili difetti. Lo stato di ogni progetto sta
nei suoi file (`tcv-report/`, `.tcv-reviews.json`, `.tcv.toml`); si comanda da terminale.

## Dove sta

- Cartella di TCV su questo computer: `{RADICE}`
- Comando: {COMANDO}
- Se quel comando non funziona piu': prova `tcv` (installato con pip), poi le cartelle `Desktop\THE-CODE-VERIFIER` e
  `source\repos\THE-CODE-VERIFIER` del profilo utente. Se non c'e', proponi (chiedendo prima) di scaricarlo:
  `git clone https://github.com/Z0CC0/THE-CODE-VERIFIER` sul Desktop (repository privato: serve git o `gh`
  autenticati), poi `tcv.cmd claude installa` dalla cartella scaricata per aggiornare questo file.
- Serve Python 3.11 o superiore; il nucleo non ha dipendenze. Il manuale completo dei comandi:
  `{MANUALE}` (leggilo quando serve un comando non elencato qui).

Qui sotto `tcv` sta per il comando sopra. `<progetto>` e' la cartella del progetto da verificare (assoluta).

## Le azioni

### «Verifica il progetto»

```
tcv verifica <progetto> --no-installa
```

**Tempo**: una verifica completa dura spesso piu' dei 2 minuti che il terminale di Claude Code da' a un comando (su un
progetto grande anche 5-10 minuti): lanciala in background (`run_in_background`) e aspetta la notifica, oppure con un
timeout piu' lungo (fino a 600000 ms). Per ricontrollare solo cio' che hai cambiato bastano
`tcv scan <progetto> --changed` (le modifiche non ancora committate) o `tcv scan <progetto> --files a.py,b.py`,
molto piu' veloci.

Riferisci in poche righe: i due punteggi (quello di sicurezza con la sua parola, se c'e': «parziale» = vale solo per
una parte del codice, «non valutabile» = nessuno l'ha guardato, non e' «a posto»; e il motivo), quanti nuovi e risolti rispetto alla volta prima, i 3-5 problemi da
guardare per primi (file:riga e cosa), gli strumenti utili che mancano, e il percorso di `tcv-report/report.html`.
Se mancano strumenti utili, chiedi se installarli (`tcv setup --dry-run` mostra cosa farebbe; poi
`tcv setup --yes --only <nomi>`): scarica programmi, quindi solo con il si' dell'utente.

### «Verifica e correggi» / «sistemalo»

1. `tcv verifica <progetto> --no-installa`.
2. Correzioni automatiche sicure: `tcv fix <progetto> --dry-run`, mostra il diff, poi `tcv fix <progetto> --yes`
   (azioni GitHub bloccate allo SHA, `persist-credentials: false` nei checkout senza push, versioni dei requisiti,
   digest delle immagini Docker, dipendenze vulnerabili nella stessa versione principale). Le righe «Non corretto»
   dicono cosa resta a mano: per un salto di versione principale dicono anche da quale dipendenza diretta arriva il
   pacchetto («si sistema aggiornando svgo»). Riferiscile all'utente; non aggiornare a mano senza il suo si'.
3. Revisione: **sei tu il revisore**, senza API e senza costi. Prendi i risultati da rivedere, dal piu' urgente:
   ```
   tcv findings.list pending_review=true --limit 20 --data <progetto>
   tcv findings.read finding=<id> --data <progetto>
   ```
   Apri il file e il codice attorno, segui da dove arrivano i dati, poi registra il verdetto (motivo obbligatorio):
   ```
   tcv verdicts.add finding=<id> verdict=confirmed reason="..." reviewer=claude-code --data <progetto>
   ```
   `false_positive` solo se il codice dimostra che non e' un problema; `uncertain` se manca il contesto. Per molti
   verdetti usa uno script `run` (un JSON per riga, vedi AGENTS.md): se un passo sbaglia non si salva niente.
4. Correggi nel codice i `confirmed`, uno alla volta, con modifiche piccole.
5. Riverifica: `tcv verifica <progetto> --no-installa` deve mostrarli come risolti, senza nuovi problemi.
6. Non sopprimere un problema vero per farlo sparire: una soppressione (`suppressions.add`) solo per un falso
   positivo, con il motivo vero. Niente commit se l'utente non lo chiede.

### «Controlla tutti i miei progetti»

```
tcv progetti elenco
tcv progetti verifica --apri
```

`tcv progetti aggiungi <cartella>` o `tcv progetti aggiungi github:Z0CC0/<nome>` per aggiungerne uno. Riferisci i
progetti piu' a rischio (prima riga del cruscotto) e il percorso del cruscotto. Per un progetto,
`tcv projects.read project=<nome> --json` da' in `data.commands` cosa fare (correzioni sicure, dipendenze dirette da
aggiornare a mano in `aggiornare_a_mano`, workflow di TCV vecchio in `ci_vecchia`, strumenti da installare); per i
progetti GitHub i comandi vanno lanciati sulla copia dell'utente, non su quella di TCV.

### «Metti TCV nella CI di questo progetto»

```
tcv ci installa <progetto>
```

Scrive `.github/workflows/tcv.yml`; poi chiedi se fare commit e push (sono passi dell'utente). Funziona solo nei
repository GitHub privati dello stesso proprietario di TCV e consuma minuti di GitHub Actions: dillo.

### «Controlla il codice mentre lavori» / «metti l'hook di Claude Code»

```
tcv claude hook install <progetto>
```

Solo se l'utente lo chiede, mai di tua iniziativa. Aggiunge a `<progetto>/.claude/settings.local.json` (con
`--scope user` a `~/.claude/settings.json`, tutti i progetti) gli hook che dopo ogni tua modifica controllano il
file con gli strumenti veloci e ti rimandano solo le falle nuove; alla fine, una volta, quelle di sicurezza gravi
rimaste. Gli altri hook e impostazioni restano. Quando arrivano, correggile con modifiche piccole; un falso allarme
si segna sulla riga (`tcv: ignore[<regola>] <motivo>`), mai per zittire un problema vero. `tcv claude hook status
<progetto>` dice se ci sono, `tcv claude hook uninstall <progetto>` li toglie.

### «Rispetta il sistema dei comandi?»

```
tcv scan <progetto> --only guida --format json,md --no-history
```

Poi leggi i problemi in `tcv-report/report.md`: ognuno cita la sezione della guida (THE COMMAND v8, o la GUIDA v7
per i programmi in italiano). Con `TCV_COMMAND_CHECK=<percorso di conformance/check.py>` usa il controllo ufficiale di
THE COMMAND. Per i programmi con un motore TCV non tocca mai quello acceso della persona: usa una porta sua e, se
`conformance.json` lo descrive, un motore di prova su dati provvisori.

### Cosa sa leggere

Oltre al codice sorgente (Python, JS/TS, Rust, Go, C/C++, Java, Kotlin, Swift, C#, PHP, Ruby, shell, MQL degli Expert
Advisor) TCV legge i programmi compilati nel progetto (`binari`: protezioni, firma, funzioni pericolose; `capa`: il
codice macchina, file fino a 10 MB), anche quelli di macOS (Mach-O), gli archivi nel repository (`archivi`: zip, jar,
tar.gz aperti in memoria; manifest delle app `.apk` e `Info.plist` delle `.ipa`), i manifest Kubernetes e i chart Helm
(`kube-linter`) e i workflow di GitHub Actions (`zizmor`). Il codice generato o minificato e i
falsi allarmi noti scendono a info con il perche' nelle note: leggi le note prima di giudicare un risultato.

### Domande sui risultati

Per domande su molti risultati («quali file hanno piu' problemi di sicurezza?») scrivi uno script e lancialo con
`tcv py domanda.py --data <progetto>`: ha gia' `sql(...)`, `conteggi(...)`, `peggiori(n)`, `mostra(righe)` e le
viste `risultati`, `percorsi`, `verdetti`, `scansioni` in sola lettura (dettagli in AGENTS.md).

### «Prepara il prompt» / «passalo a un'altra chat»

`tcv prompt.list` elenca le richieste in quattro gruppi, con i loro campi; `tcv prompt.build activity=<id> --data
<progetto>` (o `project=<nome>`) stampa il prompt pronto con le scelte, percorsi, report, comandi e problemi compatti:
capire (`results`, `review`, `start`, `explain findings=<id>`, `question question="..."`), controllare (`recheck`,
`security`, `release`), correggere (`fix`, `deps`, `simplify`, `fix_one findings=<id>`), migliorare (`tests`,
`ci_setup`, `handover`). Campi: `scope=all|security|bugs|deps|complexity`, `count=5|10|all`,
`mode=ask_first|proceed|list_only`, `after=recheck|commit|nothing`, `notes="..."`. Il progetto in una frase, coi
quattro numeri e i tre problemi peggiori: `tcv summary.read project=<nome>`. Il report intero da leggere o allegare
e' `tcv-report/report.pdf` (o `report.txt`).

## Regole

- Un progetto scaricato o di altri: aggiungi `--untrusted` (non esegue il suo codice).
- `tcv verifica --claude`, `tcv review auto` e `verdicts.auto` mandano il codice ad Anthropic e costano: qui non
  servono (il revisore sei tu); usali solo se l'utente lo chiede.
- `--verifica-segreti` (trufflehog chiede ai servizi se i segreti funzionano ancora, quindi glieli manda),
  `tcv dast` (ZAP su un sito, serve Docker) e `tcv fuzz` (esegue il codice del progetto, non su Windows): solo se
  l'utente lo chiede.
- Uscite lunghe: `--json`, `--fields a,b`, `--limit n`.
- In PowerShell `$last` va tra apici singoli; liste e oggetti meglio con `--params-file`.
