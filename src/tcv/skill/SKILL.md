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
  `{RADICE}/AGENTS.md` (leggilo quando serve un comando non elencato qui).

Qui sotto `tcv` sta per il comando sopra. `<progetto>` e' la cartella del progetto da verificare (assoluta).

## Le azioni

### «Verifica il progetto»

```
tcv verifica <progetto> --no-installa
```

Riferisci in poche righe: i due punteggi, quanti nuovi e risolti rispetto alla volta prima, i 3-5 problemi da
guardare per primi (file:riga e cosa), gli strumenti utili che mancano, e il percorso di `tcv-report/report.html`.
Se mancano strumenti utili, chiedi se installarli (`tcv setup --dry-run` mostra cosa farebbe; poi
`tcv setup --yes --only <nomi>`): scarica programmi, quindi solo con il si' dell'utente.

### «Verifica e correggi» / «sistemalo»

1. `tcv verifica <progetto> --no-installa`.
2. Correzioni automatiche sicure: `tcv fix <progetto> --dry-run`, mostra il diff, poi `tcv fix <progetto> --yes`
   (azioni GitHub bloccate allo SHA, versioni dei requisiti, digest delle immagini Docker).
3. Revisione: **sei tu il revisore**, senza API e senza costi. Prendi i risultati da rivedere, dal piu' urgente:
   ```
   tcv risultati.elenco da_rivedere=true --limite 20 --data <progetto>
   tcv risultati.leggi risultato=<id> --data <progetto>
   ```
   Apri il file e il codice attorno, segui da dove arrivano i dati, poi registra il verdetto (motivo obbligatorio):
   ```
   tcv verdetti.aggiungi risultato=<id> verdetto=confirmed motivo="..." revisore=claude-code --data <progetto>
   ```
   `false_positive` solo se il codice dimostra che non e' un problema; `uncertain` se manca il contesto. Per molti
   verdetti usa uno script `run` (un JSON per riga, vedi AGENTS.md): se un passo sbaglia non si salva niente.
4. Correggi nel codice i `confirmed`, uno alla volta, con modifiche piccole.
5. Riverifica: `tcv verifica <progetto> --no-installa` deve mostrarli come risolti, senza nuovi problemi.
6. Non sopprimere un problema vero per farlo sparire: una soppressione (`soppressioni.aggiungi`) solo per un falso
   positivo, con il motivo vero. Niente commit se l'utente non lo chiede.

### «Controlla tutti i miei progetti»

```
tcv progetti elenco
tcv progetti verifica --apri
```

`tcv progetti aggiungi <cartella>` o `tcv progetti aggiungi github:Z0CC0/<nome>` per aggiungerne uno. Riferisci i
progetti piu' a rischio (prima riga del cruscotto) e il percorso del cruscotto.

### «Metti TCV nella CI di questo progetto»

```
tcv ci installa <progetto>
```

Scrive `.github/workflows/tcv.yml`; poi chiedi se fare commit e push (sono passi dell'utente). Funziona solo nei
repository GitHub privati dello stesso proprietario di TCV e consuma minuti di GitHub Actions: dillo.

### «Rispetta il sistema dei comandi?»

```
tcv scan <progetto> --only guida --format json,md --no-history
```

Poi leggi i problemi in `tcv-report/report.md`: ognuno cita la sezione della GUIDA (es. 2.18).

### Domande sui risultati

Per domande su molti risultati («quali file hanno piu' problemi di sicurezza?») scrivi uno script e lancialo con
`tcv py domanda.py --data <progetto>`: ha gia' `sql(...)`, `conteggi(...)`, `peggiori(n)`, `mostra(righe)` e le
viste `risultati`, `percorsi`, `verdetti`, `scansioni` in sola lettura (dettagli in AGENTS.md).

## Regole

- Un progetto scaricato o di altri: aggiungi `--untrusted` (non esegue il suo codice).
- `tcv verifica --claude`, `tcv review auto` e `verdetti.automatici` mandano il codice ad Anthropic e costano: qui non
  servono (il revisore sei tu); usali solo se l'utente lo chiede.
- Uscite lunghe: `--json`, `--campi a,b`, `--limite n`.
- In PowerShell `$last` va tra apici singoli; liste e oggetti meglio con `--params-file`.
