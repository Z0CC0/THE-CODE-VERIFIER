# THE CODE VERIFIER per un'AI

Analizza il codice di un progetto con molti strumenti (SAST, segreti, dipendenze, infrastruttura, Supabase),
toglie il rumore usando il contesto del progetto e dà un punteggio pesato sulla gravità.
Da qui si comanda tutto senza aprire report: scansione, lettura dei risultati, verdetti, soppressioni, impostazioni.

## Da dove si comincia

1. `tcv.cmd stato --data <progetto>`: quanti risultati, verdetti e scansioni ci sono, le impostazioni, l'ultimo evento.
2. `tcv.cmd commands`: l'elenco dei comandi (con `!` quelli che non si possono annullare).
3. `tcv.cmd describe <comando>`: parametri, valori ammessi, un esempio pronto da copiare.

## I sette verbi

Dalla cartella di questo repository su Windows (`tcv` se il pacchetto è installato con pip):

| Verbo | Esempio |
|---|---|
| `commands` | `tcv.cmd commands` |
| `describe` | `tcv.cmd describe verdetti.aggiungi` |
| `exec` (si può omettere) | `tcv.cmd risultati.elenco gravita=high --data C:\progetti\bot` |
| `run` | `tcv.cmd run passi.jsonl --data C:\progetti\bot` |
| `inspect` | `tcv.cmd inspect risultati.9e6e6d85.message --data C:\progetti\bot` |
| `stato` | `tcv.cmd stato --data C:\progetti\bot` |
| `eventi` | `tcv.cmd eventi --dopo 12 --data C:\progetti\bot` |

Su Mac e Linux: `./tcv.sh <verbo> ...` (stessi argomenti).

Opzioni: `--json`, `--dry-run`, `--data <cartella>`, `--campi a,b`, `--limite n` (0 = tutte), `--dopo n`, `--full`,
`--params '<json>'`, `--params-file <file>`. Uscita `0` riuscito, `1` qualsiasi errore (messaggio su stderr).

## I comandi che fanno il grosso del lavoro

| Comando | A cosa serve |
|---|---|
| `scansioni.esegui strumenti=... confronta=true` | analizza il progetto; scrive report, risultati e storico; `$last` = la scansione |
| `risultati.elenco gravita=medium da_rivedere=true` | i risultati dal più urgente; filtri per strumento, categoria, percorso, nuovi |
| `risultati.leggi risultato=<id>` | un risultato con il codice attorno, le note e il percorso dei dati |
| `verdetti.aggiungi risultato=<id> verdetto=false_positive motivo="..."` | decide se è un problema reale; vale finché il codice non cambia |
| `verdetti.importa file=verdetti.json` | salva molti verdetti in una volta (formato di `review.md`) |
| `soppressioni.aggiungi regola=B608 percorso=src/db.py motivo="..."` | nasconde una regola con il motivo, che resta nel report |
| `impostazioni.cambia soglia=high escludi='["vendor/"]'` | cambia `.tcv.toml` (i commenti restano) |
| `strumenti.elenco stato=missing` | cosa manca e come installarlo |
| `risultati.esporta formati=md,sarif` | riscrive il report in altri formati senza rifare la scansione |

## Uno script `run`

Un oggetto JSON per riga; righe vuote e commenti (`#`, `//`) ignorati; `-` legge da stdin. Se un passo sbaglia non
si scrive niente.

```jsonl
# scansione veloce, poi il risultato peggiore marcato come falso positivo
{"id": "scansioni.esegui", "params": {"strumenti": "bandit,secrets,flow,supplychain", "confronta": true}}
{"id": "risultati.elenco", "params": {"gravita": "high"}}
{"id": "verdetti.aggiungi", "params": {"risultato": "9e6e6d85", "verdetto": "false_positive", "motivo": "colonne da un elenco fisso"}}
{"id": "scansioni.grafico"}
```

## Cosa sapere

- Riferimenti: un `risultato`/`verdetto`/`scansione`/`strumento` si indica con l'id, il nome (senza badare alle
  maiuscole), l'inizio dell'id (almeno 4 caratteri) o `$last` (l'ultima cosa creata o cambiata nello stesso script).
- In PowerShell `$last` va tra apici singoli: `'verdetto=$last'`.
- Liste e oggetti: `nome='["a","b"]'`, ma su Windows è meglio `--params-file` o uno script `run` (PowerShell rompe le
  virgolette passate a un `.cmd`).
- Irreversibili: `!verdetti.elimina`, `!soppressioni.elimina`. Non chiedono conferma: provarli prima con `--dry-run`.
- `scansioni.esegui` lancia gli strumenti installati: può durare minuti. `non_fidato=true` per un progetto scaricato:
  salta gli strumenti che eseguono codice del progetto (clippy, eslint, phpstan, psalm, rubocop, dotnet-format, test).
- Gli id dei risultati sono impronte del codice: se il codice segnalato cambia, cambia l'id e il verdetto non vale più.
- Le liste mostrano 20 voci; la riga `(N voci, M mostrate; --limite per cambiare)` dice quante ce ne sono.
- `--campi` vale per le letture, `inspect` sulle liste ed `eventi`; tiene sempre `id`.
- Non sono comandi: installare gli strumenti (`tcv setup`, chiede conferma per ognuno) e guardare `report.html`.
- Per chi lavora sul codice di THE CODE VERIFIER: i collaudi sono `python -m pytest`; il registro è
  `src/tcv/comandi.py`, i verbi `src/tcv/comandi_cli.py`.

## Dove sta lo stato

La cartella dei dati è il progetto analizzato: `--data <cartella>`, oppure la variabile `TCV_DATA`, altrimenti la
cartella corrente.

| File nel progetto | Cosa contiene |
|---|---|
| `tcv-report/report.json` | risultati dell'ultima scansione (area `risultati`) |
| `.tcv-reviews.json` | verdetti (area `verdetti`) |
| `.tcv-history.jsonl` | una riga per scansione (area `scansioni`) |
| `.tcv.toml` | impostazioni e soppressioni |
| `tcv-report/eventi.jsonl` | registro degli eventi (ultime 1000 righe) |

## Scelte di questo programma

- Il registro degli eventi è `tcv-report/eventi.jsonl`, nella cartella dei report che di solito Git ignora, per non
  aggiungere un file nella radice dei progetti analizzati.
- I valori dei verdetti restano `false_positive`, `confirmed`, `uncertain`: sono quelli già salvati in
  `.tcv-reviews.json` e nel formato di `review.md`.
- L'hook Git sta nelle impostazioni (`impostazioni.installa_hook`, `impostazioni.rimuovi_hook`), non in un'area.
- Non c'è una finestra: i sottocomandi classici (`tcv scan`, `tcv init`, `tcv hook`, `tcv review apply`) restano per le
  persone e la CI; quelli che cambiano dati passano dagli stessi comandi del registro.
- `.tcv.toml` è TOML, non JSON: non ha `schema`.
