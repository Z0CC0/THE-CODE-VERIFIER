# THE CODE VERIFIER per VS Code

Mostra gli avvisi di THE CODE VERIFIER (`tcv`) nell'editor: sottolineature e pannello Problemi.
Ogni avviso porta il codice `<strumento>/<regola>` e, quando TCV lo conosce, il percorso dei dati
dall'ingresso al punto pericoloso (nelle informazioni collegate).

## Cosa serve

TCV, in uno di questi modi:

- `tcv` nel PATH (installato con pip): non serve impostare niente;
- il repository di TCV scaricato, usato con `tcv.cmd`: l'estensione trova da sola il `tcv.cmd` nel PATH, in
  `Desktop\THE-CODE-VERIFIER`, in `source\repos\THE-CODE-VERIFIER` o nella cartella scritta nella skill di
  Claude Code (`tcv claude installa`); altrove, `tcv.comando` = il percorso completo di `tcv.cmd`;
- un ambiente Python dove TCV è installato: `tcv.comando` = il suo python, `tcv.argomenti` = `["-m", "tcv"]`.

L'estensione avvia i programmi senza shell, apposta, così un nome di file non può mai diventare un comando.
Per questo `tcv.cmd` non viene eseguito: si fa ciò che fa lui (il python di `.venv` accanto, poi `TCV_PYTHON`,
poi python dal PATH, con `-P -m tcv.cli` e `PYTHONPATH` verso la sua cartella `src`). Gli altri script `.cmd`,
`.bat` e `.ps1` non partono. Se TCV non si trova, il messaggio dice dove ha cercato e cosa impostare; il canale
*THE CODE VERIFIER* scrive quale TCV usa.

## Installazione a mano

1. Nella vista Estensioni: menu `...` → *Installa da VSIX...* → scegli `the-code-verifier-0.1.0.vsix`.
2. Oppure da terminale: `code --install-extension the-code-verifier-0.1.0.vsix`.

## Comandi

- **TCV: verifica il file aperto**: con tutti gli strumenti (o `tcv.strumenti`)
- **TCV: verifica i file cambiati**: i file non ancora committati (`--changed`), in ogni cartella aperta
- **TCV: verifica tutto il progetto**: la verifica completa, può durare minuti
- **TCV: togli gli avvisi**

Con `tcv.alSalvataggio` attivo ogni file salvato viene verificato da solo: solo quel file (`--files`) e solo
gli strumenti veloci, gli stessi dell'hook dei commit, con le regole di Opengrep incluse in TCV (niente
download): qualche secondo. Un salvataggio nuovo annulla la verifica precedente dello stesso file ancora in corso. Il canale di uscita *THE CODE VERIFIER* mostra
il comando lanciato e gli errori di TCV.

## Impostazioni

- `tcv.alSalvataggio` (sì): verifica al salvataggio.
- `tcv.comando` (`tcv`): il programma da lanciare, il percorso di `tcv.cmd` o quello di un python.
- `tcv.argomenti` (`[]`): argomenti prima di `scan`, es. `["-m", "tcv"]`.
- `tcv.strumenti` (vuoto = tutti): gli strumenti dei comandi, passati a `--only`.
- `tcv.strumentiAlSalvataggio` (vuoto = i veloci): gli strumenti della verifica al salvataggio.
- `tcv.nonFidato` (no): aggiunge `--untrusted`, cioè nessuno strumento esegue codice del progetto.
- `tcv.gravitaMinima` (`low`): `critical` e `high` diventano errori, `medium` avvisi, `low` informazioni,
  `info` suggerimenti.
- `tcv.barraDiStato` (sì): numero di avvisi nella barra di stato.

In uno spazio di lavoro che VS Code considera non fidato, TCV gira sempre con `--untrusted` e i valori
di `tcv.comando`, `tcv.argomenti` e `tcv.nonFidato` scritti nella cartella vengono ignorati.

`tcv` si cerca solo nelle cartelle assolute del PATH e nei posti detti sopra (mai nella cartella aperta) e parte
da una cartella provvisoria, non da quella del progetto: un `tcv.exe` messo nel progetto non parte, e con
`python -m tcv` i moduli del progetto non vengono importati.

## Ricompilare

```
npm ci --ignore-scripts
npm run collaudo
npm run pacchetto
```
