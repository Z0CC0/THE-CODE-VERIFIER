# Aggiungere uno strumento a THE CODE VERIFIER

Si puo' aggiungere uno strumento senza toccare il codice di TCV, in due modi:

| Modo | Per chi | Cosa serve |
|---|---|---|
| **Dichiarazione TOML** (questa guida) | qualunque programma che scrive i risultati in SARIF o in un JSON semplice | un file `.toml` di poche righe |
| Pacchetto Python con entry point `tcv.tools` | chi vuole scrivere l'adattatore in Python (una sottoclasse di `tcv.tools.Tool`) | un pacchetto installato nello stesso ambiente di TCV, vedi `plugin_tools` in `src/tcv/tools/__init__.py` |

Lo strumento aggiunto si comporta come quelli interni: compare in `tcv tools`, si sceglie con `--only` o si spegne con `[scan] disable`, i suoi risultati entrano nel report, nei punteggi, nel confronto con la scansione prima, nella revisione e nelle soppressioni (`# tcv: ignore[regola] motivo`).

## Dove si mette la dichiarazione

- **Nella cartella dei plugin di TCV**: vale per tutti i progetti. E' `plugin` dentro la cartella di TCV: `%USERPROFILE%\.the-code-verifier\plugin` su Windows, `~/Library/Application Support/THE-CODE-VERIFIER/plugin` su macOS, `~/.local/share/the-code-verifier/plugin` su Linux (con `TCV_HOME` impostata: `$TCV_HOME/plugin`; `TCV_PLUGIN_DIR` la sposta dove si vuole). Un file `.toml` per strumento, accanto agli eventuali script. E' come installare un programma: mettere solo cio' di cui ci si fida.
- **Nel progetto**, in `.tcv.toml`, come `[[plugin]]`: vale solo per quel progetto. Poiche' fa eseguire un comando scelto dal progetto, **con `--untrusted` la dichiarazione si ignora** (lo strumento compare come saltato) e conta sempre come "esegue codice del progetto".

## L'esempio che funziona

In `esempi/plugin/` c'e' un plugin completo: segnala le istruzioni di debug dimenticate (`breakpoint()`, `pdb.set_trace()`, `debugger;`, `console.log`). Per provarlo:

```bash
# Windows (PowerShell): la cartella dei plugin
mkdir "$env:USERPROFILE\.the-code-verifier\plugin"
copy esempi\plugin\* "$env:USERPROFILE\.the-code-verifier\plugin\"
tcv tools                                  # compare debug-rimasti
tcv scan C:\percorso\progetto --only debug-rimasti
```

La dichiarazione (`esempi/plugin/debug-rimasti.toml`):

```toml
nome = "debug-rimasti"
descrizione = "Istruzioni di debug dimenticate nel codice (breakpoint, pdb, debugger, console.log)"
comando = ["{python}", "{plugin}/debug_rimasti.py", "--elenco", "{elenco}", "--uscita", "{uscita}"]
formato = "json"
uscita = "file"
quando = ["*.py", "*.js", "*.jsx", "*.ts", "*.tsx", "*.mjs", "*.cjs"]
categoria = "bug"
gravita = "low"
timeout = 120
codici_ok = [0]
cache = true
```

Lo script (`esempi/plugin/debug_rimasti.py`, solo libreria standard) legge l'elenco dei file, cerca le righe e scrive i risultati nel JSON semplice; con `--sarif` scrive SARIF 2.1.0.

## Le chiavi

| Chiave | Obbligatoria | Cosa vuol dire |
|---|---|---|
| `nome` | si' | nome dello strumento: minuscole, cifre e trattini, al massimo 40 (es. `todo-check`). Non puo' essere quello di uno strumento che c'e' gia' |
| `comando` | si' | il programma e i suoi argomenti, come lista. Si lancia nella cartella del progetto, senza shell |
| `formato` | | `sarif` (default) o `json` |
| `uscita` | | `stdout` (default: i risultati sono cio' che il comando stampa) o `file` (il comando li scrive in `{uscita}`) |
| `quando` | | glob dei file che lo riguardano (`["*.go"]`): se nel progetto non ce n'e' nessuno lo strumento si salta, e `{elenco}` contiene solo quelli. Vuoto = sempre |
| `descrizione` | | una riga per `tcv tools` |
| `categoria` | | per i risultati che non la dicono: `security`, `secret`, `dependency`, `supply-chain`, `bug` (default), `quality` |
| `gravita` | | per i risultati che non la dicono: `critical`, `high`, `medium` (default), `low`, `info` |
| `timeout` | | secondi massimi (default 600; vale anche il limite di `[scan] timeout`) |
| `codici_ok` | | codici di uscita che vogliono dire "ha finito" (default `[0, 1]`: molti strumenti escono con 1 quando trovano qualcosa). Un altro codice = strumento fallito, mai "nessun problema" |
| `esegue_codice_del_progetto` | | `true` se il comando carica o esegue codice del progetto (script di build, plugin, collaudi): con `--untrusted` si salta. Per i `[[plugin]]` di `.tcv.toml` e' sempre vero |
| `cache` | | `true` se a parita' di file il risultato e' lo stesso (nessuna rete, nessun database che cambia): TCV puo' riusarlo |
| `installa` | | il suggerimento mostrato quando il programma non c'e' (es. `go install github.com/securego/gosec/v2/cmd/gosec@latest`) |

Segnaposto negli argomenti di `comando`:

| Segnaposto | Diventa |
|---|---|
| `{cartella}` | la cartella del progetto |
| `{uscita}` | un file provvisorio dove scrivere i risultati (con `uscita = "file"`) |
| `{elenco}` | un file di testo con i percorsi da guardare, uno per riga, relativi al progetto (solo quelli di `quando`; con `--changed` solo quelli cambiati) |
| `{plugin}` | la cartella del file `.toml` (solo nella cartella dei plugin di TCV) |
| `{python}` | l'interprete Python che fa girare TCV |

Un errore nella dichiarazione non rompe le scansioni: lo strumento compare come fallito (`plugin-<nome del file>`) con l'errore da correggere. Un errore in un `[[plugin]]` di `.tcv.toml` invece rende la configurazione non valida, come le altre chiavi sbagliate (`tcv config .` dice cosa correggere).

## I formati

**SARIF 2.1.0**: TCV legge `runs[].results[]`: `ruleId`, `level` (`error` = high, `warning` = medium, `note` = low, `none` = info; o la proprieta' `severity` del risultato o della regola, che vince), `message.text`, la prima `locations[].physicalLocation` (`artifactLocation.uri` relativo al progetto o `file://`, `region.startLine`). I CWE si prendono dall'id della regola, dai `tags` (`external/cwe/cwe-79`) e dalle `relationships` della regola; la categoria dalla proprieta' `category`.

**JSON semplice**: una lista di risultati, oppure `{"results": [...]}`:

```json
{"results": [
  {"path": "src/app.py", "line": 12, "rule": "pdb", "message": "pdb.set_trace() ferma il programma",
   "severity": "medium", "category": "bug", "cwe": "CWE-489"}
]}
```

`path` (relativo al progetto, o assoluto dentro il progetto) e `message` servono; `line`, `rule`, `severity`, `category`, `cwe` (testo o lista) e `confidence` si possono omettere. Un risultato senza messaggio si salta. Vanno bene anche i nomi italiani (`percorso`, `riga`, `regola`, `messaggio`, `gravita`, `categoria`).

## Un programma vero in SARIF

Molti strumenti scrivono gia' SARIF. Per esempio gosec (Go), nella cartella dei plugin di TCV (`gosec.toml`):

```toml
nome = "gosec-sarif"
descrizione = "gosec con le sue regole, in SARIF"
comando = ["gosec", "-fmt", "sarif", "-out", "{uscita}", "-quiet", "./..."]
formato = "sarif"
uscita = "file"
quando = ["*.go"]
categoria = "security"
codici_ok = [0, 1]
installa = "go install github.com/securego/gosec/v2/cmd/gosec@latest"
```

(Questo e' un esempio da adattare: TCV ha gia' gosec dentro golangci-lint.)

## Nel progetto

```toml
# .tcv.toml
[[plugin]]
nome = "regole-interne"
descrizione = "I controlli della squadra"
comando = ["python", "strumenti/controlli.py", "--sarif", "{cartella}"]
formato = "sarif"
quando = ["*.py"]
```

Il comando gira solo se il progetto e' fidato; `tcv config .` mostra i plugin dichiarati.
