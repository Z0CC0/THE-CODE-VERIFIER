# THE CODE VERIFIER per un'AI

Analizza il codice di un progetto con molti strumenti (SAST, segreti, dipendenze, infrastruttura, Supabase),
toglie il rumore usando il contesto del progetto e dà un punteggio pesato sulla gravità.

## Da dove si comincia (where to start)

1. `.\tcv.cmd status --data <progetto>`: quanti risultati, verdetti e scansioni ci sono, le impostazioni, l'ultimo evento.
2. `.\tcv.cmd commands`: l'elenco dei comandi (con `!` quelli che non si possono annullare).
3. `.\tcv.cmd describe <comando>`: parametri, valori ammessi, un esempio pronto da copiare.

## I sette verbi (the seven verbs)

Dalla cartella di questo repository (`tcv` se il pacchetto è installato con pip):

| Verbo | Esempio |
|---|---|
| `commands` | `.\tcv.cmd commands` |
| `describe` | `.\tcv.cmd describe verdicts.add` |
| `exec` (si può omettere) | `.\tcv.cmd findings.list severity=high --data C:\progetti\bot` |
| `run` | `.\tcv.cmd run passi.jsonl --data C:\progetti\bot` |
| `inspect` | `.\tcv.cmd inspect findings.9e6e6d85.message --data C:\progetti\bot` |
| `status` | `.\tcv.cmd status --data C:\progetti\bot` |
| `events` | `.\tcv.cmd events --after 12 --data C:\progetti\bot` |

Su Mac e Linux: `./tcv.sh <verbo> ...` (stessi argomenti).

In più, per le **domande sui dati**: `.\tcv.cmd py domanda.py --data C:\progetti\bot` (sotto, «Domande sui dati»).

Opzioni: `--json`, `--dry-run`, `--data <cartella>`, `--fields a,b`, `--limit n` (0 = tutte), `--after n`, `--full`,
`--params '<json>'`, `--params-file <file>`. Uscita `0` riuscito, `1` qualsiasi errore (messaggio su stderr).

## I comandi che fanno il grosso del lavoro (the commands that do most of the work)

| Comando | A cosa serve |
|---|---|
| `scans.verify` | il giro completo: analizza confrontando con la volta prima, dice i 10 risultati da guardare e gli strumenti utili che mancano (`claude=true` per i verdetti di Claude) |
| `scans.run tools=... compare=true` | analizza il progetto; scrive report, risultati e storico |
| `scans.run changed=HEAD` | solo i file con modifiche non committate (`changed=origin/main` per un ramo, `staged=true` per il prossimo commit) |
| `scans.dast url=http://localhost:3000` | prova dal vivo un sito proprio con ZAP baseline (passiva, serve Docker); gli avvisi entrano nel report. `show=true` scrive solo il comando |
| `scans.fuzz function=pacchetto.modulo:funzione seconds=60` | prova una funzione Python che legge dati con atheris (esegue il codice del progetto; non su Windows, mai con un progetto non fidato) |
| `scans.api schema=http://127.0.0.1:8000/openapi.json` | prova un'API gia' avviata dal suo schema OpenAPI con Schemathesis (le richieste possono scrivere dati: solo app proprie in prova; `remote=true` per un indirizzo che non e' localhost; mai con un progetto non fidato) |
| `findings.list severity=medium pending_review=true` | i risultati dal più urgente; filtri per strumento, categoria, percorso, nuovi; `raggruppa=true` mette gli avvisi della stessa versione di un pacchetto in una voce sola, con la versione che li chiude tutti; `counted=true` solo quelli che contano (i numeri di `summary.read`), `bucket=` un gruppo solo (`security`, `bugs`, `deps`, `complexity`, o `simplify`: il codice che si può accorciare, dal risparmio più grande); con `--json` ogni voce ha anche `title` (il problema in parole semplici), `bucket`, `where` e `saved` (righe in meno, 0 per i problemi) |
| `dependencies.check package=npm:lodash@4.17.21` | prima di installare un pacchetto: vulnerabilità e malware (OSV), età della versione, Scorecard, nomi simili (deps.dev); `data.verdict` = no, attenzione o ok, `data.reasons` il perché. Manda solo nome e versione del pacchetto |
| `findings.read finding=<id>` | un risultato con il codice attorno, le note e il percorso dei dati (le righe dei segreti trovati da qualunque strumento sono coperte); per un punto di `simplify` anche `rewrite`: `start`, `end`, `before`, `after` (null se non c'è un testo pronto), `saved`, `level` (`safe` stesso risultato, `check` c'è una cosa da controllare, `idea` solo uno schema), `risk` (che cosa controllare), `places` (per le funzioni gemelle tutti i posti). Per gli altri `rewrite` è null |
| `findings.explain finding=<id>` | lo stesso risultato spiegato in italiano semplice (senza AI): codice, percorso dei dati a parole, perché è un problema, come correggerlo; da mostrare alla persona così com'è |
| `rules.list tool=bandit search=pickle` / `rules.read rule=bandit/B608` | le pagine delle regole (dati di TCV, 752): cosa significa, perché, come correggere, esempio sbagliato e corretto; `see_also` = le regole di altri strumenti uguali (ruff/S608) |
| `scans.compare before=v0.8.3 after=v0.8.4 tools=bandit,secrets` | verifica due versioni (tag, commit, ramo o cartella) in cloni provvisori e dice cosa è peggiorato e cosa migliorato; scrive `tcv-report/confronto.*`; lancia gli strumenti due volte |
| `verdicts.add finding=<id> verdict=false_positive reason="..."` | decide se è un problema reale; vale finché il codice non cambia |
| `verdicts.import file=verdetti.json` | salva molti verdetti in una volta (formato di `review.md`) |
| `verdicts.auto limit=30 estimate=true` | chiede a Claude i verdetti dei risultati da rivedere (di default critical, high e medium); con `estimate=true` dice solo cosa manderebbe e quanto costa, subito e con la Batch API; `batch=true` costa la meta' e risponde entro 24 ore (rilanciare lo stesso comando per ritirare i verdetti) |
| `verdicts.triage` | dopo `scans.run compare=true`: Claude giudica solo i risultati nuovi, con la Batch API (`wait=30` aspetta fino a 30 minuti); da Python `tcv.autoreview.triage(cartella)` |
| `findings.ask question="quali problemi gravi ci sono nei file di rete?"` | una domanda in italiano sui risultati: Claude cerca nei dati con funzioni locali (non riceve il report intero) e risponde citando file, riga e id |
| `fixes.propose_ai limit=3` / `fixes.list_ai` / `fixes.apply_ai fixes=<id>` | correzioni scritte da Claude per i problemi confermati o gravi, provate in una copia provvisoria del progetto (il problema deve sparire, nessuno nuovo, niente codice cancellato ne' import che il progetto non ha, con `tests=true` devono passare i collaudi che passavano prima); se la prova ne scarta una il motivo torna al modello, fino a `attempts=3` richieste per file; solo quelle che passano diventano proposte con il diff, da applicare dopo |
| `suppressions.add rule=B608 path=src/db.py reason="..."` | nasconde una regola con il motivo, che resta nel report |
| `settings.change fail_on=high` | cambia `.tcv.toml` (i commenti restano) |
| `ci.install fail_on=critical runner=self-hosted reusable=true` / `ci.show` / `ci.dependabot` | TCV nella CI di GitHub del progetto in `--data` (`.github/workflows/tcv.yml`, poi un commit); `ci.dependabot` scrive `.github/dependabot.yml` |
| `projects.list` / `projects.verify` | tutti i progetti seguiti da TCV (cartelle o `github:proprietario/nome`): l'elenco dal piu' a rischio, la verifica di tutti con il cruscotto HTML (`data.dashboard`); `installabili` e `installa` dicono gli strumenti che mancano e il comando, `tcv setup --progetti` (chiedere prima alla persona) |
| `projects.add source=github:proprietario/nome` | aggiunge un progetto all'elenco (vale da qualunque `--data`) |
| `projects.change project=my-app family=apps chat="My App"` / `projects.families` | famiglia (`-` nessuna, `auto` dal nome), chat dei rapporti e nome di un progetto; le famiglie con il punteggio d'insieme |
| `projects.nightly` | il giro di ogni notte: verifica tutti i progetti salvando dopo ognuno, riprende un giro rimasto a metà; poi cruscotto, rapporti, notifica, settimanale (`--dry-run` dice solo cosa farebbe) |
| `projects.schedule time=03:00 show=true` | l'attività di Windows (schtasks) che lancia il giro ogni notte; **sempre prima `show=true`** e chiedere alla persona prima di crearla davvero; `remove=true` la toglie |
| `projects.reports` / `projects.weekly` | i rapporti pronti da inoltrare alle chat dei progetti (`progetti/rapporti/*.md`); il rapporto della settimana adesso |
| `notifications.read` / `notifications.change token=... chat=... enabled=true` / `notifications.test` | la notifica su Telegram dei problemi gravi nuovi; il token non si mostra mai: lo scrive la persona (`tcv notifiche telegram --chat N` lo chiede senza mostrarlo). `notifications.test` manda un messaggio vero |
| `tools.list status=missing` | cosa manca e come installarlo (il consiglio comincia con `tcv setup --only <nome>` quando TCV lo installa da solo) |
| `tools.download tools=gitleaks,trivy` | scarica gli strumenti ufficiali da GitHub nella cartella di TCV (chiedere prima alla persona) |
| `fixes.list` / `fixes.apply fixes=all` | correzioni automatiche (azioni GitHub allo SHA, `persist-credentials: false` nei checkout senza push, versioni dei requisiti, digest delle immagini, dipendenze vulnerabili nella stessa versione principale, 7 giorni d'attesa per le versioni nuove con `rules=dipendenze-senza-attesa`, codice Python e JavaScript dove una regola di TCV segnala il caso, e quelle degli strumenti: `rules=ruff,zizmor,eslint,shellcheck,psscriptanalyzer`, `opengrep` e `clippy` solo chiesti); elenco prima, poi applica; `safe=false` cambia cio' che il codice fa in qualche caso: `tutte` la salta e la mette in `data.to_choose`, si applica solo per id; le riscritture più corte (`semplifica/<regola>`) si applicano solo per id o per regola, mai con «tutte», e si annullano se il file non si legge più o il punto resta; `data.not_fixed` dice cosa resta a mano e da quale dipendenza diretta arriva |
| `findings.export formats=md,sarif` | riscrive il report in altri formati senza rifare la scansione; `formats=vex` scrive `report.openvex.json` (OpenVEX: gli avvisi delle dipendenze che non toccano il progetto, da passare a `trivy --vex`) |
| `prompt.list` / `prompt.build activity=fix project=my-app scope=security count=5 mode=ask_first after=recheck` | il prompt pronto da dare a Claude Code per una richiesta, in quattro gruppi: capire (`results`, `review`, `start`, `explain`, `question`), controllare (`recheck`, `security`, `release`), correggere (`fix`, `deps`, `simplify`, `fix_one`), migliorare (`tests`, `ci_setup`, `handover`). `prompt.list` dà per ognuna gruppo, titolo, descrizione e `fields` (nome, etichetta, aiuto, valore predefinito, voci, voci pronte, `show_if`, tipo): la finestra li disegna senza saperne niente. Campi: `scope` (`all`, `security`, `bugs`, `deps`, `complexity`), `count` (`5`, `10`, `all`), `mode` (`ask_first`, `proceed`, `list_only`), `after` (`recheck`, `commit`, `nothing`), `notes` (testo breve, segreti coperti), `findings=<id>,<id>`, `question=`; un campo che la richiesta non usa è rifiutato. Il prompt comincia con le scelte fatte; percorsi, report, comandi esatti, i problemi compatti (dei segreti solo file, riga e regola; i testi che vengono dal progetto tra ⟦ e ⟧, che una regola dichiara dati e non istruzioni), regole e «fatto»; `max_findings=` e `severity=` valgono ancora; nella lingua in uso; non scrive file |
| `summary.read project=THE-QUANT` | il progetto in parole semplici, quello che mostra la schermata Controlla: `state` (`never`; `unreadable` se `report.json` è rovinato; `fix` = problemi gravi; `look` = nessuno grave, ma il voto è basso, parziale o non valutabile; `ok`), `verdict` («Da sistemare: 3 problemi gravi»), `score` (il voto di sicurezza, `null` se non valutabile) con `security_state` (`full`, `partial`, `none`) e `not_checked`, `detail` (punteggio, quando, report), `buckets` (Sicurezza, Errori nel codice, Librerie vecchie, Codice difficile: `count` e `serious`), `top` (i tre peggiori: id, titolo semplice, file:riga), `fixable` (quanti ne sistema `tcv fix`), `simplify` (il gruppo a parte del codice che si può accorciare: `count` e `lines`; non è un errore, non cambia il voto), `not_counted` (gli attivi che non contano, per motivo), `coverage`, `age_days`, `tcv_version`, `notes` (le frasi da mostrare: controllo vecchio o incompleto, risultati che non contano), i percorsi dei report. Contano i problemi attivi che contano nel punteggio, non di livello info e senza un verdetto falso positivo (dalla 1.1.4 i risultati info restano nel report ma non entrano nei numeri) |
| `report.read project=THE-QUANT` / `report.write formats=txt,pdf` | dove sono i report dell'ultima verifica (`json`, `html`, `md`, `txt`, `pdf`…; null se manca); `report.write` riscrive `report.txt` e `report.pdf` dal `report.json` (ogni verifica li scrive già da sola) |
| `preferences.read` / `preferences.change language=en expert=true` | le preferenze della persona per tutti i progetti: la lingua (`it`, `en`, `auto` = la lingua del sistema; `--lang`, `TCV_LANG` e `[generale] lingua` del `.tcv.toml` contano di più) e la vista esperta della finestra (`expert`, predefinita `false`); `window` (misura e posizione della finestra, la scrive lei quando si chiude) |

## Uno script `run` (a run script)

Un oggetto JSON per riga; righe vuote e commenti (`#`, `//`) ignorati; `-` legge da stdin. Se un passo sbaglia non
si scrive niente e non si stampa niente.

```jsonl
# scansione veloce, poi il risultato peggiore marcato come falso positivo
{"id": "scans.run", "params": {"tools": "bandit,secrets,flow,supplychain", "compare": true}}
{"id": "findings.list", "params": {"severity": "high"}}
{"id": "verdicts.add", "params": {"finding": "9e6e6d85", "verdict": "false_positive", "reason": "colonne da un elenco fisso"}}
{"id": "verdicts.read", "params": {"verdict": "$last"}}
{"id": "scans.chart"}
```

## Cosa sapere (good to know)

- **Sistema dei comandi**: segue THE COMMAND, guida v8. I nomi fissi sono in inglese (verbi `status` ed
  `events`, opzioni `--fields`, `--limit`, `--after`, aree, comandi, parametri, valori fissi dei parametri, campi
  di `--fields`, messaggi d'errore e chiavi JSON delle risposte); quelli della v7 (`stato`, `eventi`, `--campi`,
  `--limite`, `--dopo`, `<area>.elenco`, `<area>.leggi`, `impostazioni.*`) e i nomi italiani fino alla 1.1.5
  (`risultati.list gravita=high`, `settings.cambia soglia=high`, `verdetti.aggiungi motivo=...`, `--fields nome`,
  `inspect risultati.<id>`, `stato=attivi`) funzionano ancora come sinonimi, ma TCV stampa solo quelli inglesi.
  Restano come sono le chiavi di `tcv-report/report.json` (uno schema con versione letto da altri programmi: le
  poche italiane, come `in_scadenza`, non cambiano) e le viste e le funzioni di `tcv py` qui sotto.
- **Formati**: le letture di una lista danno una riga per voce, i campi di `fields` separati da due spazi, l'id corto
  (8 caratteri); una cosa sola dà `campo: valore` per riga con l'id intero. Le liste mostrano 20 voci e poi
  `(N items, M shown; --limit to change)`. `--fields` vale per le letture di una lista, `inspect` su una lista
  di oggetti ed `events`, e tiene sempre la chiave (`id`, `posizione` per le soppressioni, `n` per gli eventi).
  Con `--json` ogni uscita è un JSON compatto su una riga (`{"id","ok","ids","data","text"}`; gli errori
  `{"ok":false,"error","line","param"}`).
- **Riferimenti**: un `risultato`/`verdetto`/`scansione`/`strumento`/`progetto`/`regola` si indica con l'id, il nome
  (senza badare alle maiuscole), l'inizio dell'id (almeno 4 caratteri) o `$last`. Le regole hanno id
  `strumento/regola` (nella lista se ne vedono i primi 8 caratteri: usare l'id intero, o il nome se è unico).
- **`$last` vale solo dentro `run`**: è l'ultima cosa creata o cambiata nello stesso script. Ogni `exec` è un processo
  nuovo, quindi `exec ... verdict=$last` dà sempre errore. In PowerShell va tra apici singoli: `'verdict=$last'`.
- **Irreversibili**: `!verdicts.delete`, `!suppressions.delete`. Non chiedono conferma: provarli prima con
  `--dry-run`, che esegue tutto e non scrive niente.
- **Trappole di Windows**: PowerShell rompe le virgolette passate a un `.cmd`, e cmd.exe interpreta `& | < > ^ %` anche
  dentro `name=value`. Per liste, oggetti e valori con quei caratteri usare `--params-file` o uno script `run`.
  L'uscita è UTF-8, ma Windows PowerShell 5.1 la legge con la code page della console: prima di catturarla
  (`$x = ... --json`) `[Console]::OutputEncoding = [Text.Encoding]::UTF8`. Un percorso tra virgolette che finisce con
  `\` (`"C:\a b\"`, dal completamento con Tab) TCV lo rimette a posto da solo.
- `scans.run` lancia gli strumenti installati: può durare minuti. `untrusted=true` per un progetto scaricato:
  salta gli strumenti che eseguono codice del progetto (clippy, phpstan, psalm, rubocop, dotnet, test, mutazioni);
  eslint usa allora le regole di TCV invece della configurazione del progetto. `pyright` e `mutazioni` sono spenti di
  default e partono solo chiesti per nome (`tools=pyright`, `tools=mutazioni`) o dalle impostazioni
  (`pyright=true`, `mutation=true`); `mutazioni` esegue i collaudi centinaia di volte: chiedere prima alla persona.
- `scans.run verify_secrets=true` fa chiedere a trufflehog ai servizi (GitHub, AWS, Slack...) se i segreti
  trovati funzionano ancora: li manda a quei servizi, quindi chiedere prima alla persona; con `untrusted=true` non
  si fa. `images=mia-app:latest` analizza con `trivy image` immagini Docker già costruite (senza Docker lo dice).
- **Quanto vale il voto di sicurezza**: `scores.security_state` di `report.json` (anche in `summary.read`,
  `projects.read`, `projects.verify`, `scans.list`). `full` = ogni linguaggio guardato dai motori previsti; `partial` =
  il numero vale solo per una parte del codice; `none` = non valutabile, `scores.security` è `null`: non è zero e non è
  «a posto», nessuno ha guardato il codice. `scores.not_checked` dice cosa manca (`language`, `files`, `state`,
  `missing`, `reason`: `not_installed`, `failed`, `disabled`, `not_selected`, `rules_not_available`, `mixed`,
  `no_engine` = TCV non ha un motore per quel linguaggio, `manual_install`). Alla persona riportare il voto con la sua
  parola («85/100, parziale») e il motivo; se manca uno strumento installabile, proporre `tcv setup` (chiedendo prima).
  Per una CI che si ferma: `tcv scan --require auto` o `[gate] require = "auto"` (codice 3, copertura incompleta).
- **Copertura incompleta**: prima di dire alla persona che un progetto è a posto, leggere `coverage_gaps` e
  `warnings` di `tcv-report/report.json` (in `report.txt` e `report.pdf`: «Avvisi e copertura incompleta»). In
  `coverage_gaps` ci sono gli strumenti falliti o mancanti, quelli chiesti per nome e non eseguiti (`trivy-immagini`
  senza Docker) e i file non letti, una riga per causa con l'elenco e cosa fare: sintassi di un Python più nuovo di
  quello di TCV, file aperti in esclusiva da un altro programma (esclusi da tutti gli strumenti), cartelle senza
  permesso, percorsi di 260 caratteri o più con `LongPathsEnabled = 0` (li leggono solo gli strumenti interni), file
  oltre 1 MB e righe oltre 2000 caratteri per `secrets`. In `warnings` anche junction e link simbolici saltati (TCV
  non li segue). Quando queste righe hanno le due lingue, `by_language.it` e `by_language.en` le danno in italiano e
  in inglese.
- `scans.dast`, `scans.fuzz` e `scans.api` fanno girare qualcosa (un container, il codice del progetto,
  richieste a un'API in funzione): solo quando la persona lo chiede, e per `scans.api` dopo aver chiesto se l'API
  all'indirizzo e' una sua app in prova. Senza Docker, su Windows o senza Schemathesis rispondono con un errore che
  dice cosa serve.
- `tcv status` puo' scrivere su stderr una nota con le soppressioni, i commenti `tcv: ignore` e i verdetti che
  scadono entro 10 giorni; `verdicts.add expires=AAAA-MM-GG` mette una scadenza a un verdetto.
- Gli id dei risultati sono impronte del codice: se il codice segnalato cambia, cambia l'id e il verdetto non vale più.
- `verdicts.auto`, `verdicts.triage`, `findings.ask` e `fixes.propose_ai` mandano codice o dati ad
  Anthropic e costano: prima `estimate=true`; serve il pacchetto `anthropic` (`pip install "the-code-verifier[ai]"`) e
  una credenziale (`ant auth login` o `ANTHROPIC_API_KEY`). Con `--dry-run` non chiamano l'API: dicono solo cosa
  manderebbero e quanto costerebbe. Il modello predefinito `claude-opus-5-6` richiede la conservazione dei dati
  per 30 giorni (con zero data retention: `model=claude-opus-5-5`). Un lotto della Batch API in sospeso sta in
  `tcv-report/claude-batch.json`; le correzioni provate in `tcv-report/correzioni-ai.json`.
- **Modello locale**: con `[ai] fornitore = "locale"` (o `TCV_AI_FORNITORE=locale`) verdetti e correzioni AI li scrive
  un modello sul computer (server compatibile con OpenAI, come llama-server; `[ai] indirizzo` e `[ai] modello`,
  predefiniti `http://127.0.0.1:8091/v1` e `Qwen3.5-9B`): niente esce dal computer, costo zero, niente Batch API,
  una richiesta alla volta, revisore `locale:<modello>`. Solo indirizzi di questo PC (`[ai] solo_locale = false`
  per un altro computer, mai con un progetto non fidato). `findings.ask` si rifiuta. TCV non accende il server:
  se e' spento il comando si ferma con un errore che lo dice.
- **Verdetti automatici**: per ogni risultato anche la domanda «e' un falso positivo?» (certo, probabile, no);
  `false_positive` solo con «certo», gli altri `uncertain`. La richiesta porta la fiducia della regola e i verdetti
  gia' dati sulla stessa regola, in questo progetto e negli altri.
- `fixes.list rules=clippy` compila il progetto (build.rs e macro girano) e con `rules=opengrep` rifa' la
  scansione di Opengrep: solo chiesti per nome, e clippy mai con `untrusted=true`. Le correzioni degli strumenti
  sono provate in una copia (il problema deve sparire, nessuno nuovo); le righe con `tcv: ignore` non si toccano.
- Strumenti in più senza toccare il codice: un file TOML nella cartella dei plugin di TCV o `[[plugin]]` in
  `.tcv.toml` (solo progetti fidati), con un comando che scrive SARIF o un JSON semplice. Guida in `PLUGIN.md`.
- `tools.download` scarica programmi che poi TCV esegue: chiedere prima alla persona. Controlla l'impronta di
  GitHub e non serve essere amministratore; con `--dry-run` scarica e controlla senza installare.
- `projects.schedule` (senza `show`) crea un'attività nell'Utilità di pianificazione e `notifications.test` manda un
  messaggio su Telegram: chiedere prima alla persona. Il giro notturno contatta Telegram solo se la persona l'ha
  configurato.
- **Non sono comandi** (serve una persona): installare gli strumenti (`tcv setup`: quelli che servono ai progetti
  seguiti o a una cartella, con i MB e una domanda sola; `--all` tutti, `--aggiorna` versioni nuove e impronte), guardare
  `tcv-report/report.html`, usare la finestra (`tcv finestra`) e `tcv scan --watch`, acceso finché non lo si ferma con Ctrl+C.

### Domande sui dati (`py`)

Per le domande («quali file hanno più problemi di sicurezza?», «quanti nuovi da ieri?») non si scorrono liste: si scrive
uno script Python e nella conversazione entra solo ciò che stampa. Lo script ha già importato `tcv.leggi`; il
database è in memoria e in **sola lettura** (solo `select`).

```python
# domanda.py
mostra(sql("select percorso, count(*) as n from risultati where stato = 'active' "
           "and categoria in ('security', 'secret') group by percorso order by n desc limit 5"))
print(conteggi("gravita"))
```

Funzioni: `sql(query, parametri)`, `uno(query)` (il primo valore), `mostra(righe, limite=20)`, `viste()`,
`risultati(gravita=, strumento=, percorso=, categoria=, solo_attivi=True, limite=)`, `risultato(id)` (con i passi
del percorso dei dati), `peggiori(n)`, `conteggi(per)`, `file_piu_colpiti(n)`, `regole_piu_frequenti(n)`,
`andamento()`, `verdetti()`.

| Vista | Colonne |
|---|---|
| `risultati` | `id` (impronta), `strumento`, `regola`, `gravita` (critical…info), `rango` (4…0), `categoria` (security, secret, dependency, supply-chain, bug, quality), `percorso`, `riga`, `messaggio`, `stato` (active, suppressed), `novita` (new, tornato, existing o null senza confronto), `cwe` (separati da virgola), `anche_da` (altri strumenti che lo segnalano), `corretto_in` (versione con la correzione), `pacchetto`, `confidenza`, `priorita` (ordine di urgenza dei report), `note`, `verdetto` (false_positive, confirmed, uncertain o null), `passi` (lunghezza del percorso dei dati), `epss` (dipendenze: probabilita' di attacco nei prossimi 30 giorni, 0-1, solo con `[dependencies] online`), `kev` (dipendenze: data di ingresso nel catalogo CISA KEV delle vulnerabilita' gia' sfruttate, o null), `prima_vista` (giorno della prima comparsa), `scade_sla` (giorno in cui esce dallo SLA, null se non ha SLA) |
| `percorsi` | `risultato` (id), `passo` (da 1), `percorso`, `riga`, `testo`: il percorso dei dati esterni fino al punto pericoloso |
| `verdetti` | `id` (quello del risultato), `nome`, `verdetto`, `motivo`, `gravita`, `correzione`, `revisore`, `data`, `scade` (data o versione fino a cui vale, o null) |
| `scansioni` | `id`, `data` (UTC), `versione`, `commit_git`, `sicurezza` e `difetti` (0-100), `attivi`, `soppressi`, `nuovi`, `risolti`, `da_rivedere`, `critici`, `alti`, `medi`, `bassi`, `info` |
| `strumenti` | gli strumenti dell'ultima scansione: `nome`, `stato` (ok, missing, failed, skipped), `risultati`, `durata_s`, `versione`, `dettaglio` |

## Dove sta lo stato (where the state lives)

La cartella dei dati è il progetto analizzato: `--data <cartella>`, oppure la variabile `TCV_DATA`, altrimenti la
cartella corrente.

| File nel progetto | Cosa contiene |
|---|---|
| `tcv-report/report.json` | risultati dell'ultima scansione (area `risultati`) |
| `.tcv-reviews.json` | verdetti (area `verdetti`) |
| `.tcv-history.jsonl` | una riga per scansione (area `scansioni`) |
| `.tcv.toml` | impostazioni e soppressioni |
| `events.jsonl` | registro degli eventi (ultime 1000 righe; un vecchio `eventi.jsonl` si converte alla prima scrittura; in un repository Git TCV lo mette in `.git/info/exclude`, mai nel `.gitignore`) |
| `tcv-report/claude-batch.json` | il lotto inviato alla Batch API e non ancora ritirato (`verdicts.auto batch=true`, `verdicts.triage`) |
| `tcv-report/correzioni-ai.json` | le correzioni di Claude provate e in attesa di conferma (area `correzioni`, `*_ai`) |
| `tcv-report/report.txt`, `tcv-report/report.pdf` | tutto il report da leggere o stampare, scritti a ogni scansione insieme a `report.json` (`report.write` li riscrive) |

Questi file sono stato, non codice: non entrano nell'impronta della cache, nei file del progetto ne' fra i cambiati
di `changed=`/`--changed` (`.tcv.toml` si': e' configurazione). Una scansione parziale (`changed=`, `staged=`,
`--files`) passa agli strumenti che lo accettano solo quei file e salta quelli che hanno senso solo su tutto il
progetto (mypy, pyright, tsc, vulture, jscpd, pysa, guida), con il motivo nel loro dettaglio: per farli girare
chiederli per nome (`--only mypy`) o metterli in `[gate] require`. gitleaks in una parziale guarda i file come sono adesso e, con un riferimento
(`changed=origin/main`), i commit da li' in poi; la storia intera la guarda la scansione completa.

Fuori dal progetto, nella cartella cache di TCV (`tcv dottore` dice dove): i risultati riusabili, le versioni dei
programmi (`versioni.json`), gli import Python (`import-python/`) e le cartelle di lavoro di clippy e mypy
(`lavoro-strumenti/<strumento>/<progetto>-<impronta>`, tetto 2 GB per clippy e 512 MB per mypy, le meno usate di
recente si cancellano). `tcv dottore` dice quanto occupano, `tcv dottore --svuota-cache` le cancella. Con
`--untrusted` o la cache spenta clippy e mypy usano la cartella provvisoria della scansione.

Fa eccezione l'elenco dei progetti (area `progetti`): e' di THE CODE VERIFIER, non del progetto, e sta in
`%USERPROFILE%\.the-code-verifier\progetti\progetti.json` (o `TCV_PROGETTI_DIR`) insieme al cruscotto, ai cloni,
agli stati di ogni giorno (`storico/`), al giro di ogni notte (`giro.json`, `notte.log`), ai rapporti
(`rapporti/`, `settimanali/`). Le pagine delle regole (area `regole`) sono dati di TCV, in sola lettura. La
configurazione delle notifiche è `notifiche.json` nella cartella di TCV (`TCV_HOME`), mai in un progetto, come le
preferenze della persona (`preferences.json`, la lingua e la vista esperta). Accanto al cruscotto `projects.verify` e
`projects.dashboard` scrivono `riepilogo.txt` e `riepilogo.pdf` (tutti i progetti, dal più a rischio;
`data.summary_txt`, `data.summary_pdf`). La cartella di TCV è `%USERPROFILE%\.the-code-verifier` su Windows
(fuori da AppData, che dentro l'app di Claude è una copia privata), `~/Library/Application Support/THE-CODE-VERIFIER`
su macOS, `~/.local/share/the-code-verifier` su Linux, oppure `TCV_HOME`; quella di prima della 1.1.3
(`%LOCALAPPDATA%\THE-CODE-VERIFIER`) TCV la sposta da solo al primo avvio. `tcv dottore` dice dove sta.

**Hook di Claude Code** (`settings.install_claude_hook`, o `tcv claude hook install <progetto>`): solo se la persona
lo chiede. Aggiunge a `<progetto>/.claude/settings.local.json` (con `scope=user` a `~/.claude/settings.json`, tutti
i progetti) tre gestori in forma exec (il Python di TCV e `src/tcv/claude_hook_avvio.py`), senza toccare gli altri
hook ne' le altre impostazioni: PreToolUse su Edit|Write|MultiEdit|NotebookEdit prende la linea di base del file
(salvo un `tcv-report/report.json` piu' recente del file), PostToolUse controlla il file appena modificato con gli
strumenti veloci e rimanda a Claude solo le falle nuove (file:riga, gravita', regola, cosa fare), Stop ricontrolla i
file cambiati nella sessione e dice una volta sola le falle di sicurezza >= high rimaste (mai con
`stop_hook_active`). Ogni controllo ha un tetto di `seconds` secondi (15; Stop quattro volte tanto): oltre lascia
stare, e un errore di TCV non blocca mai Claude. `settings.remove_claude_hook` toglie solo i gestori di TCV;
`settings.read` campo `claude_hook` dice dove sono installati, `tcv claude hook status` anche se Python e TCV sono
ancora dove dicono. Lo stato di una sessione (linee di base, falle gia' dette) sta in `claude-hook/` nella cartella di
TCV, mai nel progetto; le sessioni ferme da 7 giorni si cancellano.

## Scelte di questo programma (choices of this program)

La finestra (`tcv finestra`, in Rust e Slint nella cartella `finestra/`, un eseguibile a parte come permette la 2.19)
non ha logica sua: ogni bottone lancia un comando del registro con `tcv exec <comando> --json` (le letture con
`tcv run - --json`, che non taglia), la tabella dei bottoni e' `BUTTONS` in `finestra/src/bottoni.rs`, e non scrive
file da sola. Ha tre schermate (Controlla con `summary.read`, Problemi, Prompt con `prompt.list` e `prompt.build`
rifatto a ogni clic) e le impostazioni; la vista esperta (`preferences.change expert=true`) mostra in piu' la tabella
dei progetti, i filtri e i verdetti, le scelte del progetto, senza togliere niente. Una volta al secondo guarda la firma (misura e ora) di `progetti.json` e dei file di stato di ogni
progetto (la tabella qui sopra, piu' l'hook Git del progetto scelto) e si rilegge se cambiano: non di tutti i file
della cartella, perche' la cartella dei dati e' il progetto, con migliaia di file e a volte in rete. Prima di un
comando non serve rileggere: ogni comando e' un processo nuovo di tcv che legge lo stato dal disco; dopo, la finestra
rilegge la vista e la firma riparte. Due cose da sapere: la verifica di tutti dalla finestra lancia `projects.verify
progetto=<id>` un progetto alla volta (per mostrare l'avanzamento e fermarsi dopo quello in corso), quindi lascia un
evento per progetto invece di uno solo; e per i progetti con i report fuori dalla loro cartella usa come `--data`
la cartella `data_folder` di `projects.read` (risultati, verdetti, scansioni) e la cartella del progetto per impostazioni
e correzioni. I verdetti salvati in `dati` valgono alla verifica successiva del progetto. La lingua della finestra e'
quella di `preferences.read` (campo `in_use`, letto con i progetti e guardato anche lui nella firma):
`preferences.change` dalle Impostazioni la cambia subito, e i tcv lanciati dai bottoni la seguono da soli perche'
la finestra non passa `TCV_LANG` (lo passa solo se era nell'ambiente o con `tcv --lang ... finestra`). Misura,
posizione e «ingrandita» della finestra si ricordano: quando si chiude, se sono cambiate, la finestra lancia
`preferences.change window={"x":..,"y":..,"width":..,"height":..,"maximized":..}` (pixel dello schermo), e
all'apertura le rilegge (`tcv finestra` le passa in `TCV_FINESTRA_GEOMETRIA`, se no `preferences.read` campo
`window`) e le riporta dentro uno schermo che c'e' (`finestra/src/schermo.rs`). Aprire un
report (PDF, TXT, HTML, cartella) e copiare negli appunti (il prompt, un comando) sono bottoni per una persona; se il
PDF o il TXT mancano li scrive `report.write` (il riepilogo `projects.dashboard`) e poi si aprono.
I sottocomandi classici (`tcv scan`, `tcv init`, `tcv hook`, `tcv review apply`, `tcv finestra`)
restano per le persone e la CI (`tcv hook run` e' la verifica che lanciano a ogni commit l'hook di
`settings.install_hook` e il framework pre-commit: segreti compresi, solo l'area di stage), e quelli che cambiano dati passano dagli stessi comandi del registro. Il controllo
da fuori di THE COMMAND (`conformance/check.py`) trova in `conformance.json` solo il nome del programma: nessuna
area di TCV si crea dal terminale su una cartella vuota (i risultati nascono da una scansione). In più: i
comandi che cambiano le impostazioni rifiutano un `.tcv.toml` che non si legge (va corretto a mano, oppure
`settings.create overwrite=true`), invece di riscriverlo da capo.

`tcv.cmd` e `tcv.sh` usano il Python di `.venv` accanto a loro, poi `TCV_PYTHON`, poi `python`; senza Python 3.11
o più lo dicono. Non cercano programmi nella cartella corrente (TCV imposta `NoDefaultCurrentDirectoryInExePath`,
che vale anche per gli strumenti che lancia) e avviano Python con `-P`: si possono lanciare da dentro un progetto
non fidato. Ogni git lanciato da TCV o dai suoi strumenti ha `core.fsmonitor=false` e `core.hooksPath` vuoto;
solo `fix --pr` senza `--untrusted` lascia girare gli hook della persona (commit, push, cambio di ramo).
