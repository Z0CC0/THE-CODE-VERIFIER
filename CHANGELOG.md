# Changelog

Numerazione: `1.1.8 -> 1.1.9 -> 1.2.0 -> 1.2.1 ... 1.9.9 -> 2.1.0`
(l'ultima cifra sale di uno alla volta; dopo il 9 sale quella centrale e l'ultima riparte da 0,
fino alla 1.1.9 ripartiva da 1; dopo X.9.9 sale la prima e si riparte da X+1.1.0). Calcolo automatico:
`python scripts/bump_version.py`.

Ogni voce comincia con `### In breve`: una frase e pochi punti, ognuno con la sua area.
Quel testo diventa la Release su GitHub dopo che la CI ha passato i collaudi su `main`
(`release.yml`); il resto della voce e' il dettaglio. Il tag `vX.Y.Z` va pubblicato con Git
insieme al commit.

## [1.2.1] - 2026-12-30

### In breve

Il voto di sicurezza ora dice quanto vale, i falsi allarmi sono molti meno, e la precisione di TCV si misura: i numeri sono pubblici, anche quelli brutti.

- **Il voto dice quanto vale**: un codice che nessuno ha guardato non prende piu' 100. Se manca un motore di sicurezza il numero ha accanto «parziale» e non e' mai verde; se non ha guardato nessuno il voto e' «non valutabile», col motivo («3 file Go, Java e PHP non controllati»). Vale nella finestra e in ogni report.
- **«Tutto a posto» solo quando e' vero**: niente problemi gravi, tutto il codice guardato, voto di sicurezza verde e voto del codice non rosso. Altrimenti, in giallo, «Nessun problema grave, ma 7 da guardare».
- **Meno falsi allarmi** in Python e JavaScript/TypeScript: quando uno strumento segnala un'operazione, TCV guarda se il dato e' gia' stato reso sicuro (un numero, un elenco fisso, un percorso controllato, un testo protetto, uno schema), anche in un'altra funzione, in un decoratore o in un middleware. Se e' cosi' il risultato resta nel report come informativo e dice quale controllo e a quale riga. Un controllo che non basta non cambia niente.
- **La precisione si misura**: su 80 casi mai visti da chi ha fatto le correzioni i falsi allarmi scendono da 18 a 9 su 40, coi pericoli trovati invariati (25 su 40). Sui 374 casi del progetto scendono da 83 a 2 su 187, coi pericoli invariati (166 su 187). La prova gira a ogni modifica e si ferma se un caso peggiora: tutto in `PRECISIONE.md`.
- **Per la CI**: `--require auto` (anche `[gate] require = "auto"` e nell'azione GitHub) ferma il controllo se manca un motore previsto per i linguaggi del progetto.
- **Nei dati**: `scores.security` puo' essere `null`; nuovi `scores.security_state` e `scores.not_checked`. I report di prima si leggono come prima.
- **Da sapere**: per Swift, Dart e Lua TCV non ha un motore di sicurezza e ora lo dice; i progetti che ne hanno almeno il 10% risultano parziali.
- **File JavaScript scritti su Windows**: con gli a capo di Windows una regola di Opengrep (le pagine costruite incollando testo) non scattava mai. Ora quei file vengono letti come gli altri.
- **Corretto**: `os.path.commonpath` vale come controllo del percorso; un file del progetto chiamato come un modulo di Python non nasconde piu' i pericoli.
- **Versione**: pubblicata dopo i collaudi completi sul PC (SUITE verdi, 115 della finestra).

## [1.2.0] - 2026-12-29

### In breve

TCV ora dice anche cosa si puo' riscrivere piu' corto, con il prima, il dopo e le righe risparmiate, e vede 15 difetti di sicurezza in piu' in Python e JavaScript/TypeScript.

- **Si puo' semplificare**: lo strumento interno `semplifica` trova il codice che si accorcia davvero in Python, JavaScript/TypeScript, PowerShell e Rust, e le funzioni copiate in piu' file. Propone solo cio' che toglie almeno 3 righe (`[semplifica] min_saved`). Sta in un gruppo a parte: non abbassa il voto e non entra nei quattro numeri.
- **Quanto fidarsi**: ogni proposta dice se fa la stessa cosa, se c'e' una condizione da controllare (e quale) o se e' solo un'idea. Le riscritture si applicano solo scegliendole, per id o per regola, mai con «tutte», e sono provate prima di essere scritte.
- **Con Claude**: la richiesta `simplify` parte dai punti che risparmiano di piu' e chiede collaudi verdi prima e dopo; vale anche per un punto solo.
- **Finestra**: Controlla dice in una riga quanti punti si accorciano; nei Problemi il gruppo «SI PUÒ SEMPLIFICARE» mostra il codice com'e' e come diventa. SEMPLIFICALO prepara il messaggio per Claude, NON MI SERVE mette da parte il punto e «MESSI DA PARTE» lo riporta.
- **Sicurezza, 15 regole nuove**: segreti con un valore di riserva nel codice, codici di recupero che si indovinano, permessi che in caso di errore dicono si', elenchi di ammessi che da vuoti fanno passare tutti, rotte che mostrano l'ambiente o restano in debug, GraphQL aperto, accessi senza limite di tentativi o che rivelano chi e' iscritto, sessioni non rinnovate, elenchi senza un massimo, server su 127.0.0.1 che obbediscono a qualunque pagina web, aggiornamenti Electron che tornano indietro o non controllano la firma, canali IPC che non guardano chi chiama.
- **Controllo di sicurezza con Claude piu' a fondo**: elenco degli ingressi, difetti di logica, una seconda lettura che prova a smentire ogni problema, un collaudo per ogni correzione.
- **Frecce**: nella finestra passano da un pezzo all'altro come Tab; nella lista e nei testi lunghi scorrono ed escono ai due capi; tendina e menu si aprono con Alt+freccia giu'.
- **Voto dei progetti Rust**: gli avvisi di clippy che accorciano di almeno 3 righe stanno ora in «Si puo' semplificare» e non pesano piu', quindi il voto puo' salire un po'.
- **Misure**: su dieci progetti veri 43 punti da semplificare, 248 righe in meno, aperti a mano uno per uno. Le regole di sicurezza nuove li' danno 8 risultati, tutti giusti e tutti della stessa regola (canali IPC); le altre 14 sono provate solo su esempi e su 44.000 file di librerie.
- **Numerazione**: dopo x.y.9 viene x.(y+1).0.
- **Versione**: pubblicata dopo i collaudi completi sul PC (1993 verdi, 113 della finestra).

## [1.1.9] - 2026-12-27

### In breve

La finestra entra in ogni schermo e si usa anche senza mouse: barre di scorrimento, misura e posizione ricordate, tutta la tastiera, i nomi per il Narratore, la dimensione del testo di Windows. Seconda parte del controllo della finestra (punti 26-33).

- **Barre di scorrimento**: dove il contenuto non ci sta c'e' una barra che si vede e si trascina (viste, lista dei problemi, testo del prompt, tendina dei progetti, messaggio in basso). La tabella dei progetti della vista esperta scorre di lato da sola.
- **Niente esce dal pannello**: «E' UN FALSO ALLARME?» e le altre file di bottoni vanno a capo quando lo spazio e' poco.
- **Schermi**: la finestra si apre dentro l'area di lavoro, anche su un 1080p al 150-200%, dove prima i tasti chiudi e riduci finivano fuori. Misura, posizione e «ingrandita» restano ricordate da un avvio all'altro e tornano dentro lo schermo se questo cambia. `preferences.change` accetta `window`, e `preferences.read` lo restituisce.
- **Barra del titolo**: il doppio clic ingrandisce e ripristina; il tasto □ si presenta a Windows 11 come il tasto «ingrandisci», per i layout di Snap.
- **Tastiera**: ogni bottone, interruttore e lista si raggiunge con Tab e si preme con Invio o Spazio; un bordo mostra dove si e', solo quando si usa la tastiera. Ctrl+1/2/3 aprono Controlla, Problemi e Prompt, Esc torna indietro, F5 rilegge. Le fermate invisibili non ci sono piu'; tendina, menu e lista si usano con le frecce.
- **Narratore**: la finestra parla con i lettori di schermo: ogni elemento ha il suo ruolo, il suo nome nella lingua scelta e il suo stato; i messaggi vengono letti da soli.
- **Testo**: nessuna scritta sotto gli 11 punti; la «Dimensione testo» di Windows (100-225%) viene seguita anche a finestra aperta; nella lista dei problemi la gravita' e' scritta a parole, non solo col colore.
- **Non ancora**: il contrasto elevato di Windows e una pagina di aiuto con F1.
- **README**: il repository, l'azione e l'immagine Docker sono pubblici, e ora il testo lo dice (parlava ancora di accesso da abilitare).
- **Collaudi della finestra**: da 55 a 92, con tasti, nomi per il Narratore, misure su schermi e scale diverse.
- **Versione**: pubblicata dopo i collaudi completi sul PC (1744 verdi, 92 della finestra).

## [1.1.8] - 2026-12-27

### In breve

GitHub di nuovo in ordine: la CI torna verde su Linux e Windows, l'azione di GitHub con gli strumenti scaricati funziona, l'immagine Docker ha tutti gli strumenti e si pubblica, le release ci sono tutte.

- **Release**: su GitHub mancavano le release dalla 0.6.7 alla 1.1.7 (38), rimaste indietro mentre la CI era spenta; ora ci sono tutte, con il testo preso dal CHANGELOG.
- **Azione di GitHub**: con `setup` (gli strumenti scaricati da TCV) l'azione si fermava prima di partire: la chiave della cache usava `hashFiles` fuori dal repository e conteneva virgole. Ora la chiave e' un'impronta del catalogo e della lista degli strumenti; il commento sulla pull request e il SARIF guardano i file del report senza `hashFiles`.
- **Immagine Docker**: mancavano 10 strumenti aggiunti dopo la 0.6.5 (actionlint, squawk, lychee, trufflehog, kube-linter, PSScriptAnalyzer con PowerShell, tsc, jscpd, pyright, flow-js) e la 1.1.7 non era stata pubblicata; ora ci sono tutti. trivy-immagini resta fuori dal controllo: legge le immagini da Docker, che dentro l'immagine non gira.
- **Linux**: TCV non si ferma piu' quando Python non sa calcolare la cartella degli script dell'utente (senza HOME, per esempio dentro un hook di git). I collaudi non dipendono piu' dal sistema: percorsi con la barra giusta, dimensioni dei file uguali, impronte calcolate sui percorsi con la barra di Linux, la forma dei nodi di Python uguale dalla 3.11 alla 3.13, l'ordine dei thread ignorato dove non conta.
- **Workflow**: le azioni `cache` e `upload-artifact` alle versioni su Node 24 (GitHub sta togliendo Node 20).
- **Versione**: pubblicata dopo i collaudi completi sul PC (1736 verdi) e la CI di GitHub verde su Linux (Python 3.11 e 3.13) e Windows.

## [1.1.7] - 2026-12-26

### In breve

La finestra fa cio' che dice: il primo clic non si perde, i numeri sono gli stessi su ogni schermata, gli errori arrivano in parole semplici e un TCV che non risponde non la blocca piu'. Prima parte del sesto controllo, dedicato alla finestra (punti 1-25 e 42).

- **Clic e tastiera**: il primo clic dopo l'apertura, dopo aver scritto in un campo o in una domanda di conferma non va piu' perso; F5 rilegge sempre; Esc e Invio funzionano nelle conferme anche dopo un clic. Il dialogo «Aggiungi una cartella» ha la tastiera nel campo, Esc chiude, Invio aggiunge, e l'errore di un percorso sbagliato si legge dentro il dialogo. La tendina si chiude anche con Esc o con un clic fuori.
- **Dati sempre freschi**: la variazione della sicurezza torna visibile (la 1.1.6 aveva rinominato il dato e la finestra lo cercava ancora col nome vecchio); una modifica fatta dal terminale mentre la finestra legge fa rileggere; il prompt si rifa' quando cambiano i dati e COPIA non copia un prompt vecchio; «Togliere X dall'elenco?» segue il progetto e non la posizione; un verdetto va sempre al risultato che si vede; AGGIUNGI, TOGLI e gli interruttori si spengono mentre lavorano.
- **TCV che non risponde**: ogni comando ha un tempo massimo; dopo un'attesa compare «TCV non ha ancora risposto» con SMETTI DI ASPETTARE; FERMA ferma subito anche il progetto in corso (i report restano com'erano); chiudendo la finestra non restano processi appesi (Job Object di Windows). I comandi partono da una cartella neutra, cosi' la lingua scelta vale sempre.
- **Errori in parole semplici**: se TCV non parte la finestra dice cosa e' successo e cosa fare, invece di «Nessun progetto ancora»; se il controllo di un progetto fallisce lo dice sempre, anche nella vista semplice; i messaggi lunghi scorrono invece di coprire la finestra; gli errori tecnici diventano frasi nelle due lingue, con il dettaglio dopo.
- **Report rovinato**: `scans.run` e `projects.verify` mettono da parte un `report.json` che non si legge (`report.rotto-<data>.json`) e rifanno il controllo; `summary.read` dice «report illeggibile» invece di «mai controllato».
- **Gli stessi numeri ovunque**: la tabella della vista esperta, i consigli e la scheda contano i problemi allo stesso modo, e un consiglio non porta mai a una lista vuota; la vista esperta dice la scomposizione («322 risultati attivi: 230 contano · 81 informativi · 11 nel codice mai usato»); i voti si leggono come voti («voto sicurezza 38/100»); il prompt usa gli stessi numeri e cita i problemi scelti col titolo.
- **Cio' che i numeri non dicono**: la vista semplice dice quanti risultati non contano e dove vederli, se il controllo e' incompleto (strumenti mancanti, spenti o falliti) e se e' vecchio o fatto con una versione vecchia di TCV; la data porta l'anno quando non e' quello corrente. `summary.read` ha i campi nuovi `not_counted`, `notes` e la copertura; `projects.read` ha `counted`.
- **Parole per tutti**: CONTROLLA ovunque (niente piu' «verifica» e bottoni che non esistono); nella vista semplice niente sigle nelle Correzioni automatiche, che elencano tutti i tipi trovati; «COS'E'» mostra il testo di TCV nella lingua scelta e il messaggio originale dello strumento solo nella vista esperta; gravita' e NUOVO tradotti; gli apostrofi dei testi italiani mostrati come accenti; la tendina vuota e CONTROLLA spento dicono cosa fare.
- **Progetti non fidati**: il dialogo «Aggiungi una cartella» ha l'interruttore «Non fidato», e le Correzioni automatiche lo rispettano (`untrusted` a `fixes.list` e `fixes.apply`).
- **Testi mostrati bene**: niente prefisso `\\?\` nei percorsi; i caratteri di controllo e di direzione del codice si vedono come `<U+202E>` invece di rigirare la riga; ⟦ ⟧ leggibili nell'anteprima del prompt; esempi generici al posto del nome di un repository privato.
- **Collaudi della finestra**: un collaudo confronta ogni dato che la finestra legge con le risposte vere di TCV (avrebbe preso la variazione della sicurezza sparita); nove collaudi di clic e tastiera col motore di prova di Slint. Collaudi Rust da 24 a 55.
- **Versione**: pubblicata dopo i collaudi completi sul PC (1736 verdi, 55 della finestra).

## [1.1.6] - 2026-12-26

### In breve

L'ultima versione della lista di lavoro su Windows: i comandi hanno nomi inglesi (quelli italiani restano accettati), l'italiano non compare piu' nell'uscita inglese e viceversa, la documentazione dice cio' che il programma fa, i collaudi provano davvero gli strumenti installati e il codice piu' complesso e' diviso in pezzi piccoli.

- **Comandi in inglese**: aree, comandi, parametri, valori e campi del registro hanno nomi inglesi, come vuole la versione 8 di THE COMMAND (`findings.list severity=high`, `scans.run`, `verdicts.add finding=<id> verdict=false_positive reason="..."`, `dependencies.check package=...`, `settings.change fail_on=high`). I nomi italiani fino alla 1.1.5 e quelli della v7 funzionano ancora come sinonimi, anche nei file di `run` e nella finestra; TCV stampa solo quelli inglesi. La tabella completa e' in `src/tcv/nomi.py`. Restano come sono le chiavi di `tcv-report/report.json` e le viste SQL di `tcv py`, che altri programmi leggono.
- **Due lingue pulite**: niente italiano nell'uscita inglese (notifiche, verdetti, dettagli di 17 strumenti, cartella provvisoria, errori di Docker) e niente inglese nell'uscita italiana fuori dai nomi fissi. Lacune, avvisi, limiti, formula e dettagli degli strumenti sono salvati nel report in tutte e due le lingue, cosi' un report si rilegge nell'altra senza rifare la scansione (i report vecchi passano dal catalogo). In inglese sono tradotti anche i commenti degli esempi nelle pagine delle regole, e i file che TCV scrive in un progetto (`tcv.yml`, `dependabot.yml`, le righe di `tcv fix`) hanno i commenti nella lingua in uso.
- **Riga di comando piu' rigorosa**: un «²» in `--limit` o `inspect` da' un errore per l'AI invece di una traccia Python; `--lang` sbagliato esce con 1; `py` rifiuta `--json`; `run` divide le righe solo sugli a capo; numeri enormi e argomenti vuoti rifiutati; `--dry-run` al condizionale; singolare e plurale giusti in tutte e due le lingue («1 problema», «1 fix»); un aiuto per ogni opzione.
- **Documentazione**: AGENTS.md senza caratteri rotti e con i titoli glossati in inglese, cosi' la conformita' a THE COMMAND passa una riga in piu' (64/64, resta saltata per scelta solo la riga dell'area); 719 pagine delle regole dove si diceva 648; le 17 opzioni che c'erano solo in `--help` sono nei due README, allineati fra loro; phpstan e psalm detti solo per Linux e macOS.
- **Collaudi con gli strumenti veri**: la cartella degli strumenti installati si legge in sola lettura (`TCV_TOOLS_READONLY_DIR`) e nessun collaudo puo' scriverci: se cambia, la sessione dei collaudi fallisce. I collaudi saltati scendono da 47 a 15; l'hook dei commit si prova anche su Windows con lo sh di Git. Il workflow «Strumenti reali» ha un caso con un difetto noto anche per lychee, squawk, actionlint, PSScriptAnalyzer, tsc, jscpd, pyright, flow-js e trufflehog, e la parte Windows gira ogni settimana.
- **Codice piu' semplice**: le funzioni sopra complessita' 25 scendono da 24 a 5 (la peggiore da 69 a 31), con il comportamento fissato prima da collaudi a impronta; tolto il codice morto sicuro. Lo scrittore PDF spezza le parole lunghissime in una passata (200 000 caratteri: da 1,46 a 0,04 secondi); le query SQL di `tcv chiedi` hanno un tetto di 5 secondi e 5000 righe.
- **THE COMMAND 9**: il collaudo della conformita' usa il controllo della versione 8 (dal tag `v8.0.0`) anche ora che THE COMMAND e' passato alla 9.0.0-alpha: TCV segue la 8.
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC (1701 verdi).

## [1.1.5] - 2026-12-26

### In breve

TCV veloce mentre si lavora: la cache funziona davvero, un file si controlla in pochi secondi invece di 20, e un hook (da installare solo se lo si chiede) fa controllare a TCV ogni file che Claude Code modifica, rimandandogli subito le falle nuove.

- **Cache che serve davvero**: `.tcv-history.jsonl`, `.tcv-reviews.json` e `events.jsonl` sono file di stato di TCV e non cambiano piu' l'impronta del progetto (prima ogni scansione aggiungeva una riga allo storico e la cache non veniva mai usata). Su THE-QUANT la seconda scansione completa passa da 125 a 37 secondi, con gli stessi risultati.
- **Pochi file, poco lavoro**: con `--files` e `--changed` bandit, ruff, opengrep/semgrep, gitleaks, ESLint, cppcheck e PSScriptAnalyzer ricevono solo i file indicati; flow guarda quei file e i loro vicini; mypy, pyright, tsc, vulture, jscpd, pysa e guida (che hanno senso sul progetto intero) si saltano dicendolo, salvo `--only` o `[gate] require`. Nelle parziali gitleaks guarda i file di adesso (e con `--changed RIF` i commit da RIF), la storia intera resta della scansione completa. Su THE-QUANT un file con gli strumenti veloci passa da 17-25 a 5-6 secondi, `--changed` con un file da 34-40 a 6-9 secondi e da 2 a 0,6 GB di memoria.
- **clippy e mypy non ripartono da zero**: ogni progetto ha le sue cartelle di lavoro nella cache di TCV (2 GB al massimo per clippy, 512 MB per mypy, le piu' vecchie si cancellano); la seconda passata di clippy su THE-QUANT passa da 123 a 12 secondi e da 3,6 a 0,2 GB. `tcv dottore` dice quanto occupano, `tcv dottore --svuota-cache` le cancella.
- **Hook per Claude Code**: `tcv claude hook install <progetto>` (o `--scope user` per tutti i progetti) aggiunge alle impostazioni di Claude Code tre controlli. Dopo ogni modifica di un file TCV lo controlla con gli strumenti veloci e rimanda a Claude solo le falle nuove (mai due volte), cosi' le corregge subito; alla fine del lavoro ricontrolla i file della sessione e segnala una volta le falle di sicurezza gravi rimaste. Non blocca mai Claude per un errore di TCV, ha un tetto di tempo, unisce le impostazioni senza toccare il resto; `uninstall` e `status`.
- **Estensione VS Code**: al salvataggio controlla solo il file salvato con gli strumenti veloci (la verifica completa resta un comando) e trova TCV anche quando si usa da `tcv.cmd`, con il Python del suo `.venv`.
- **Piccole cose**: `--watch` suggerisce `tcv regola <id>`, che funziona; la skill avvisa che una verifica completa supera i 2 minuti del terminale di Claude; `events.jsonl`, `tcv-report/` e le impostazioni locali di Claude finiscono in `.git/info/exclude`; messaggi di `hook install` e `hook uninstall` chiari; negli esempi di GitHub Actions TCV a una versione e il checkout a uno SHA, mai `@main`.
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC (1568 verdi).

## [1.1.4] - 2026-12-26

### In breve

Meno falsi allarmi: i numeri e i «problemi gravi» dicono quello che conta davvero. Su THE-QUANT i risultati che contano passano da 1049 a 367 e i gravi da 34 a 1, e il primo dei «tre peggiori» e' il difetto vero (`sys` usato senza importarlo) e non piu' un falso allarme.

- **Riassunto e gravita'**: i risultati informativi non entrano piu' nei quattro numeri (restano nel report); la complessita' e i duplicati non sono mai «gravi» (la misura resta, al massimo medium); un risultato e' grave solo con fiducia almeno media, salvo segreti e vulnerabilita' note delle dipendenze; a parita' di priorita' viene prima il piu' grave. `[severita]` del `.tcv.toml` vince su tutto.
- **Python**: mypy senza configurazione del progetto e `var-annotated` diventano informazioni; vulture non da' piu' per mai usate le route di FastAPI e gli altri decoratori; ruff B008 conosce `Body()`, `Depends()` e gli altri parametri di FastAPI e Typer; `== 0.0` non e' piu' un confronto fra decimali sospetto; B904 e F541 sono stile; F821 su un nome che compare solo in un'annotazione tra virgolette scende a low; B608 con i segnaposto presi dai pezzi della query scende a low; B604 non segnala piu' le funzioni del progetto che non avviano processi.
- **Server solo locali**: un flusso da una richiesta web verso un'app che ascolta solo su 127.0.0.1 (uvicorn, Flask, Quart, Sanic, gunicorn/hypercorn negli script, `esposto` nel `.tcv.toml`) scende di un livello, con una nota; con 0.0.0.0 o senza avvio trovato non cambia niente.
- **Segreti**: una chiave privata conta solo se dopo l'intestazione c'e' il corpo; i segreti finti dei collaudi di TCV sono costruiti mentre il collaudo gira (TCV su se stesso: sicurezza da 32 a 100 per i soli segreti).
- **PowerShell e C#**: un catch vuoto sulla stessa riga del try («prova, se no niente») e' un'informazione; quelli su piu' righe diventano una voce per file con tutte le righe; `PSAvoidGlobalVars` e' stile.
- **Altri strumenti**: jscpd non legge piu' csv, txt e Markdown; collaudi riconosciuti anche in cartelle `-test`/`_test`/`.test`, file `collaudo*.py` e `*.Tests.ps1`; niente CFG chiesto agli assembly .NET; una voce sola per le varianti di piattaforma della stessa release (TypeScript 7.1.2: da 21 voci a una) e «1 giorno fa»; SC1017 una voce per file, low se le righe Windows vengono solo da `core.autocrlf`; percorsi di clippy giusti quando il crate sta in una sottocartella; `no-unsafe-declaration-merging` una voce sola, e `mql-esito-ignorato` low per le modifiche di ordini e posizioni.
- **Numeri di riga**: un carattere come `\x0b` o U+2028 in un file non sposta piu' estratti, commenti `tcv: ignore` e correzioni, e una correzione non lo trasforma piu' in un a capo.
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC (1514 verdi).

## [1.1.3] - 2026-12-26

### In breve

TCV funziona uguale da ogni posto di questo PC: una sola cartella dei dati, vista sia dall'app di Claude sia dal menu Start e dal terminale, e strumenti che si installano e si aggiornano solo quando servono, dicendo quanto pesano.

- **Cartella dei dati**: su Windows ora e' `%USERPROFILE%\.the-code-verifier`. Prima stava in AppData, che per i programmi lanciati dall'app di Claude e' una copia privata: da fuori TCV non vedeva progetti ne' strumenti, e disinstallando l'app sarebbe sparito tutto. Al primo avvio TCV sposta li' i dati delle cartelle vecchie (una volta sola, lasciando `SPOSTATA.txt`); `strumenti.json` e `progetti.json` salvano percorsi relativi, quindi la cartella si puo' spostare con `TCV_HOME` senza perdere niente. `tcv dottore` dice dove sono i dati e se in una cartella vecchia e' rimasto qualcosa. Anche la finestra segue la regola nuova.
- **Installazione di TCV**: il README spiega il venv nella cartella del repository con `pip install -e` (quello che `tcv.cmd` e la finestra cercano per primo, e che resta aggiornato dopo `git pull`); AGENTS.md viaggia nel pacchetto. `tcv dottore` e `tcv verifica` avvisano quando la skill di Claude Code e' di un'altra versione, con il comando `tcv claude installa`.
- **`tcv setup`**: propone solo gli strumenti che servono ai progetti seguiti (o alla cartella indicata), con i MB di ognuno e il totale, e una domanda sola; `--all` per tutti, `--progetti`, `--only` come prima. `progetti.list`, `progetti.verifica` e il cruscotto dicono quali strumenti mancano ai progetti (oggi lychee, SwiftLint, opengrep) e il comando.
- **Aggiornamenti**: `tcv dottore` e `tcv setup --aggiorna` controllano anche gli strumenti installati con pip e npm (checkov, eslint, tsc, jscpd, pyright, flow-js e quelli dell'ambiente di TCV), al massimo una volta al giorno e senza errori senza rete. Gli strumenti scaricati prima che TCV tenesse l'impronta si registrano senza riscaricare (erano 470 MB). Le versioni nel report sono il numero (`1.9.4`, non `bandit.EXE 1.9.4`).
- **Strumenti**: SwiftLint ufficiale per Windows, scaricato con l'impronta verificata; i consigli d'installazione cominciano con `tcv setup --only <nome>` quando TCV sa installarlo da solo; la configurazione di ESLint per TypeScript si scrive nella cartella della scansione e non piu' in quella condivisa degli strumenti.
- **PowerShell 5.1**: un percorso tra virgolette che finisce con `\` (quello del completamento con Tab) non si mangia piu' le opzioni che seguono; le lettere accentate non escono piu' storpiate quando si cattura l'uscita in una variabile o in un file (per `--json` vale `[Console]::OutputEncoding = [Text.Encoding]::UTF8`, scritto nel README).
- **Lingua**: con `--data` o `--project` conta la lingua del `.tcv.toml` del progetto indicato, non solo quella della cartella corrente.
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC (1470 verdi).

## [1.1.2] - 2026-12-26

### In breve

Sicurezza e risultati persi: un progetto controllato non puo' piu' far eseguire codice a TCV ne' zittirlo, e quando TCV non legge qualcosa lo dice invece di dare 100/100.

- **Programmi del progetto mai eseguiti**: riga di comando, `tcv.cmd`, finestra ed estensione VS Code non cercano piu' programmi nella cartella corrente (un `git.bat` o un `python.bat` nel progetto partiva); `tcv.cmd` e `tcv.sh` usano prima il `.venv` di TCV e senza Python lo dicono. Con `--untrusted`: niente ESLint e tsc di `node_modules`, checkov senza il `yaml.py` e il `.checkov.yaml` del progetto, pip-audit senza costruire pacchetti (solo righe `nome==versione`), PSScriptAnalyzer con le impostazioni di TCV. Ogni git lanciato da TCV ignora `core.fsmonitor` e gli hook del progetto; gli hook girano solo per `tcv fix --pr` su un progetto fidato.
- **Configurazioni che zittivano gli strumenti**: con `--untrusted` gitleaks, trivy (anche sulle immagini), osv-scanner, bandit, semgrep/opengrep, hadolint, shellcheck, zizmor, vulture, flawfinder ed ESLint ignorano allowlist, file da ignorare e commenti di soppressione del progetto. Un commento `tcv: ignore` vale solo se ne' il commento ne' la riga segnalata sono stati aggiunti o cambiati rispetto al ramo di destinazione.
- **Segreti**: le righe con un segreto, trovato da qualsiasi strumento, sono coperte in ogni estratto di codice (report, spiegazioni, prompt, revisione e correzioni AI); riconosciuti anche Hugging Face, Azure, Shopify, Twilio, JWT, Bearer, Doppler e Linear.
- **Hook dei commit**: nuovo `tcv hook run`, usato da `tcv hook install` e dal framework pre-commit. Controlla anche i segreti dei file in stage (prima passavano), parte anche se installato da `tcv.cmd` (prima bloccava ogni commit con «No module named tcv») e quando blocca elenca file, riga, gravita' e regola.
- **Report e prompt**: `report.md` e `report-pr.md` scappano HTML e Markdown presi dal progetto; `prompt.build` delimita il testo del progetto e dice a Claude che sono dati, non istruzioni.
- **Copertura incompleta detta, non piu' silenziosa**: vanno fra le lacune del report i file con sintassi di un Python piu' nuovo, i percorsi oltre 260 caratteri, le junction e i link simbolici (non piu' seguiti, ne' nella scansione ne' nelle copie), i file aperti in esclusiva da un altro programma (esclusi senza far fallire lo strumento intero), gli strumenti chiesti e non eseguiti (le immagini senza Docker: `tcv tools` dice MISSING), i file e le righe troppo grandi per lo strumento dei segreti.
- **Strumenti**: Opengrep usato davvero quando c'e' (vinceva sempre il semgrep di pip); la cache non passa piu' i risultati di una scansione parziale a quella completa; `requirements.txt` in UTF-16 (`pip freeze >` di PowerShell 5.1) letto come in UTF-8; mypy non fallisce piu' con due `main.py` in cartelle diverse; actionlint funziona anche fuori da un repository git.
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC (1441 verdi).

## [1.1.1] - 2026-12-25

### In breve

La finestra rifatta per essere semplice: tre sezioni (Controlla, Problemi, Prompt), parole che capisce anche chi non programma, e un costruttore di prompt guidato a bottoni come in THE QUANT. Tutto il resto c'e' ancora, dietro l'interruttore «Vista esperta».

- **Controlla**: si sceglie il progetto (o «Aggiungi una cartella…») e si preme CONTROLLA. La scheda dice com'e' andata in una frase, con quattro numeri (Sicurezza, Errori nel codice, Librerie vecchie, Codice difficile), i tre problemi peggiori (lo stesso problema in piu' posti conta una volta, con «+ altri N») e i bottoni SISTEMALI CON CLAUDE, APRI IL REPORT PDF, VEDI TUTTI e CORREZIONI AUTOMATICHE.
- **Problemi**: filtri Tutti, Gravi, Sicurezza, Errori, Librerie, Codice difficile; ogni problema col suo titolo semplice, la spiegazione e tre bottoni: SPIEGAMELO, CORREGGILO, È UN FALSO ALLARME?, che aprono il Prompt gia' pronto.
- **Prompt guidato**: 15 richieste in quattro gruppi (Capire, Controllare, Correggere, Migliorare), non solo correzioni; si sceglie a bottoni su cosa, quanti problemi, come (prima chiedi, procedi, solo elenco) e cosa fare alla fine, e il messaggio si riscrive a ogni clic. COPIA e si incolla in Claude Code.
- **Vista esperta**: interruttore nelle Impostazioni (spento all'inizio, salvato nelle preferenze): colonne, filtri, verdetti, «cosa fare adesso», la tabella di tutti i progetti e le scelte del controllo. Spenta non si perde niente.
- **Comandi**: nuovo `summary.read` (il riassunto della scheda: frase, quattro numeri, i tre peggiori, report); `risultati.list` con `counted` e `bucket`; `prompt.list` e `prompt.build` con gruppi e campi (`scope`, `count`, `mode`, `after`, `notes`; `max_findings` e `severity` valgono ancora); `preferences.change expert=true|false`.
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC (1323 verdi).

## [1.1.0] - 2026-12-25

### In breve

TCV parla anche inglese, prepara i prompt da dare a Claude Code e dopo ogni controllo scrive il report completo in PDF e in testo; la finestra diventa piu' semplice da usare, con «cosa fare adesso», la spiegazione di ogni risultato e la scelta della lingua.

- **Inglese**: riga di comando, aiuto, report (HTML, MD, SARIF, PDF, TXT), cruscotto, finestra, 719 pagine delle regole, descrizioni degli strumenti e `README.en.md`. La lingua si sceglie con `--lang it|en`, `TCV_LANG`, `[generale] lingua` nel `.tcv.toml`, la preferenza della persona (`preferences.change language=auto|it|en`, anche dalle Impostazioni della finestra) o, con «automatica», dalla lingua di Windows. Nomi dei comandi, opzioni, chiavi dei JSON e id delle regole non cambiano; in italiano l'uscita e' identica a prima.
- **Messaggi dei risultati in due lingue**: i 687 messaggi dei controlli di TCV, i passi del percorso dei dati e le note sono salvati in italiano e in inglese, quindi un report gia' scritto si rilegge nell'altra lingua senza rifare la scansione. Impronte, verdetti e cache non cambiano; i messaggi degli strumenti esterni restano come li scrivono loro.
- **Prompt per Claude Code** (`prompt.list`, `prompt.build`): 10 attivita' (correggere i problemi gravi o uno solo, rivedere i risultati, spiegarne uno, aggiornare le dipendenze, ridurre la complessita', controllo prima di un rilascio, CI e hook, rapporto per un'altra chat, domanda libera). Ogni prompt ha percorsi, report, comandi tcv esatti, i risultati in breve e quando il lavoro e' finito; dei segreti solo file, riga e regola.
- **Report PDF e TXT**: ogni scansione scrive anche `report.pdf` e `report.txt` con tutto (punteggi, cosa fare per primo, strumenti, ogni risultato con percorso dei dati, verdetto e come si corregge); `progetti.verifica` scrive il riepilogo di tutti i progetti. Il PDF lo scrive TCV da solo, senza librerie: 3000 risultati in mezzo secondo. `report.read` dice dove sono, `report.write` li riscrive (per esempio in un'altra lingua).
- **Finestra**: schermata Prompt con il bottone COPIA; «COSA FARE ADESSO» nel cruscotto; a fine controllo i bottoni per aprire PDF, TXT e cartella; nei Risultati la spiegazione in parole semplici e PROMPT PER CLAUDE; menu dei report; lingua nelle Impostazioni, che cambia subito.
- **Percorso dei dati in JavaScript**: i campi di un parametro destrutturato si seguono uno per uno e le virgolette raddoppiate (`'` -> `''`) contano come protezione per SQL e PowerShell: tolti i falsi allarmi su ATLAS-max, ATLAS-mem e ATLAS-video. `@babel/parser` ora c'e' sul PC e i collaudi usano il parser vero.
- **Prove dal vivo e API**: `tcv api --solo-lettura` manda solo richieste GET (provato su una copia di THE QUANT: 7 errori 500 trovati e segnalati); il modello locale provato davvero per verdetti e correzioni, con una correzione accettata anche quando il modello sbaglia il rientro delle righe.
- **Pulizia**: 109 funzioni del giro 13 riportate a complessita' 15 o meno, con 172 collaudi nuovi e risultati identici sui progetti veri; una correzione Opengrep all'inizio del file non si salta piu'; un avviso OSV con `database_specific` strano non ferma la lettura.
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC (1306 verdi).

## [0.9.9] - 2026-12-24

### In breve

Controlli nuovi presi dai progetti simili, che funzionano anche senza rete e parlano italiano: file degli agenti AI, caratteri nascosti, Docker Compose, workflow, log, e molti controlli in piu' per Electron, crittografia e server web. Chiude il giro "copiamo cio' che ci manca" (0.9.6-0.9.9).

- **Agenti AI** (strumento `agenti`): impostazioni di Claude Code che saltano le conferme o approvano tutto, indirizzo dell'API cambiato, hook e server MCP che scaricano ed eseguono o partono senza versione fissa, segreti negli `env`, istruzioni nascoste nei file per l'AI, interprete dentro il progetto nelle impostazioni di VS Code.
- **Testo** (strumento `testo`): in ogni file di testo, caratteri che invertono la direzione del testo (Trojan Source), caratteri invisibili, caratteri tag e selettori di variante (testo nascosto per l'AI), conflitti di git rimasti.
- **Electron**: navigazione e finestre nuove non limitate, nessun gestore dei permessi, CSP assente, webview con `allowpopups`, protocolli propri che leggono file, `executeJavaScript`/`insertCSS` con variabili, avvisi di sicurezza spenti, opzioni di Chromium pericolose, fuse (RunAsNode, NODE_OPTIONS, integrita' dell'asar). 22 risultati sulle 8 app Electron, tutti giusti.
- **Crittografia**: certificati non controllati in Node, Rust e PowerShell, protocolli TLS vecchi, firme e token confrontati con `==` (regola `confronto-non-costante`, con la correzione della 0.9.8), cifrari superati, chiavi RSA corte, tag GCM corti.
- **Server web**: numeri decimali della richiesta che accettano `nan` e `inf` (`numero-nan`: 8 su THE-QUANT, tutti giusti), password e hash restituiti nelle risposte (FastAPI, Django REST Framework).
- **Percorso dei dati**: pagine HTML con dati esterni in `flow` (Python); messaggi degli altri utenti di Discord come dati esterni nei plugin Vencord e prototype pollution in `flow-js`; argomenti dei comandi Tauri verso programmi e file.
- **Infrastruttura**: strumenti `compose` (contenitori privilegiati, socket di Docker, rete dell'host, porte dei database aperte su tutte le interfacce, password in chiaro) e `workflow` (`curl ... | bash`, `iwr ... | iex`, segreti nell'`env` di tutto il workflow).
- **Log** (strumento `log`): password, token, chiavi e numeri di carta scritti nei log.
- **ESLint**: `eslint-plugin-no-unsanitized` installato da `tcv setup` e usato nelle regole di TCV.
- **Correzioni e falsi allarmi**: la data del catalogo KEV, che arriva dalla rete, e' riletta come data vera (TCV dava 4 falsi allarmi su se stesso); `import math` aggiunto dalle correzioni va accanto agli altri import della libreria standard.
- **Non fatto**: le regole di typescript-eslint sulle promise (625 risultati, quasi tutti rumore, e 4-20 secondi in piu' per app); CRLF nelle intestazioni (Node le rifiuta gia' da solo); YARA-X.
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC (987 verdi).

## [0.9.8] - 2026-12-24

### In breve

Correzioni automatiche, con idee prese dai progetti simili: `tcv fix` usa anche le correzioni degli strumenti, corregge difetti di sicurezza nel codice Python e JavaScript, e le correzioni AI sono piu' affidabili, anche con un modello sul computer.

- **Correzioni degli strumenti**: ruff, zizmor, ESLint, shellcheck, PSScriptAnalyzer, Opengrep e clippy correggono in una copia provvisoria; TCV tiene solo cio' che fa sparire il problema senza crearne altri. Sono sicure solo quelle che lo strumento dice sicure; le altre sono proposte che `tcv fix` mostra a parte e che si applicano una per una per id (`sicura=false`, `data.da_scegliere`). clippy e Opengrep solo chiesti per nome, clippy mai con `--untrusted`. Su THE-QUANT: 17 correzioni sicure di ruff e 2 di clippy (una terza non compilava ed e' stata tolta da sola).
- **Sicurezza nel codice**: confronto a tempo costante per firme e token, tar con `filter="data"`, `secrets` al posto di `random` per i segreti, `mktemp`, jinja2 con autoescape, cookie con `secure`/`httponly`/`samesite`, jwt con la firma verificata, `send_file` con un percorso costruito, SQL con i parametri, `float()` che rifiuta nan e inf; solo dove una regola di TCV segnala il caso, quasi tutte come proposte.
- **Difetti**: `breakpoint()` dimenticati, liste mutabili nelle dataclass, lock creati a ogni uso, confronti con NaN.
- **Correzioni AI**: fino a 3 tentativi con il motivo dello scarto rimandato al modello; scartate quelle che cancellano codice o importano pacchetti che il progetto non ha; collaudi confrontati uno per uno (devono passare quelli che passavano prima); JS/TS riverificati con ESLint e tsc; un falso positivo vale solo quando il modello e' certo.
- **Modello locale**: `[ai] fornitore = "locale"` per verdetti e correzioni scritti da un modello sul computer (llama-server, compatibile con le API di OpenAI): niente codice esce dal PC e costo zero; solo indirizzi di questo PC, mai per un progetto non fidato. Non provato dal vivo (il server era spento): provato con un server finto.
- **Non fatto**: i file Python con il BOM sono saltati dalle correzioni di codice (5 su THE-QUANT); Opengrep non e' installato su questo PC, provato con un'uscita finta.
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC (949 verdi).

## [0.9.7] - 2026-12-24

### In breve

Gestione dei risultati e sicurezza di TCV stesso, con idee prese dai progetti simili: eta' e scadenze dei problemi, pull request non fidate che non possono nascondere i propri problemi, segreti nella storia valutati per quanto sono esposti, prova delle API dal vivo.

- **Ambiente degli strumenti**: i programmi lanciati da TCV (collaudi del progetto, `build.rs`, configurazioni ESLint, plugin) non ricevono piu' le variabili con nome o valore da segreto; ognuno riceve per nome solo le sue (`GH_TOKEN` per gh e git, `TRIVY_*` per trivy); per i collaudi c'e' `[ambiente] passa`, mai con `--untrusted`.
- **Report ripuliti**: i segreti sono coperti in estratti, messaggi, note e passi del percorso dei dati, in ogni formato (prima solo nei risultati di tipo segreto); `--senza-percorsi` toglie i percorsi assoluti dai report da dare ad altri.
- **Eta' e scadenze (SLA)**: ogni risultato ha il giorno della prima comparsa; `[sla]` (7/30/90/180 giorni per gravita') con "scade il" o "fuori SLA da N giorni" in report e cruscotto, `fail_on_sla` nel gate, avviso Telegram il giorno prima, tempo medio di correzione nel rapporto settimanale.
- **Problemi tornati**: un problema risolto che ricompare e' "tornato", con la stessa priorita' dei nuovi e la sua sezione.
- **Scadenze vicine**: soppressioni, commenti `tcv: ignore` e verdetti che scadono entro 10 giorni in `status`, report e cruscotto; `verdetti.aggiungi scade=`.
- **Configurazione**: `[severita]` per cambiare la gravita' di una regola; `extends` per partire da una configurazione comune.
- **Pull request non fidate**: con `--untrusted` il `.tcv.toml`, i commenti e i verdetti del repository valgono solo come sono nel ramo di destinazione (`--config-base`), `nosec`/`noqa`/`nosemgrep` sono ignorati, `--require` fa fallire se uno strumento richiesto non gira (anche nell'azione GitHub).
- **Segreti nella storia Git**: per ogni segreto, in quali rami sta, se e' gia' sul remoto, se e' ancora nel codice, le date; gravita' e consiglio di conseguenza ("riscrivi la storia prima del push" oppure "revoca la chiave"). Corretto anche un difetto: un segreto trovato in un commit vecchio ma ancora nel file prende la riga di adesso, cosi' il commento `tcv: ignore` accanto vale anche se il file e' cambiato sopra.
- **SARIF**: ogni regola porta la sua pagina in Markdown e `helpUri`; `security-severity` solo per le regole di sicurezza.
- **Prova delle API**: `tcv api` / `scansioni.api` con Schemathesis su un'API gia' avviata, dal suo schema OpenAPI (errori 500, risposte fuori schema, rotte senza autenticazione); solo su richiesta, mai con `--untrusted`.
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC (857 verdi).

## [0.9.6] - 2026-12-24

### In breve

Dipendenze e catena di fornitura, con idee prese dai progetti simili: TCV dice quali vulnerabilita' vengono attaccate davvero, quali pacchetti sono malevoli, sospetti o poco mantenuti e quali lockfile sono stati ritoccati.

- **Pacchetti malevoli**: gli avvisi MAL- di OSV (e CWE-506) sono critici, in catena di fornitura, senza sconti anche se il pacchetto serve solo allo sviluppo; il messaggio dice di toglierlo e cambiare le chiavi. Prima uscivano come medium.
- **osv-scanner 2.x**: legge `experimental_analysis` (la 2.x aveva rinominato il campo, e la riduzione "funzione mai chiamata" non scattava piu'), usa `--all-vulns` e `--output-file`, tratta `unimportant`.
- **Priorita'**: EPSS di FIRST e catalogo CISA KEV con `[dependencies] online` (cache 24 ore, spenti con `--untrusted`); i difetti di blocco o rallentamento nelle sole dipendenze di sviluppo scendono a info (THE PC: 11 su 25; THE-CORD: 8 su 9); stima della raggiungibilita' per Rust e Go dalle funzioni colpite nei record OSV; `[contesto] esposto = "locale"` abbassa gli avvisi attaccabili solo via rete.
- **Salute dei pacchetti**: da deps.dev quarantena e archiviazione su PyPI, Scorecard bassa ("poco mantenuto": 6 sui progetti veri), nomi simili a pacchetti molto piu' usati; comando `dipendenze.controlla` prima di installare.
- **Catena di fornitura**: lockfile con pacchetti presi fuori dal registro o senza integrita', `--extra-index-url`; regola `dipendenze-senza-attesa` (npm, pnpm, uv, bun, Dependabot) con correzione automatica a 7 giorni che non blocca le versioni corrette appena uscite; il `dependabot.yml` scritto da TCV ha il `cooldown`.
- **Report**: un aggiornamento per pacchetto ("tar 7.5.24: 22 avvisi, aggiornare a 8.0.2 li chiude tutti"), anche con `risultati.list raggruppa=true`; eccezioni di `osv-scanner.toml` e `fino_alla_correzione` nelle soppressioni; esportazione OpenVEX (`--format vex`) da passare a `trivy --vex`.
- **Non fatto**: il controllo della salute del repository GitHub (SECURITY.md, aggiornamenti automatici, collaudi in CI) darebbe 3-4 avvisi su ogni progetto: lasciato fuori.
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC (783 verdi).

## [0.9.5] - 2026-12-24

### In breve

Cambia la licenza: THE CODE VERIFIER resta gratuito per tutti, ma non si puo' piu' prenderlo, modificarlo e ripubblicarlo come proprio.

- **Licenza**: dalla MIT alla PolyForm Strict 1.0.0 con un permesso aggiuntivo. Si puo' usare gratis per se', per studio, in un ente senza scopo di lucro e anche in azienda per controllare il proprio codice. Non si puo' modificarlo (se non per proporre la modifica al repository ufficiale), distribuirlo, venderlo, offrirlo come servizio, ne' usare i nomi "THE CODE VERIFIER" e "TCV" per altri programmi. Riassunto in italiano in cima a `LICENSE` e nella sezione Licenza del README.
- **Pacchetti**: `pyproject.toml`, `finestra/Cargo.toml` e `vscode/package.json` indicano il file `LICENSE` invece di MIT; `vscode/LICENSE` e' la stessa licenza.
- **Prima**: le versioni fino alla 0.9.4 restano sotto MIT per chi le ha gia'.
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC (743 verdi).

## [0.9.4] - 2026-12-24

### In breve

Il controllo dei redirect in `flow` per Python diventa quello giusto: `startswith("/")` da solo non basta piu', perche' anche `//altro-sito` comincia con `/`.

- **Redirect aperti**: un redirect con dati esterni conta come controllato solo se il percorso comincia con `/` e insieme non con `//` (nello stesso `if` con `or`/`and`, in due `if` di fila, o con `abort()`), oppure se il prefisso fissa la pagina (`startswith("/ordini/")`, `startswith("https://sito.it/")`). Restano controlli validi `url_for`, `reverse` e le funzioni come `url_has_allowed_host_and_scheme`. Rifiutare solo `//` non basta neanche lui.
- **Sui progetti veri**: nessun risultato cambia (nessun progetto seguito usa redirect con dati esterni).
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC (743 verdi).

## [0.9.3] - 2026-12-24

### In breve

Chiusura del piano dei 103 punti: il codice di TCV e' piu' semplice (punto 99) e piu' collaudato (punto 100), ogni risultato ha la sua pagina, e tre difetti che rallentavano o fermavano TCV sono corretti.

- **Codice piu' semplice** (99): le 35 funzioni piu' complesse di web, binari, correzioni, Tauri, crittografia, dipendenze, OSV, attestato, MQL, Supabase, logica, zizmor e discord sono divise in parti piu' piccole con tabelle di regole; nessuna supera piu' 15 (la peggiore era a 77). I risultati non cambiano: confrontati su 12 progetti veri e su circa 31.000 casi, con 33 collaudi nuovi che fissano ogni ramo.
- **Collaudi** (100): scaricamento degli strumenti, libreria di lettura, tsc, e i difetti qui sotto; 742 collaudi in tutto.
- **Pagine delle regole**: 648 (erano 410): tutte le regole interne nuove (server-aperti, tauri, discord, web, crittografia, archivi, todo, copertura, mutazioni, fuzz, flow-js, le nuove di binari, supabase e flow), ruff e clippy completi sulle regole che TCV tiene, pyright, kube-linter, squawk, lychee e trufflehog con le regole comuni, una pagina generica per i plugin. Sui report veri i risultati senza pagina passano da 28 su 2013 a 0. Un collaudo fa fallire la suite se una regola nuova nasce senza pagina.
- **Difetti corretti**:
  - lettura delle costanti JavaScript: un'espressione regolare tornava indietro in modo esponenziale sui file con molte barre (`@babel/parser` non finiva mai, ora 0,01 secondi);
  - segreti: le righe lunghe costavano in modo quadratico (0,086 secondi per riga, ora 0,0001);
  - dipendenze in rete: una data di PyPI o npm senza fuso orario fermava l'analisi con un errore.
- **Meno falsi allarmi**: `flow` capisce che `abort()` di Flask, Werkzeug e Quart chiude il ramo (`if not ok: abort(400)`); `web` riconosce i controlli d'accesso scritti in italiano (`utente_corrente`, `verifica`, `richiedi_accesso`...); la regola di Opengrep sulle azioni con un tag mobile vale come `unpinned-action` per le soppressioni.
- **Da sapere**: in `flow` per Python un `startswith("/")` da solo conta ancora come controllo dei redirect, ma lascia passare `//sito-esterno`: il controllo giusto (anche non `//`) e' quello delle pagine; renderlo obbligatorio e' il prossimo passo.
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC (742 verdi).

## [0.9.2] - 2026-12-24

### In breve

Gruppo 10 del piano: report, cruscotto e automazione. Il cruscotto diventa una pagina interattiva con grafici e famiglie di progetti, ogni risultato ha la sua spiegazione e la sua pagina, si confrontano due versioni, e TCV puo' fare il giro di ogni notte da solo con rapporti e avvisi.

- **Cruscotto** (68, 86): filtri, ricerca, ordinamento, grafico dell'andamento di tutti i progetti e di ognuno, «cosa e' cambiato da ieri» (dal secondo giorno di stati salvati); un solo file, senza librerie da internet.
- **Report** (69): codice evidenziato e percorso dei dati da seguire passo per passo, anche senza JavaScript; ogni regola rimanda alla sua pagina. Il report di THE-QUANT passa da 5,0 a 5,9 MB.
- **Spiegazioni** (70, 71): `tcv spiega <id>` / `risultati.spiega` senza AI; 410 pagine delle regole (648 dalla 0.9.3; TCV, bandit, ruff, opengrep, zizmor, gitleaks, osv...) con `tcv regola` e `regole.list` / `regole.read`; sui progetti seguiti il 99% dei risultati ha la sua pagina.
- **Confronto** (73): `tcv confronta v1 v2` / `scansioni.confronta` verifica due tag o commit in copie provvisorie, senza toccare la cartella (anche con modifiche non salvate).
- **Watch** (74): `tcv scan --watch` riverifica i file appena salvati con gli strumenti veloci.
- **Famiglie** (85): ATLAS*, THE-CORD*... dedotte dal nome o impostate con `progetti.cambia`, con il punteggio d'insieme e il progetto piu' debole (`progetti.famiglie`).
- **Notte** (87): `tcv progetti notte` riparte da dove si era fermato (entro 36 ore); `tcv progetti pianifica` crea l'attivita' di Windows (`--prova` per vedere il comando). L'attivita' non e' stata creata su questo PC.
- **Avvisi e rapporti** (88-90): Telegram per i problemi gravi nuovi, solo se configurato (token mai negli output; nessun messaggio vero inviato); rapporto settimanale; un rapporto per la chat di ogni progetto con novita' (`progetti.rapporti`).
- **Verdetti**: la verifica dei progetti con i report fuori dalla loro cartella applica i verdetti salvati accanto ai report anche nel giro di notte.
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC (685 verdi).

## [0.9.1] - 2026-12-24

### In breve

Gruppo 7 del piano, seconda parte: il percorso dei dati arriva in JavaScript/TypeScript e riconosce i framework Python che tengono i dati al sicuro. In piu' i primi collaudi del punto 100 sulle parti di TCV meno coperte.

- **Percorso dei dati JS/TS** (3): nuovo strumento `flow-js`: segue i dati da Express, Koa, Fastify, Next.js, dalla finestra di Electron (IPC e preload), dalla pagina, dalla rete e dalla riga di comando, attraverso funzioni, callback, classi e file (`require`, `import`, alias di `tsconfig.json`), fino a shell, eval, SQL (Prisma `*Unsafe` compreso), percorsi, redirect, indirizzi contattati, HTML e programmi esterni. Il lettore @babel/parser (versione fissata, senza script) si installa con `tcv setup --only flow-js`; senza Node lo strumento viene saltato con il motivo.
- **Framework sicuri** (8): `flow` riconosce l'ORM di Django e `raw()`/`extra()` con i parametri a parte, `select()` e `text()` con `:nome`/`bindparams` di SQLAlchemy, i campi tipizzati e validati di Pydantic, e `Query()`/`Body()` di FastAPI come dati della richiesta. Restano segnalati `text()`, `raw()` e `RawSQL` composti con i dati, `EmailStr` e `model_construct()`.
- **Regole incluse** (8): la regola SQL per opengrep non segnala piu' `select()` e `bindparams()` di SQLAlchemy (2 falsi positivi in meno) e segnala `text()`, `literal_column()` e `Model.objects.raw()` composti con i dati (5 su 5).
- **Sui progetti veri**: THE-CORD 7 risultati in 4 secondi, tutti giusti (6 hanno una sola causa in `rivela/native.ts`: la cartella scelta dalla pagina non e' limitata); THE PC (Windows) nessuno, e su una copia con 4 gestori IPC pericolosi aggiunti li trova tutti; THE-QUANT da 7 a 11 percorsi in Python (i 4 nuovi sono parametri `Body(...)` prima scambiati per `Depends`).
- **Collaudi di TCV** (100, prima parte): scaricamento degli strumenti dal 68 all'89% di righe coperte, libreria di lettura dal 65 al 95%, tsc dal 59 all'83%; copertura complessiva di TCV misurata all'87%.
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC (645 verdi).

## [0.8.9] - 2026-12-24

### In breve

Gruppo 11 del piano: la parte AI costa meno e si prova prima di proporre, si possono fare domande sui risultati, i percorsi dei dati si leggono a parole, si aggiungono strumenti senza toccare il codice, e c'e' un'estensione per VS Code.

- **Revisione con Claude** (92): modello `claude-opus-5-6` (con zero data retention `claude-opus-5-5`); di default solo critical, high e medium; istruzioni e codice in cache; `--batch` usa la Batch API a meta' prezzo, con il ritiro dei verdetti al rilancio; la stima da' il costo subito e con la Batch API. **Cambia**: con `--dry-run` i comandi AI non chiamano piu' l'API. Su THE-QUANT la stima passa da 1955 a 21 risultati (circa $0,73, $0,37 con la Batch API).
- **Triage** (95): `verdetti.triage` e `tcv.autoreview.triage()` giudicano solo i risultati nuovi, con la Batch API.
- **Domande** (94): `tcv chiedi "..."` / `risultati.chiedi`: Claude cerca nei dati con funzioni locali (cerca, conta, leggi, riassunto, SQL in sola lettura) e non riceve il report intero; il codice dei segreti non parte mai.
- **Correzioni di Claude provate** (63, 93): `tcv fix --ai` e `correzioni.proponi_ai` / `list_ai` / `applica_ai`: ogni correzione si prova in una copia provvisoria del progetto (il problema deve sparire, nessuno nuovo, un `tcv: ignore` non conta, collaudi solo su richiesta e mai con `--untrusted`); si applica dopo conferma e solo se il file non e' cambiato.
- **Percorsi dei dati** (96): ogni risultato con un percorso dei dati ha come prima nota la frase che lo racconta («L'input arriva da testo in ingresso in engine/cli.py alla riga 409, ... e finisce in codice che viene eseguito alla riga 583»), senza AI; su THE-QUANT 7 su 7.
- **Plugin** (103): uno strumento esterno si aggiunge con un file TOML (SARIF o JSON semplice) nella cartella dei plugin o con `[[plugin]]` in `.tcv.toml` (solo progetti fidati); guida in `PLUGIN.md`, esempio in `esempi/plugin/`.
- **VS Code** (75): estensione in `vscode/` che mostra i risultati di `tcv scan` nell'editor (provata con un modulo `vscode` finto: VS Code non c'e' su questo PC).
- **Non provato dal vivo**: Batch API, cache, domande e correzioni AI (nessuna chiave API su questo PC: solo client finti).
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC (608 verdi).

## [0.8.8] - 2026-12-24

### In breve

Gruppo 12 del piano: TCV ha una finestra vera, in Rust e Slint con l'aspetto di THE QUANT, che fa esattamente cio' che fa il terminale.

- **Finestra** (67): cruscotto dei progetti seguiti (il piu' a rischio in alto con i suoi tre problemi), verifica di uno o di tutti con l'avanzamento e «ferma dopo questo», risultati con filtri, codice attorno, percorso dei dati e verdetti, correzioni mostrate riga per riga e applicate dopo una conferma, impostazioni, hook Git e progetti seguiti. Ogni bottone e' un comando del registro (`tcv exec ... --json`), la finestra non scrive file da sola e si rilegge quando i file di stato cambiano dal terminale. Colori presi tutti da THE QUANT, controllati da un collaudo.
- **Comandi** (67): `tcv finestra` (se non e' costruita stampa il comando `cargo build`) e `tcv finestra --menu-start`; `progetti.read` dice `dati`; `progetti.verifica` applica i verdetti salvati accanto ai report dei progetti che li tengono fuori dalla loro cartella (prima andavano persi); «usare la finestra» fra i non comandi.
- **Numeri**: eseguibile di 19 MB, circa 33 MB di memoria, cruscotto dei 12 progetti in circa 2 secondi, 3145 risultati di THE-QUANT in circa 3.
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC (573 verdi, 9 della finestra in Rust).

## [0.8.7] - 2026-12-24

### In breve

Gruppo 9 del piano: probabili difetti e qualita'. Controlli che trovano difetti veri e non stile: pyright su richiesta accanto a mypy senza contare due volte, piu' regole ruff, i crash di Rust, le funzioni complesse senza collaudi, il mutation testing su richiesta, le migrazioni SQL che bloccano il database, i link rotti e i TODO dimenticati.

- **Tipi** (42): nuovo strumento `pyright` (npm a parte), se il progetto lo configura o lo si chiede; senza configurazione scende di un gradino; con mypy lo stesso errore resta uno e pesa una volta. Non e' piu' veloce di mypy: per questo e' spento di default.
- **Python** (43): 45 regole ruff di difetti scelte sui progetti veri (`__eq__` senza `__hash__`, rami identici, `open()` senza encoding...), spiegate in italiano. Su THE-QUANT, THE ATLAS, THE STUDIO e TCV: 4 risultati nuovi, tutti giusti.
- **Rust** (44): clippy segnala `unwrap`, `expect`, `panic!`, `todo!` fuori dai collaudi, senza i casi innocui (`build.rs`, `.lock().unwrap()`, costanti) e senza il codice generato da Slint.
- **Collaudi** (46, 47): nuovo strumento interno `copertura` (funzioni complesse mai eseguite dai collaudi, da `coverage.xml`/`lcov.info`, o mai nominate); `mutazioni` con mutmut o Stryker, solo su richiesta e mai con `--untrusted` (non provato dal vivo: nessun progetto li ha installati).
- **SQL** (49): `squawk` dal catalogo con impronta: migrazioni PostgreSQL che bloccano tabelle.
- **Documentazione** (51, 52): `lychee` dal catalogo con impronta, link e ancore rotti senza rete (3 veri in THE STUDIO, 1 in THE ATLAS); nuovo strumento interno `todo`, TODO e FIXME piu' vecchi di 180 giorni secondo git blame.
- **Impostazioni**: `pyright`, `mutazioni`, `link_online`, `todo_giorni` nel registro dei comandi.
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC (559 verdi).

## [0.8.6] - 2026-12-24

### In breve

Gruppo 8 del piano: controlli di sicurezza nuovi. Quattro strumenti interni per il codice sorgente (Tauri, plugin di Discord, web, crittografia), le route senza controllo, Supabase piu' preciso; e analisi oltre i sorgenti: archivi e app mobili aperti in memoria, programmi macOS, Kubernetes, e su richiesta segreti verificati, immagini Docker, prove dal vivo di siti e funzioni.

- **Tauri** (19): nuovo strumento `tauri`: permessi troppo larghi in Tauri 1 e 2 (allowlist con all, file della home, shell con argomenti liberi, http verso ogni sito), pagine remote che chiamano i comandi dell'app, CSP assente, withGlobalTauri, devtools nella versione distribuita.
- **Plugin di Discord** (21): nuovo strumento `discord` per Vencord, Equicord, BetterDiscord e Replugged: token mandato fuori da Discord, ricerca del token nei file del client, servizi di raccolta dati, codice scaricato ed eseguito. Un fetch normale non conta.
- **Web** (23): nuovo strumento `web` e regole Opengrep `web-sicurezza.yml`: CORS aperto con le credenziali, cookie e sessioni insicuri, JWT senza verifica o con none, chiavi dei JWT nel codice, redirect aperti (in Python li segue `flow`, CWE-601).
- **Crittografia** (24): nuovo strumento `crittografia`: chiavi e IV fissi, ECB, password con hash veloci o senza sale, random e Math.random per token e segreti.
- **Route senza controllo** (25): una route che modifica dati senza il controllo che la stessa app usa altrove; un'app che non controlla mai chi chiama riceve una sola nota informativa.
- **Supabase** (29): policy sempre vere anche con ALTER POLICY, policy di scrittura che guardano solo il login, chiave service_role nel codice del browser (SB-KEY-004) e nel bundle di Next e Vite (SB-KEY-005).
- **Segreti verificati** (17): nuovo strumento `trufflehog`, solo con `--verifica-segreti` o `[trufflehog] enabled = true`, mai con `--untrusted`: un segreto che funziona ancora e' critical, «va revocato subito», e il valore non entra mai nel report.
- **Immagini Docker** (30): nuovo strumento `trivy-immagini` (`--immagini` o `[trivy] immagini`); senza Docker lo dice e la scansione va avanti.
- **Kubernetes** (31): nuovo strumento `kube-linter`, scaricato con impronta; parte solo con manifest Kubernetes o chart Helm.
- **Archivi** (32): nuovo strumento interno `archivi`: zip, jar, war e tar.gz letti in memoria con limiti; zip slip, programmi e segreti dentro, file sensibili.
- **macOS** (33): `binari` legge i Mach-O (32/64 bit e universali: firma, PIE, stack eseguibile, librerie da cartelle scrivibili) e riconosce i file senza estensione dai primi byte.
- **App mobili** (37): nell'`.apk` il manifest di Android (app di debug, backup, traffico in chiaro, componenti esportati), nell'`.ipa` l'`Info.plist` (App Transport Security) e i programmi dentro.
- **Prove dal vivo** (38, 39): `tcv dast` / `scansioni.dast` (ZAP baseline con Docker) e `tcv fuzz` / `scansioni.fuzz` (atheris, mai con `--untrusted`, non su Windows).
- **Sui progetti veri**: 1 risultato nuovo e giusto (la CSP `null` di THE-CORD-LITE), nessun falso allarme; il Mach-O di THE QUANT per macOS ora si legge (firmato, PIE). Non provati dal vivo su questo PC: trufflehog verificato (manderebbe i segreti ai servizi), `trivy image` e ZAP (manca Docker), atheris (non gira su Windows), APK e IPA veri (nessuno sul PC).
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC (519 verdi).

## [0.8.5] - 2026-12-24

### In breve

Gruppo 7 del piano, prima parte: precisione. Ogni risultato ha ora una fiducia, pesa secondo dove si trova (server in rete, script di sviluppo, esempi, codice morto), e un falso positivo giudicato una volta vale per tutti i progetti. Il flusso dei dati tra file per JavaScript e i framework (punti 3 e 8) arrivano con una versione successiva.

- **Verdetti** (4, 5): un falso positivo confermato insegna lo schema (strumento, regola, riga di codice): lo stesso codice negli altri file e negli altri progetti diventa «probabile falso positivo», un gradino in meno con la nota del verdetto. Nuovo comando `verdetti.condivisi`.
- **Scadenze** (6): soppressioni con `scade = "2027-03-31"` o una versione del progetto in `.tcv.toml`, e `(fino al 2027-03-31)` / `(fino alla 2.0)` nei commenti `tcv: ignore`: dopo, l'avviso torna.
- **Codice morto** (7): un difetto dentro una funzione che nessuno chiama (vulture, senza decoratori, nome assente dagli altri file) si vede ma non conta.
- **Esempi** (9): `examples`, `samples`, `fixtures`, `testdata`, `docs`, `demo`, `benchmarks` e i file `*.stories.*` contano come i collaudi.
- **Fiducia** (10): alta, media o bassa per ogni risultato, da strumenti concordi, percorso dei dati, revisioni, regole rumorose; decide l'ordine del report.
- **Esposizione** (11): un difetto di sicurezza pesa 1,5 volte in un file che risponde alla rete, la meta' in uno script di sviluppo.
- **Server aperti** (26): nuovo strumento interno `server-aperti`: chi ascolta su tutta la rete, medium senza token, low con un controllo d'accesso o in un container. THE-QUANT e THE PC (Windows) hanno il token: low.
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC.

## [0.8.4] - 2026-12-24

### In breve

Gruppo 6 del piano: workflow, CI e correzioni automatiche. `tcv fix` corregge da solo le iniezioni nei workflow, i permessi mancanti e cinque difetti comuni di Python, e puo' aprire una pull request con le correzioni; la CI puo' girare sul tuo PC o tramite un workflow riutilizzabile, e nelle pull request elenca solo i problemi nuovi.

- **Workflow** (54, 55): `--only template-injection` sposta `${{ github.event... }}` dai `run:` alle variabili `env:` (bash e PowerShell); `--only permessi-workflow` scrive i permessi che servono a cio' che il workflow fa. Su THE-CORD: un workflow senza permessi.
- **Python** (56-59): `timeout=30` alle richieste `requests`, `yaml.safe_load`, `shell=True` con un comando fisso diventa un elenco di argomenti, `usedforsecurity=False` agli hash usati per cache e nomi. Ogni file corretto deve ancora leggersi. Sui progetti seguiti oggi non c'e' niente da correggere.
- **Segreti in git** (60): `--only file-sensibili`, solo su richiesta: `.gitignore` e `git rm --cached` per `.env`, chiavi private, keystore.
- **Pull request** (64): `tcv fix --pr` mette le correzioni in un ramo nuovo con commit, push e pull request, poi torna al ramo di prima.
- **CI** (79, 80): `tcv ci installa --runner self-hosted` per far girare il job su un PC registrato come runner (niente minuti di GitHub); `--riutilizzabile` scrive un `tcv.yml` corto che chiama il workflow riutilizzabile di TCV.
- **Pull request** (81): il commento elenca solo i problemi nuovi (l'azione analizza anche la base sugli stessi file); nuovi `tcv scan --files` e formato `pr` (`report-pr.md`).
- **Linux** (82): `scripts\collaudo-linux.cmd` fa girare i collaudi in WSL o Docker; su questo PC oggi non ci sono, va installato WSL.
- **Corretto**: una soppressione `tcv: ignore[...]` vale anche per la stessa regola di zizmor (`unpinned-uses`, `excessive-permissions`).
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC.

## [0.8.3] - 2026-12-24

### In breve

Gruppo 5 del piano: dipendenze. Gli avvisi delle dipendenze pesano per quello che sono: uno per pacchetto, meno se il pacchetto serve solo a costruire il programma o non viene mai importato. In piu' i controlli sui pacchetti appena pubblicati, deprecati o con pubblicatore cambiato, il controllo interno dei progetti Rust, Dependabot con un comando e la versione fissata nelle installazioni dei workflow.

- **Punteggio** (1): piu' avvisi sullo stesso pacchetto alla stessa versione contano come il piu' grave piu' un decimo degli altri (al massimo il doppio): si chiudono tutti con un solo aggiornamento.
- **Dipendenze di sviluppo** (2, 14): gli avvisi scendono di un gradino se il pacchetto serve solo a costruire o collaudare (letto da pnpm-lock e package-lock; Electron no, viaggia con l'app), se una dipendenza diretta non viene mai importata, e se osv-scanner dice che la funzione vulnerabile non viene mai chiamata.
- **Pacchetti** (15, 16): versioni pubblicate da meno di 7 giorni, pacchetti deprecati (da deps.dev, senza attivare altro), pubblicatore cambiato tra le ultime due versioni, pacchetti con script di installazione; il dettaglio dice quanti hanno una provenienza firmata.
- **Rust** (20): nuovo strumento interno `rust`: crate presi da git invece che da crates.io, crate in piu' versioni, blocchi `unsafe` contati per file.
- **Correzioni** (61): per un salto di versione principale TCV chiede al registro npm quale versione della dipendenza diretta usa gia' quella corretta («wait-on 9.0.0 usa axios ^1.12.1»), o dice che va sostituita.
- **Dependabot** (65): `tcv ci dependabot` (e `ci.dependabot`) scrive `.github/dependabot.yml` per gli ecosistemi del progetto.
- **Workflow** (66): `tcv fix --only installazione-senza-versione` fissa la versione di oggi in `npm install -g` e `pip install` dei workflow.
- **Corretto**: `tcv dottore --rete` si fermava con un errore al controllo della versione di TCV; i file delle correzioni si scrivono solo dentro il progetto; `usedforsecurity=False` su una riga dopo la chiamata ora si riconosce; avvisi di tipo e di stile nel codice di TCV.
- **Punteggi di oggi** (riverifica completa): THE PC (Windows) da 3 a 27, THE-CORD da 17 a 23; THE-CORD-LITE scende da 91 a 82 e THE-QUANT da 18 a 17 per avvisi RUSTSEC pubblicati nel frattempo e licenze MPL ora note.
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC.

## [0.8.2] - 2026-12-24

### In breve

Gruppo 4 del piano: trading, licenze, SBOM e attestato. Piu' controlli sugli Expert Advisor e i nuovi controlli sui bot Python, la correzione automatica degli ordini MQL senza controllo dell'esito, le licenze di tutte le dipendenze da deps.dev, la SBOM a ogni verifica e un attestato di verifica da dare a chi riceve il programma.

- **MQL** (27): per ogni EA, controllo del margine, del livello minimo degli stop e del trading permesso; slittamento oltre 100 punti; ordini in un `while` senza uscita. Su THE-QUANT: 12 EA senza controllo del margine.
- **Bot Python** (28): nuovo strumento interno `trading`: ordini senza controllo dell'esito, `order_send` senza `retcode`, credenziali del broker nel codice.
- **Correzioni** (62): `tcv fix --only mql-esito-ignorato` aggiunge `if(!...) Print(...)` con il codice d'errore del broker agli ordini su una riga sola.
- **Licenze** (12): le licenze dei pacchetti non installati vengono da deps.dev (una richiesta per tutti, cache di 30 giorni); i lockfile pnpm ora si leggono. Su THE-CORD 278 licenze su 278.
- **SBOM** (13): `tcv verifica` e il cruscotto scrivono `sbom.cdx.json` a ogni verifica.
- **Attestato** (72): nuovo `tcv attestato` (e `risultati.attestato`): una pagina da stampare con punteggi, problemi aperti, strumenti, impronte SHA-256 di report e SBOM.
- **Corretto**: pdh.dll e altre DLL di sistema non sono piu' segnalate come caricate per nome.
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC.

## [0.8.1] - 2026-12-24

### In breve

Gruppo 3 del piano: THE PC per Windows e i progetti locali. TCV controlla le app Electron, gli script PowerShell (anche con PSScriptAnalyzer di Microsoft) e il codice C# senza compilarlo; segue le cartelle locali e quelle del Mac senza scrivere niente dentro. Nel cruscotto entrano THE PC (Windows) e ATLAS-brain del Mac.

- **Electron** (18): nuovo strumento interno `electron`. Sulle 5 app Electron della cartella HUB le impostazioni delle finestre sono a posto; restano da guardare due `openExternal` e un preload in THE MACRO.
- **PowerShell** (22): strumento interno `powershell` (scarica-ed-esegui, Defender, firewall, UAC, certificati, password) e `psscriptanalyzer`, scaricato dal PowerShell Gallery controllando l'impronta SHA-512.
- **C#** (53, 34): strumento interno `csharp`: deserializzazione pericolosa, certificati, SQL, async void, Task bloccati, catch vuoti, e le DLL non di sistema caricate per nome (P/Invoke, LoadLibrary).
- **Windows** (35): i programmi che chiedono sempre i permessi di amministratore (manifest requireAdministrator).
- **Progetti locali** (84): per le cartelle aggiunte da ora report e storico stanno nella cartella di TCV, non nel progetto; le cartelle in rete (il Mac) si analizzano da una copia locale provvisoria.
- **Cloni** (91): un progetto GitHub si clona partendo da un clone che hai gia' (meno rete, meno tempo).
- **Corretto**: i risultati dentro le cartelle escluse (node_modules, build, `release/` delle app costruite...) non contano piu' anche per gli strumenti che guardano tutti i file da soli, come gitleaks.
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC.

## [0.7.9] - 2026-12-24

### In breve

Gruppo 2 del piano: TypeScript e JavaScript. Il controllo dei tipi di TypeScript, le regole di difetti di TCV anche sui file .ts, il codice copiato, le espressioni regolari che bloccano il programma, i workflow e i file di configurazione rotti. Su THE-CORD ESLint trova ora 10 punti nel codice TypeScript, che prima non guardava.

- **TypeScript** (40): nuovo strumento `tsc` con il tsconfig.json del progetto; parte con le dipendenze installate, oppure le installa senza script con `[typescript] dipendenze = "installa"`. Su THE-CORD, con le dipendenze, il codice risulta pulito.
- **TypeScript** (41): ESLint usa le regole di difetti di TCV anche sui file TypeScript, con typescript-eslint installato da `tcv setup --only eslint` in una cartella di TCV (npm senza script).
- **Duplicati** (45): nuovo strumento `jscpd`: blocchi copiati di almeno 100 token.
- **ReDoS** (48): nuovo strumento interno `redos`: espressioni regolari con ripetizioni annidate che possono metterci un tempo esponenziale, in Python e JS/TS; 20 casi di prova riconosciuti, nessun falso allarme sui progetti.
- **Configurazioni** (50): nuovo strumento `actionlint` per la correttezza dei workflow, e lo strumento interno `configurazioni` per i file JSON che non si leggono.
- **Installazione**: `tcv setup` installa i pacchetti npm in una cartella di TCV per ogni strumento (`npm a parte`), senza script e senza toccare il resto del sistema.
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC.

## [0.7.8] - 2026-12-24

### In breve

Gruppo 1 del piano di 103 punti: velocita' e manutenzione. La cache e' accesa, `tcv progetti verifica` salta i progetti invariati, capa analizza un programma grande una volta sola, e TCV sa dire se i suoi strumenti sono cambiati o vecchi.

- **Velocita'** (97): la cache dei risultati e' accesa per impostazione predefinita; la chiave copre il contenuto di ogni file, la versione dello strumento e le impostazioni.
- **Velocita'** (98): `tcv progetti verifica` salta i progetti con lo stesso commit, nessuna modifica, la stessa versione di TCV e una verifica di meno di 20 ore; `--tutto` (o `tutto=true`) per rifarli.
- **Velocita'** (36): capa ricorda il risultato per impronta del file e versione: un programma grande (THE QUANT.exe) si analizza una volta, finche' non cambia.
- **Strumenti** (101, 102): `tcv setup --aggiorna` aggiorna gli strumenti scaricati da TCV; TCV registra l'impronta di ogni eseguibile e `tcv dottore` dice se e' stato cambiato.
- **Diagnosi** (76): nuovo `tcv dottore`: cartelle scrivibili, programmi presenti, strumenti mancanti, impronte; con `--rete` anche le versioni nuove di strumenti e TCV.
- **Cartelle** (77): `TCV_HOME` sposta insieme strumenti, progetti e cache (utile dentro l'app di Claude).
- **CI** (78): l'azione di TCV tiene in cache gli strumenti scaricati: meno tempo e meno minuti di Actions a ogni giro.
- **Hook** (83): il pre-commit usa solo le regole di Opengrep incluse in TCV (`TCV_REGOLE_INCLUSE`), senza scaricare il registro a ogni commit.
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC.

## [0.7.7] - 2026-12-24

### In breve

Le copie dei progetti GitHub fatte da TCV su Windows non cambiano piu' gli a capo dei file: con `core.autocrlf` gli script `.sh` arrivavano con gli a capo di Windows e shellcheck segnalava ogni riga. E uno script per zsh, che shellcheck non sa leggere, non e' piu' un difetto grave. Su THE-PC i probabili difetti tornano da 17 a quasi 100.

- **Corretto**: le copie si fanno con `core.autocrlf=false`; quelle gia' fatte si sistemano alla prossima verifica (impostazione locale, poi i file riscritti dall'indice ricostruito).
- **Corretto**: SC1071 e SC1008 di shellcheck (shell non supportata, come zsh) diventano info «script non controllato» invece di un difetto high.
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC.

## [0.7.6] - 2026-12-24

### In breve

La skill per Claude Code e AGENTS.md raccontano le novita' degli ultimi giri: cosa corregge `tcv fix`, cosa resta a mano e da dove arriva, i comandi del cruscotto per ogni progetto, i programmi compilati, i workflow, il motore di prova.

- **AI**: la skill spiega le righe «Non corretto» di `tcv fix` (con la dipendenza diretta da aggiornare), `progetti.read` (`comandi`, `aggiornare_a_mano`, `ci_vecchia`), cosa sa leggere TCV e che le note spiegano perche' un risultato e' sceso a info.
- **AI**: AGENTS.md elenca tutte le correzioni automatiche e `data.non_corretti`.
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC.

## [0.7.5] - 2026-12-24

### In breve

TCV segnala i file sensibili salvati in git (`.env`, chiavi private, keystore, credenziali) anche quando il contenuto non somiglia a un token, e il cruscotto dice quando il workflow di TCV nella CI di un progetto e' vecchio (THE-QUANT e' alla 0.4.9).

- **Segreti**: nuova regola `file-sensibile` (high) per i file salvati in git che di solito contengono segreti: `.env` (non `.env.example`), `id_rsa` e simili, `.p12`, `.pfx`, `.jks`, `.keystore`, `.kdbx`, `.ppk`, `.git-credentials`, `.netrc`, `credentials.json`; `.npmrc` e `.pypirc` solo se hanno un token o una password.
- **Cruscotto**: tra i comandi per sistemare, `tcv ci installa` quando il workflow scritto da TCV e' di una versione precedente.
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC.

## [0.7.4] - 2026-12-24

### In breve

Tre difetti nelle novita' degli ultimi giri, trovati rileggendo il codice: il motore di prova poteva bloccare TCV per sempre, ESLint 8 falliva con un messaggio incomprensibile, e restavano alcuni errori di tipo.

- **Corretto**: un motore di prova che non stampa niente e non si chiude bloccava la verifica per sempre (la lettura della riga di pronto non scadeva mai); ora si legge in un thread e dopo 45 secondi si va avanti.
- **Corretto**: le regole ESLint di TCV vogliono ESLint 9 o piu'; con ESLint 8 ora lo strumento lo dice con il comando per aggiornarlo, invece di fallire su un'opzione sconosciuta.
- **TCV su se stesso**: corretti gli errori di tipo rimasti nelle parti nuove (motore di prova, cppcheck, osv, cruscotto).
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC.

## [0.7.3] - 2026-12-24

### In breve

Il cruscotto dice quali dipendenze dirette aggiornare a mano e perche': su THE-CORD «aggiornare zip-local (porta jszip 2.7.0), svgo (porta domutils 3.2.2), eslint-plugin-path-alias (porta decode-uri-component 0.2.2)».

- **Cruscotto**: tra i comandi per sistemare, le dipendenze dirette che portano un pacchetto vulnerabile corretto solo in una versione principale nuova (quelle che `tcv fix` non fa da solo), dalla piu' grave, con i pacchetti che portano.
- **AI**: `progetti.read` ha `aggiornare_a_mano` (dipendenza diretta, pacchetti vulnerabili, gravita').
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC.

## [0.7.2] - 2026-12-24

### In breve

Lo strumento `guida` non puo' piu' raggiungere il motore vero di un programma: su THE-QUANT parlava con il motore acceso sul PC (con i dati veri) e ne usciva con 5 falsi allarmi. Ora usa sempre una porta libera e, se il programma descrive il suo motore, ne avvia uno di prova su dati provvisori.

- **Sicurezza**: per i programmi con un motore sempre acceso la variabile della porta (`<NOME>_PORT` e quella di `conformance.json`) punta a una porta libera: i controlli non arrivano mai al motore della persona. Erano letture e prove con `--dry-run`, ma non dovevano toccarlo.
- **Analisi**: con `conformance.json` (chiave `engine`) `guida` avvia un motore di prova sulla porta libera e sui dati provvisori, fa i controlli e lo ferma; se non parte (mancano le sue librerie) lo dice e controlla cio' che si puo' a motore spento.
- **Effetto**: su THE-QUANT i 5 problemi di `status` e `inspect` erano falsi; resta l'avviso informativo «motore spento».
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC.

## [0.7.1] - 2026-12-24

### In breve

Le regole di compatibilita' con Python 3.6 e 3.7 non contano piu' nei progetti che richiedono un Python recente, e il codice di TCV non ha piu' errori di tipo (erano 59): uno era un difetto vero. Su TCV stesso i probabili difetti passano da 24 a 48.

- **Analisi**: le regole `compatibility.python36/37` si sopprimono quando il progetto dichiara una versione minima piu' recente (requires-python, python_requires, .python-version, runtime.txt); senza dichiarazione scendono a info. Su TCV pesavano 30 nei probabili difetti.
- **Corretto**: il riconoscimento dei percorsi «dal terminale» (0.6.7) leggeva la traccia come un dizionario e non vedeva mai da dove venivano i dati.
- **TCV su se stesso**: mypy non trova piu' errori (variabili riusate con tipi diversi, valori che possono mancare, un percorso solo per Windows riconosciuto come tale).
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC.

## [0.6.9] - 2026-12-23

### In breve

Per ogni dipendenza vulnerabile TCV dice da quale dipendenza diretta arriva: su THE-CORD jszip arriva da zip-local, domutils da svgo, decode-uri-component da eslint-plugin-path-alias. Cosi' si sa cosa aggiornare a mano quando la correzione non si puo' fare da sola.

- **Dipendenze**: nuovo `src/tcv/catene.py`: la catena piu' corta dalla dipendenza diretta al pacchetto, letta da pnpm-lock.yaml (v6-v9), package-lock.json (v2-v3) e Cargo.lock, senza dipendenze esterne.
- **Dipendenze**: la catena compare nelle note di ogni avviso delle dipendenze e nelle note di `tcv fix` sui salti di versione principale.
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC.

## [0.6.8] - 2026-12-23

### In breve

`tcv fix` toglie il token di GitHub dai checkout dei workflow: aggiunge `persist-credentials: false` ad `actions/checkout`, ma solo nei job che non fanno push con git.

- **Correzioni**: nuova regola `checkout-token`; nei job che usano git con le credenziali (`git push`, `git commit`, azioni che pubblicano) la correzione non si fa e viene elencata.
- **Correzioni**: si combina con `unpinned-action` sullo stesso passo (prima lo SHA, poi la riga aggiunta); le correzioni che aggiungono righe si applicano dal fondo, cosi' le altre restano al loro posto.
- **Cruscotto**: l'avviso artipacked di zizmor conta tra le correzioni sicure.
- **Versione**: pubblicata senza la CI di GitHub (minuti di dicembre finiti): collaudi completi sul PC (Windows); la release su GitHub uscira' quando la CI tornera' a girare.

## [0.6.7] - 2026-12-23

### In breve

TCV riconosce quattro casi Python che erano falsi allarmi: SQL con nomi da un elenco fisso, ElementTree nel Python moderno, import dentro il proprio pacchetto, percorsi dal terminale negli script. Su THE-QUANT la sicurezza passa da 16 a 19.

- **Analisi**: B608 e formatted-sql-query scendono a info quando ogni nome messo nella query viene da un ciclo su una costante (`for t in TABELLE`), da un elenco o dizionario scritto a mano poco sopra o da un controllo `if x not in (...)`; un elenco costruito da altri dati non basta.
- **Analisi**: ElementTree, minidom e sax (B313-B319, use-defused-xml) scendono a low: dal Python 3.7.1 non risolvono le entita' esterne.
- **Analisi**: `importlib.import_module` con un prefisso fisso del pacchetto e i percorsi da `sys.argv`/ambiente in file senza ingressi dalla rete scendono a info.

## [0.6.6] - 2026-12-23

### In breve

I progetti JavaScript senza una configurazione ESLint non risultano piu' «100 nei difetti» solo perche' nessuno li controllava: TCV usa le sue regole di difetti (chiavi doppie, `typeof` sbagliati, codice irraggiungibile...), senza stile.

- **Analisi**: ESLint con la configurazione del progetto quando c'e'; altrimenti con `src/tcv/rules/eslint-difetti.mjs`, sui file JavaScript (per TypeScript serve il parser del progetto).
- **Sicurezza**: con `--untrusted` ESLint non viene piu' saltato: ignora la configurazione del progetto (che e' codice) e usa quella di TCV.
- **Installazione**: `tcv setup --only eslint` lo installa con npm (`--global --ignore-scripts`, senza permessi di amministratore).
- **Effetto**: su ATLAS-max trova due `switch` che cadono nel caso dopo; ATLAS e THE-CORD restano puliti, ora con il controllo fatto davvero.

## [0.6.5] - 2026-12-23

### In breve

THE CODE VERIFIER controlla la sicurezza dei workflow di GitHub Actions con zizmor, e i workflow di TCV stesso non lasciano piu' il token di GitHub nella cartella mentre girano gli altri passi.

- **Analisi**: nuovo strumento `zizmor`, scaricato da TCV con l'impronta controllata: testi scelti da altri dentro i comandi, trigger pericolosi, permessi larghi, token lasciati da `actions/checkout`, cache avvelenabili; con `GH_TOKEN` anche le azioni con vulnerabilita' note.
- **Analisi**: zizmor e la regola di TCV sulle azioni non bloccate si uniscono in un avviso solo, che `tcv fix` corregge.
- **CI dei progetti**: il workflow scritto da `tcv ci installa` usa `persist-credentials: false`.
- **Sicurezza di TCV**: tutti i `actions/checkout` dei workflow di TCV hanno `persist-credentials: false`; i valori dei passi precedenti arrivano ai comandi come variabili d'ambiente; i casi voluti (azione provata su se stessa, `workflow_run` con il controllo del push) hanno il commento con il motivo.

## [0.6.4] - 2026-12-23

### In breve

Gli avvisi nel codice generato o copiato da una libreria (bundle, file minificati, codice di Emscripten, `vendor/`) scendono a info: non si correggono nel file ma alla fonte. Su ATLAS-max i 5 avvisi di `tree-sitter.js` non pesano piu'.

- **Analisi**: si riconosce il codice generato dall'intestazione (`Code generated ... DO NOT EDIT`, `@generated`, `<auto-generated>`), dai marcatori dei bundle e di Emscripten ripetuti nel file, dalle righe lunghissime dei file minificati e dal nome (`vendor/`, `third_party/`, `*.min.js`, `*_pb2.py`, `*.pb.go`...).
- **Analisi**: i segreti e le dipendenze restano com'erano: un segreto in un bundle e' vero.

## [0.6.3] - 2026-12-23

### In breve

Un commento `tcv: ignore` con il motivo vale anche quando lo stesso problema lo segnala un altro strumento, e `spawn` senza shell non e' piu' un'iniezione di comandi. Su THE CODE VERIFIER stesso la sicurezza passa da 29 a 77, su ATLAS-max da 32 a 47; e il workflow delle release di TCV ha una falla in meno.

- **Soppressioni**: `tcv: ignore[B608]` copre anche `S608` di ruff e `formatted-sql-query` di Opengrep sulla stessa riga (e `B102`/`exec-detected`, `B310`/`dynamic-urllib-use-detected`, `B202`/`tarfile-extractall-traversal`...), e viceversa.
- **Analisi**: in JavaScript `spawn`/`spawnSync`/`execFile`/`fork` con gli argomenti in una lista e senza `shell: true` scendono a info, come `subprocess` con una lista in Python.
- **Sicurezza di TCV**: il workflow Release (`workflow_run`) gira solo dopo una CI riuscita su un push di questo repository; prima bastava una pull request da un fork con un ramo chiamato main per far girare il suo codice con il permesso di scrivere.
- **TCV su se stesso**: i punti SQL e di estrazione degli archivi, gia' sicuri, hanno il commento con il motivo; `.tcv.toml` spiega le tre regole di checkov che non si applicano.

## [0.6.2] - 2026-12-23

### In breve

Stesso contenuto della 0.6.1 (programmi compilati letti da TCV e da capa), con un collaudo corretto: sul Mac l'interprete Python e' un file Mach-O e il collaudo lo dava per PE o ELF, cosi' la CI aveva fermato la release.

- **Corretto**: il collaudo dei file rovinati accetta che sul Mac il programma di prova non sia ne' PE ne' ELF (TCV non legge Mach-O e lo dice).

## [0.6.1] - 2026-12-23

### In breve

THE CODE VERIFIER legge anche i programmi compilati che stanno nei progetti (.exe, .dll, .so): le intestazioni con un lettore suo (protezioni, firma, capacita' pericolose, segreti nascosti dentro) e il codice macchina con capa di Mandiant, senza eseguirli.

- **Analisi**: nuovo strumento `capa` (Mandiant), scaricato da TCV con l'impronta controllata: riconosce iniezione in altri processi, codice caricato in memoria, registrazione dei tasti, avvio automatico, anti-analisi, cancellazione dei backup; una voce per tipo e per file, con le regole e le tecniche ATT&CK.
- **Analisi**: capa e' lento sui file grandi (piu' di 10 minuti per un programma Go da 20 MB): oltre `[capa] max_mb` (10 MB, da `.tcv.toml`) il file si salta e il dettaglio dello strumento lo dice.
- **Corretto**: allo scadere del tempo TCV fermava solo il programma lanciato, non i suoi figli: con gli eseguibili che ripartono in un processo figlio (capa, altri fatti con PyInstaller) il figlio restava acceso e TCV aspettava per sempre. Ora si ferma tutto il gruppo di processi, anche con Ctrl+C.
- **Corretto**: su Windows una copia di cppcheck nel PATH che non funziona (quella di Strawberry Perl) nascondeva quella scaricata da TCV.
- **Versione**: la 0.6.0 e' stata numerata a mano e non rispetta lo schema delle versioni di TCV (la CI l'ha fermata, la release su GitHub non e' uscita): le stesse modifiche sono qui.

- **Analisi**: nuovo strumento interno `binari`, con un lettore PE (Windows) ed ELF (Linux) scritto in TCV: intestazioni, sezioni, funzioni di sistema importate, testi dentro il file.
- **Analisi**: protezioni spente (ASLR e DEP/NX medium; CFG, PIE, RELRO low o info) e `.exe` senza firma digitale.
- **Analisi**: funzioni che insieme permettono di scrivere in altri processi, leggere i tasti di tutto il sistema, scaricare ed eseguire programmi; file compressi o offuscati (UPX, Themida, VMProtect...); token e chiavi dentro il file (senza riportarne il valore).
- **Catena di fornitura**: un programma compilato salvato in git; se il sorgente e' accanto (Cargo.toml, CMakeLists.txt, progetto Visual Studio...) TCV consiglia di costruirlo nella CI e pubblicarlo come release.
- **Effetto**: su THE-QUANT segnala `desktop/THE QUANT.exe`, salvato in git accanto al suo Cargo.toml, senza firma e senza CFG.

## [0.5.9] - 2026-12-23

### In breve

Il cruscotto e `tcv verifica` propongono `tcv setup` solo per gli strumenti che si installano davvero su questo computer; per gli altri dicono come si fa (SwiftLint su Windows vuole la toolchain di Swift, oppure l'immagine Docker).

- **Cruscotto**: la copertura distingue «mancano» (si installano con `tcv setup`), «qui non si installano» e «non riusciti» (lo strumento c'era ma e' fallito: il motivo e' nel report).
- **Cruscotto**: i comandi per sistemare non propongono piu' un `tcv setup` che non puo' funzionare.
- **AI**: `progetti.read` ha `installabili`, `a_mano` (strumento -> come installarlo) e `falliti`.

## [0.5.8] - 2026-12-23

### In breve

Nei progetti JavaScript le regole generiche di Semgrep non schiacciano piu' la sicurezza degli script locali: ATLAS-max passa da 8 a 32, ATLAS da 11 a 49, THE-CORD da 11 a 18, senza nascondere niente.

- **Analisi**: `path.join`/`path.resolve`, `new RegExp` e i nomi di file con una variabile scendono a info quando il file non riceve niente dalla rete (nessun server o richiesta HTTP, `fetch`, indirizzo della pagina, messaggi tra finestre, IPC di Electron): li sceglie chi lancia il programma.
- **Analisi**: lo stesso per la regola di TCV sui percorsi da dati esterni, quando i dati possono venire solo dal terminale o dall'ambiente.
- **Analisi**: `new RegExp` su un testo passato per l'escape dei caratteri speciali scende a info ovunque.
- I file che ricevono dati dalla rete restano com'erano; tutti gli avvisi restano nel report, con il perche'.

## [0.5.7] - 2026-12-23

### In breve

Le azioni GitHub non bloccate a uno SHA sono un avviso solo, alla riga giusta, e `tcv fix` le corregge tutte: prima la stessa azione era contata due volte e risultava non correggibile.

- **Corretto**: con una riga vuota prima di `uses:` il controllo interno indicava la riga sbagliata, e la regola di Semgrep sulla stessa azione restava come avviso separato.
- **Analisi**: quando Semgrep e TCV segnalano la stessa azione vince la regola di TCV, gravita' compresa: e' quella che `tcv fix` corregge, e il cruscotto la conta tra le correzioni sicure.
- **Analisi**: un'azione di terzi non bloccata pesa medium (chi controlla quel repository puo' cambiare il codice che gira nella CI, con i suoi segreti); una di GitHub stesso (`actions/`, `github/`) resta low.

## [0.5.6] - 2026-12-23

### In breve

I segreti che non lo sono non abbassano piu' la sicurezza: la chiave pubblica di Google Traduttore in THE-CORD (dal codice di Vencord) non e' piu' un problema grave.

- **Segreti**: le chiavi pubbliche note si riconoscono dall'impronta SHA-256 (la chiave non e' scritta in TCV) e si sopprimono con il motivo.
- **Segreti**: una chiave di Google nella configurazione web di Firebase (`apiKey`) scende a low, con la nota di cosa controllare.
- **Corretto**: il collaudo di `tcv setup` su Windows aspettava cppcheck da winget; dalla 0.5.5 si scarica dal `.msi` ufficiale.

## [0.5.5] - 2026-12-22

### In breve

TCV scarica da solo anche cppcheck su Windows: il codice C e C++ non resta piu' scoperto per un installatore da lanciare a mano.

- **Installazione**: cppcheck esiste per Windows solo come installatore `.msi`; TCV lo scarica con l'impronta controllata e ne estrae i file (`msiexec /a`), senza installarlo nel sistema e senza permessi di amministratore.
- **Installazione**: il nuovo indirizzo del progetto (cppcheck-opensource/cppcheck).
- **Corretto**: l'estrazione avviene nella cartella temporanea di sistema, perche' msiexec non vede le cartelle che un'app impacchettata (come l'app di Claude) virtualizza.

## [0.5.4] - 2026-12-22

### In breve

Il punteggio dei probabili difetti diventa onesto: la stessa regola ripetuta centinaia di volte non lo schiaccia piu' a 1/100. Su THE-QUANT passa da 1 a 11, su THE CODE VERIFIER da 11 a 33; la sicurezza non cambia.

- **Punteggio**: nei probabili difetti una regola pesa al massimo come i suoi 5 risultati peggiori; tutti restano nel report.
- **Punteggio**: la sicurezza conta ancora ogni risultato per intero.
- **Analisi**: se il progetto non configura mypy, i suoi avvisi scendono di un gradino, con la nota del perche'.

## [0.5.3] - 2026-12-22

### In breve

THE CODE VERIFIER analizza gli Expert Advisor di MetaTrader (MQL4 e MQL5), i programmi che muovono soldi veri e che nessuno strumento pubblico controlla.

- **Analisi**: nuovo strumento interno `mql`: ordini il cui esito non si guarda (se il broker li rifiuta, l'EA non lo sa), posizioni aperte con stop loss 0, ordini senza magic number, `Sleep()` dentro `OnTick`, `==` tra prezzi, `#import` di DLL.
- **Analisi**: sui 14 EA di THE-QUANT trova 49 punti (39 esiti ignorati, 9 posizioni senza stop loss, 1 confronto tra prezzi); quelli guardati a mano sono veri.
- **Copertura**: MQL non e' piu' tra i linguaggi «non analizzati» del cruscotto.

## [0.5.2] - 2026-12-22

### In breve

Lo strumento `guida` segue la regola 146 di THE COMMAND: nei programmi v8 chiede `list` e `read` esattamente per le aree che `status` conta; le altre possono essere una cosa sola con il solo `read`, come `settings`.

- **Analisi**: per i programmi v8 le letture obbligatorie si controllano sulle aree di `status --json`, non piu' deducendole dai parametri di `<area>.read` (quella regola resta per i programmi v7).
- **Comandi**: in TCV `ci.mostra` resta il nome della lettura del workflow; `ci.read` e `ci.leggi` funzionano come sinonimi.

## [0.5.1] - 2026-12-22

### In breve

THE CODE VERIFIER segue THE COMMAND, la guida v8 del sistema dei comandi: i nomi fissi e i messaggi sono in inglese, il controllo ufficiale di THE COMMAND da' 62/62 OK. I nomi della v7 funzionano ancora.

- **Comandi**: verbi `status` ed `events`, opzioni `--fields`, `--limit`, `--after`, letture `<area>.list` e `<area>.read`, area `settings` (`settings.read`, `settings.cambia`...).
- **Comandi**: messaggi d'errore E1-E10 in inglese (`unknown command; see "commands"`, `given ..., accepted: ...`), chiavi JSON `text`, `data`, `error`, `line`, `param`, `summary`, `params`...; ogni JSON compatto.
- **Comandi**: il registro degli eventi diventa `events.jsonl` (un vecchio `eventi.jsonl` si converte alla prima scrittura); `status --json` ha le chiavi `program`, `version`, `areas`, `settings`, `skipped`, `engine`, `last_event`.
- **Comandi**: `stato`, `eventi`, `--campi`, `--limite`, `--dopo`, `<area>.elenco`, `<area>.leggi` e `impostazioni.*` restano come sinonimi; TCV non li stampa piu'.
- **Comandi**: `ci.leggi` della 0.4.9 diventa `ci.mostra` (il vecchio nome funziona).
- **Analisi**: lo strumento `guida` riconosce i programmi v8 (testi in inglese) e v7 (GUIDA in italiano); con `conformance.json` e `TCV_COMMAND_CHECK` usa il controllo ufficiale di THE COMMAND.

### Aggiunto
- `conformance.json` (solo `program`: nessuna area di TCV si crea dal terminale su una cartella vuota).

### Modificato
- I lanciatori hanno la riga di commento della v8 e impostano `TCV_TERMINALE`: lanciati senza argomenti danno l'errore E8 (regola 140); `tcv` installato con pip, senza argomenti, mostra ancora l'aiuto.

## [0.4.9] - 2026-12-22

### In breve

TCV entra nella CI di GitHub dei tuoi progetti con un comando: `tcv ci installa`.

- **CI**: scrive `.github/workflows/tcv.yml`: a ogni push e pull request controlla i file cambiati, ogni lunedi' tutto il progetto, a mano quando si vuole; l'azione e' bloccata allo SHA della versione di TCV.
- **CI**: l'azione di TCV scarica da sola gitleaks, trivy, osv-scanner, opengrep, shellcheck e hadolint prima della scansione (input `setup`).
- **CI**: i risultati vanno nella scheda Security di GitHub dove c'e' (input `sarif`); nei repository privati senza Code Security quel passo non ferma il job.
- **AI**: comandi `ci.installa` (con `fail_on`) e `ci.leggi`; la skill per Claude Code sa farlo.
- **Corretto**: `tcv fix` non resta mai in attesa di una password quando chiede a GitHub lo SHA di un tag di un repository privato.

## [0.4.8] - 2026-12-22

### In breve

Il cruscotto dei progetti dice cosa fare: per ogni progetto cosa e' cambiato, i tre problemi da guardare per primi e i comandi per sistemarli.

- **Cruscotto**: una scheda per progetto (aperte le tre piu' a rischio) con la variazione della sicurezza dall'ultima verifica e i problemi nuovi e risolti.
- **Cruscotto**: i tre problemi da guardare per primi, solo tra quelli che contano nel punteggio, con file, riga e strumento.
- **Cruscotto**: i comandi per sistemare: `tcv fix` quando ci sono correzioni sicure (con quante), `tcv setup` per gli strumenti che mancano, la revisione dei risultati; per i progetti GitHub puntano alla propria copia.
- **AI**: `progetti.leggi` e `progetti.elenco --json` hanno `primi`, `comandi`, `correggibili`, `risolti` e `cambio_sicurezza`.

## [0.4.7] - 2026-12-22

### In breve

THE CODE VERIFIER analizza anche Swift (SwiftLint) e Kotlin (detekt): solo i difetti, non lo stile.

- **Analisi**: `swiftlint`: 23 regole di difetti (`as!`, `try!`, delegate forti, condizioni e chiavi doppie, errori persi nei Task); la configurazione la scrive TCV.
- **Analisi**: `detekt`: le serie potential-bugs, exceptions, coroutines, performance ed empty-blocks.
- **Installazione**: `tcv setup` scarica SwiftLint su macOS e Linux e detekt dove c'e' Java, con l'impronta controllata; l'immagine Docker li ha tutti e due.
- **Installazione**: su Windows SwiftLint vuole la toolchain di Swift: TCV lo dice invece di scaricare un programma che non parte; i file Swift si analizzano con l'immagine Docker o dal Mac.
- **Corretto**: nella CI il job che prova `tcv setup` su Windows e macOS non vedeva gli strumenti scaricati da TCV.
- **Corretto**: golangci-lint senza Go, phpstan e psalm senza PHP, PMD, SpotBugs e detekt senza Java risultano «manca: serve go/php/java» invece di fallire a meta' scansione; `tcv setup` non scarica golangci-lint dove Go non c'e'.

### Modificato
- I linguaggi Swift e Kotlin non sono piu' «non analizzati» nella copertura del cruscotto.

## [0.4.6] - 2026-12-22

### In breve

`tcv fix` aggiorna da solo le dipendenze vulnerabili quando c'e' una correzione sicura, e ogni avviso dice a quale versione passare.

- **Correzioni**: nuova regola `vulnerable-dependency`: requisiti Python fissati con `==`, overrides di pnpm e npm solo per le versioni colpite, `cargo update --precise`; poi il lockfile si aggiorna senza eseguire gli script dei pacchetti.
- **Correzioni**: mai un salto di versione principale (puo' cambiare l'API): viene elencato da fare a mano.
- **Analisi**: gli avvisi di osv-scanner dicono la versione corretta («corretto in 8.23.0»), presa dagli intervalli del database; con trivy, la prima versione corretta dopo quella installata.
- **Analisi**: gli avvisi RUSTSEC «libreria non piu' mantenuta» non sono vulnerabilita': scendono a low con la spiegazione.

### Aggiunto
- `src/tcv/correzioni_dipendenze.py`; `version` (versione installata) negli avvisi delle dipendenze.
- `correzioni.applica` restituisce in `dati.comandi` i comandi che aggiornano i lockfile; `tcv fix --yes` li lancia.

## [0.4.5] - 2026-12-22

### In breve

Meno rumore: gli avvisi nei collaudi non abbassano piu' i punteggi, e TCV riconosce da solo i falsi positivi piu' comuni, spiegando sempre perche'. Su THE-QUANT la sicurezza passa da 6 a 14 senza nascondere niente di vero.

- **Punteggio**: gli avvisi nei collaudi restano nel report ma non contano (contano sempre segreti, dipendenze e catena di fornitura); il report dice quanti sono.
- **Punteggio**: le cartelle `collaudi` e `collaudo` sono riconosciute come codice di test.
- **Analisi**: lo stesso avviso di ruff e di bandit (S110 e B110, S608 e B608…) conta una volta.
- **Analisi**: subprocess con una lista senza shell, `import subprocess` e il PATH diventano note informative.
- **Analisi**: `urlopen` verso un indirizzo scritto nel codice (locale, o con http/https fisso) non e' piu' un avviso; TCV segue la variabile o la costante fino a quattro passi indietro.
- **Analisi**: le query SQL che passano i valori come parametri scendono di un gradino, con la nota di cosa resta da controllare.
- **Analisi**: `except: pass` con il motivo scritto accanto diventa una nota informativa.

### Aggiunto
- `in_test` in ogni risultato del report e `in_collaudi` nei punteggi.

## [0.4.4] - 2026-12-22

### In breve

Il controllo `guida` non segna piu' come errori le scelte che la GUIDA permette ai programmi con un motore sempre acceso (2.20), e non nasconde piu' problemi diversi dello stesso tipo. Provato su THE-QUANT: da 6 avvisi (4 sbagliati) a 1 vero e una nota.

- **Analisi**: a motore spento `stato`, `stato --json` e `inspect` non si possono provare: ora e' un avviso informativo («da ricontrollare con il motore acceso») invece di tre errori.
- **Analisi**: il messaggio E8 puo' elencare altri verbi dopo i sette, come `| py <file|->` (2.21).
- **Analisi**: `<area>.elenco` si chiede solo per le aree con id; non per una cosa sola come l'archivio, ne' quando `leggi` indica una cosa di un'altra area (`calcoli.leggi lavoro=<n>`, elencati da `lavori.elenco`).
- **Analisi**: se il programma rifiuta `--data` per `exec` (2.20), E2 ed E3 si provano senza, sempre con `--dry-run`.
- **Corretto**: piu' avvisi dello stesso strumento e della stessa regola sullo stesso file, ma diversi, venivano fusi in uno: ora restano tutti.

### Modificato
- `guida.py`: `e8_ok`, `motore_spento`, regola 2.2 per le aree con id; nuova regola informativa `guida-motore`.
- `dedup.py`: gli avvisi sul file intero (senza riga) dello stesso strumento si fondono solo se il messaggio e' uguale.

## [0.4.3] - 2026-12-22

### In breve

`tcv setup` installa checkov e pyre-check in un ambiente tutto loro: non cambiano piu' i pacchetti dell'ambiente in cui gira THE CODE VERIFIER.

- **Installazione**: prima checkov, installato accanto a TCV, declassava pacchetti comuni (per esempio `packaging`) e rompeva altri programmi dello stesso Python, come pytest.
- **Installazione**: ora va in `<cartella degli strumenti>/checkov/venv` e TCV lo trova li' da solo; `--dry-run` mostra dove.
- **Corretto**: mypy si fermava («file trovato due volte con nomi diversi») nei progetti in cui un test importa un altro test come `tests.x`, come THE CODE VERIFIER stesso: ora riprova con i nomi dei moduli presi dai percorsi (e `src/` come radice) e il controllo dei tipi viene fatto.

### Modificato
- `setup.py`: nuovo modo di installazione `pip a parte` (ambiente virtuale per strumento), usato per checkov e pyre-check.
- `download.find` trova anche gli eseguibili negli ambienti degli strumenti, mai il loro Python.

## [0.4.2] - 2026-12-22

### In breve

Il cruscotto dei progetti dice quanto vale ogni punteggio: un 100/100 senza gli strumenti adatti non viene piu' scambiato per «sicuro».

- **Progetti**: nuova colonna «copertura»: linguaggi che nessuno strumento di TCV analizza (Swift, Kotlin, MQL, Dart...) e strumenti utili non installati.
- **Progetti**: `tcv progetti elenco` e il comando `progetti.elenco` sono davvero in ordine dal piu' a rischio, come il cruscotto.
- **Corretto**: su Linux due cartelle che differiscono solo per le maiuscole erano considerate lo stesso progetto.
- **Corretto**: la CI di 0.3.9 e 0.4.1 era rossa su Linux, quindi le loro release su GitHub non erano state create; ora vengono create insieme a questa.

### Modificato
- Riconosciuti i file Swift, Kotlin, Dart, Scala e Lua (`ANALYZED_LANGUAGES` dice quali linguaggi hanno un analizzatore).

## [0.4.1] - 2026-12-22

### In breve

THE CODE VERIFIER si usa da Claude Code chiedendo a voce: «verifica il progetto», «verifica e correggi», «controlla tutti i miei progetti».

- **Claude Code**: dopo il download, `installa-per-claude.cmd` (o `tcv claude installa`) installa la skill `the-code-verifier` nelle skill dell'utente, con scritto dove sta TCV su quel computer.
- **Claude Code**: la skill dice a Claude quali comandi usare per ogni richiesta; per «verifica e correggi» Claude fa la revisione da se', senza API e senza costi, registra i verdetti, corregge il codice e riverifica.
- **Claude Code**: se la cartella di TCV si sposta o manca, la skill dice dove cercarla e come scaricarla.

### Aggiunto
- `src/tcv/skill/SKILL.md` (nel pacchetto), `src/tcv/claude.py`, il sottocomando `tcv claude` (`installa`, `togli`,
  `mostra`) e `installa-per-claude.cmd`. Non sovrascrive una skill con lo stesso nome che non sia di TCV.
- Collaudo che ogni comando citato nella skill esista davvero.

## [0.3.9] - 2026-12-22

### In breve

THE CODE VERIFIER segue tutti i tuoi progetti: un elenco, una verifica di tutti con un comando e un cruscotto unico.

- **Progetti**: `tcv progetti aggiungi` accetta una cartella o `github:proprietario/nome`; i repository GitHub vengono clonati da TCV e aggiornati prima di ogni verifica.
- **Progetti**: `tcv progetti verifica` verifica tutti (o uno), confrontando ognuno con la volta prima, e scrive il cruscotto HTML.
- **Cruscotto**: un progetto per riga, prima i piu' a rischio: punteggi, problemi gravi, nuovi, da rivedere, controllo della guida, andamento e link al report.
- **AI**: nuova area `progetti` (`elenco`, `leggi`, `aggiungi`, `togli`, `verifica`, `cruscotto`).

### Aggiunto
- `src/tcv/progetti.py`: elenco con `schema` nella cartella di TCV (`TCV_PROGETTI_DIR`), cloni con il git del computer,
  riassunto dai report di ogni progetto, cruscotto HTML senza script esterni e con Content-Security-Policy.
- Il sottocomando `tcv progetti` (`elenco`, `aggiungi`, `togli`, `verifica [--apri]`, `cruscotto [--apri]`).

### Modificato
- `stato` e `inspect` mostrano anche l'area `progetti`; i collaudi non toccano mai l'elenco vero.

## [0.3.8] - 2026-12-22

### In breve

THE CODE VERIFIER controlla se un programma rispetta la GUIDA del sistema dei comandi, provandolo da fuori come farebbe un'AI.

- **Analisi**: nuovo strumento `guida`: controlla AGENTS.md (le sette parti in ordine), i rimandi da CLAUDE.md e README.md, i lanciatori e `.gitattributes`.
- **Analisi**: poi lancia il comando da terminale del programma su una cartella di dati vuota e provvisoria e controlla `commands`, ogni `describe`, `stato`, `eventi`, `inspect`, i messaggi d'errore E1, E2, E3, E8, E9 e le uscite `--json`.
- **Analisi**: i testi esatti si controllano nei programmi in italiano; per gli altri (come THE MACRO, in inglese) solo i formati che non dipendono dalla lingua.
- **Questo progetto**: THE CODE VERIFIER supera tutti i 27 controlli.

### Aggiunto
- `src/tcv/tools/guida.py` e i collaudi `tests/test_guida.py` (questo progetto, un programma che sbaglia, un programma
  in inglese). Lo strumento esegue il programma, quindi viene saltato con `--untrusted`.

## [0.3.7] - 2026-12-22

### In breve

C'e' un'immagine Docker con THE CODE VERIFIER e tutti gli strumenti dentro: un solo download, gli stessi risultati su ogni computer e nella CI.

- **Installazione**: `docker run --rm -v "$PWD:/progetto" ghcr.io/z0cc0/the-code-verifier verifica /progetto`.
- **Installazione**: l'immagine contiene Python, Java, PHP, Ruby, Node, Go, Rust e .NET con tutti gli strumenti di `tcv tools`; viene ricostruita, controllata e pubblicata a ogni versione.
- **Installazione**: TCV ora scarica da solo anche PMD, SpotBugs (se c'e' Java), PHPStan e Psalm (se c'e' PHP).

### Aggiunto
- `Dockerfile`, `.dockerignore` e il workflow `docker.yml`: costruisce l'immagine, controlla che ogni strumento risulti
  installato, verifica questo repository con l'immagine e, su un tag di versione, la pubblica su ghcr.io.
- Nel catalogo di `download.py`: pmd, spotbugs, phpstan, psalm, con il programma che li fa girare (`needs`).

### Modificato
- `download.py` sceglie su Windows il lanciatore `.bat`/`.cmd` dei programmi Java.

## [0.3.6] - 2026-12-22

### In breve

`tcv fix` corregge da solo i problemi che hanno una sola soluzione sicura, dopo aver mostrato le modifiche.

- **Correzioni**: azioni GitHub bloccate allo SHA del commit a cui il tag punta oggi, con il tag in un commento.
- **Correzioni**: requisiti Python senza versione fissati alla versione installata nell'ambiente del progetto, mai una versione inventata.
- **Correzioni**: immagini Docker Hub senza tag o con `latest` fissate al digest di oggi.
- **Supply chain**: controllati anche gli `action.yml` delle azioni composite, non solo i workflow.
- **AI**: nuovi comandi `correzioni.elenco` e `correzioni.applica`.
- **Questo progetto**: le sue azioni GitHub sono ora bloccate allo SHA, con `tcv fix`.

### Aggiunto
- `src/tcv/correzioni.py` e il sottocomando `tcv fix` (`--dry-run`, `--yes`, `--only`): `git ls-remote` per i tag,
  il registro di Docker Hub per i digest, l'ambiente virtuale del progetto per le versioni. Le righe cambiate nel
  frattempo vengono saltate e i file mantengono i loro a capo.

## [0.3.5] - 2026-12-22

### In breve

`tcv verifica` fa tutto in un comando: strumenti che mancano, scansione, confronto con la volta prima, verdetti di Claude se richiesti e i problemi da guardare.

- **Uso**: trova gli strumenti utili a quel progetto che mancano e propone di installarli (una sola domanda, o `--yes`).
- **Uso**: analizza confrontando con il report precedente, scrive HTML, Markdown e `review.md`, registra lo storico e stampa i 10 problemi piu' urgenti.
- **Uso**: con `--claude` fa giudicare i risultati da rivedere e riscrive il report con i verdetti.
- **AI**: nuovo comando `scansioni.verifica`, con gli strumenti che mancano e i 10 risultati piu' urgenti nei dati.

### Aggiunto
- `src/tcv/verifica.py` e il sottocomando `tcv verifica` (`--yes`, `--no-installa`, `--claude`, `--limit`,
  `--untrusted`, `--top`).

### Modificato
- `scansioni.esegui`: i verdetti dati nello stesso script entrano nel report scritto alla fine.
- `download.py`: estrazione dei tar scritta in due rami leggibili, con il motivo della soppressione di bandit.

## [0.3.4] - 2026-12-22

### In breve

THE CODE VERIFIER scarica da solo gli strumenti che mancano, senza gestori di pacchetti e senza permessi di amministratore.

- **Installazione**: `tcv setup` scarica gitleaks, trivy, osv-scanner, hadolint, opengrep, shellcheck e golangci-lint dal loro repository ufficiale su GitHub.
- **Sicurezza**: ogni file viene controllato con l'impronta SHA-256 che GitHub pubblica; un file diverso viene buttato. Gli archivi non possono scrivere fuori dalla loro cartella.
- **Installazione**: i programmi vanno in una cartella di TCV e TCV li trova da solo, senza toccare il PATH.
- **AI**: nuovo comando `strumenti.scarica` (con `--dry-run` scarica e controlla senza installare).

### Aggiunto
- `src/tcv/download.py`: catalogo dei repository, scelta del file per sistema e architettura (Windows, Linux,
  macOS; x64 e arm64), controllo dell'impronta, estrazione sicura di zip e tar, manifesto `strumenti.json`.
- `TCV_TOOLS_DIR` per scegliere la cartella degli strumenti.
- Collaudo su GitHub: su una macchina pulita `tcv setup` scarica gli strumenti e i collaudi con i programmi veri li
  usano (Linux a ogni modifica, Windows su richiesta).

### Modificato
- `tcv setup` preferisce lo scaricamento a winget e brew quando lo strumento lo permette.
- I collaudi non scaricano mai programmi veri e non scrivono nella cartella degli strumenti dell'utente.

## [0.3.3] - 2026-12-22

### In breve

L'analisi del percorso dei dati (`flow`) e' stata riscritta in parti piccole, senza cambiare cosa trova.

- **Codice**: le funzioni piu' complesse di `flow.py` (fino a 70 rami) sono divise in passi con un nome; nessuna supera piu' la soglia di 15.
- **Verifica**: su 295 file Python (questo progetto e altri) prima e dopo danno gli stessi 16 risultati e lo stesso riassunto per ognuna delle 1589 funzioni.

### Modificato
- `Walker.stmt` ed `Walker.eval` scelgono il gestore dal tipo del nodo (tabelle `_STATEMENTS`, `_EXPRESSIONS`)
  invece di una lunga catena di `isinstance`.
- `Walker.call` separa codice del progetto, sorgenti di dati esterni, funzioni di libreria e contenitori;
  `check_sinks` usa `_sink_of`, diviso tra operazioni che eseguono il dato e operazioni che scelgono file, query o
  indirizzi; `guards`, `apply`, `attribute`, `join` e la raccolta degli import sono divisi allo stesso modo.

## [0.3.2] - 2026-12-22

### In breve

Il percorso dei dati esterni ora si segue anche in JavaScript e TypeScript, con le regole incluse per Opengrep.

- **Analisi**: sette regole per JS/TS: dalle richieste HTTP, dalla barra degli indirizzi e dalla riga di comando fino a shell, eval, query SQL, file, HTML della pagina, redirect e richieste del server.
- **Analisi**: con Opengrep il dato viene seguito tra le funzioni dello stesso file; il report mostra il percorso passo per passo quando Opengrep lo fornisce.
- **Corretto**: l'azione GitHub della 0.3.1 non si caricava (un'espressione nella descrizione dell'input `changed`).
- **Limiti noti**: niente percorso tra file diversi in JS/TS; con Semgrep CE solo dentro una funzione.

### Aggiunto
- `src/tcv/rules/javascript-taint.yml`: CWE-78, 94, 89, 22, 79, 601, 918; `execFile`/`spawn` con lista di argomenti,
  query con parametri, `textContent`, `DOMPurify.sanitize`, `parseInt` e `Number` non vengono segnalati.
- `--dataflow-traces` nel comando di Opengrep e lettura di `dataflow_trace` nel campo `trace` dei risultati.
- Collaudi: le regole JS/TS su Semgrep vero in CI e su Opengrep vero tra due funzioni ("Strumenti reali"); un
  collaudo che vieta le espressioni `${{ }}` nelle descrizioni di `action.yml`.

## [0.3.1] - 2026-12-21

### In breve

THE CODE VERIFIER puo' guardare solo cio' che e' cambiato: le modifiche non ancora committate, un ramo rispetto a main o il prossimo commit.

- **Analisi**: `--changed` (modifiche non committate), `--changed origin/main` (tutto cio' che il ramo ha cambiato) e `--staged` (il prossimo commit).
- **Analisi**: restano i risultati nei file cambiati e quelli il cui percorso dei dati passa da un file cambiato; gli strumenti che i file cambiati non riguardano vengono saltati.
- **Git**: l'hook prima del commit controlla solo i file del commit, quindi e' piu' veloce.
- **CI**: l'azione GitHub ha l'input `changed` per controllare solo i file di una pull request.
- **AI**: `scansioni.esegui` ha `cambiati` e `in_stage`.

### Aggiunto
- `git_changed()` in `context.py`: `git diff --relative` dal punto in cui il ramo si e' separato (merge-base), piu'
  i file nuovi non ancora aggiunti; i file cancellati non contano. Funziona anche da una sottocartella del repository.
- `relevant()` negli strumenti: dipendenze solo se cambia un file di dipendenze, infrastruttura solo se cambia un file
  di infrastruttura, gli altri secondo i linguaggi dei file cambiati.

### Modificato
- Una scansione parziale non entra nello storico; il confronto con un report precedente considera solo i file
  cambiati, cosi' i risultati negli altri file non risultano «risolti».
- Report HTML e Markdown dicono quando la scansione e' parziale; `report.json` ha il campo `changed`.

## [0.2.9] - 2026-12-21

### In breve

THE CODE VERIFIER puo' chiedere a Claude se ogni risultato e' un problema reale, e salva il verdetto come una revisione scritta a mano.

- **Revisione**: `tcv review auto` (o il comando `verdetti.automatici`) manda a Claude i risultati da rivedere con il codice del file e salva verdetto, motivo, gravita' corretta e correzione proposta.
- **Revisione**: `--estimate` mostra cosa verrebbe inviato e quanto costerebbe, senza inviare niente; alla fine stampa il costo reale.
- **Sicurezza**: le righe con password o chiavi vengono oscurate prima dell'invio e i risultati sui segreti non escono mai dal computer.
- **Revisione**: l'elenco dei verdetti mostra chi li ha dati (`claude:<modello>` o la persona).
- **Limiti noti**: serve il pacchetto `anthropic` (`pip install "the-code-verifier[ai]"`) e una chiave API; collaudato con un client finto, non ancora contro l'API vera.

### Aggiunto
- `src/tcv/autoreview.py`: una richiesta per file (fino a 25 risultati), file lunghi mandati a finestre attorno ai
  risultati, risposta in JSON con schema fisso (structured outputs), modello predefinito `claude-opus-5-5` con
  sforzo `high`, `fallbacks` lato server se il modello rifiuta, cache del prompt di sistema, richieste in parallelo,
  un file che fallisce non ferma gli altri.
- Extra `ai` in `pyproject.toml`.

### Modificato
- `verdetti.elenco` ha il campo `reviewer`.

## [0.2.8] - 2026-12-21

### In breve

Gli adattatori per Java, PHP, Ruby e .NET sono ora provati con i programmi veri, e quello per .NET trova davvero i problemi di sicurezza.

- **Analisi**: il collaudo «Strumenti reali» installa PMD, SpotBugs, PHPStan, Psalm, RuboCop, Brakeman e il .NET SDK su GitHub e controlla che ognuno trovi un difetto noto.
- **Analisi**: lo strumento `dotnet-format` diventa `dotnet`: compila il progetto con gli analizzatori di sicurezza e affidabilità, che prima restavano muti (dotnet format mostra solo cio' che sa correggere da solo).
- **Analisi**: Psalm senza `vendor/autoload.php` viene saltato con il motivo («eseguire prima composer install») invece di risultare fallito.

### Modificato
- `dotnet`: `dotnet build --artifacts-path` nella cartella di lavoro (nessun file nel progetto), con
  `AnalysisModeSecurity=All` e `AnalysisModeReliability=Recommended`; regole CA1xxx come qualita', CA2100/CA3xxx/CA5xxx
  come sicurezza, errori del compilatore come difetti; i problemi di restore e MSBuild non diventano risultati.
- Il collaudo con gli strumenti reali puo' preparare il progetto (compilazione Java per SpotBugs) e si puo' lanciare
  solo su Linux (`solo_linux`).

## [0.2.7] - 2026-12-21

### In breve

Il sistema dei comandi ora segue la guida alla lettera, e un'AI puo' fare domande su migliaia di risultati con SQL senza leggerli tutti.

- **AI**: `tcv py domanda.py` esegue uno script con le viste `risultati`, `percorsi`, `verdetti`, `scansioni` e `strumenti` in sola lettura; nella conversazione entra solo cio' che lo script stampa.
- **AI**: uscite `--json` su una riga, letture con i campi in colonna, errori con i nomi dei tipi, controlli nell'ordine della guida.
- **AI**: il registro degli eventi passa da `tcv-report/eventi.jsonl` a `eventi.jsonl` nella cartella del progetto.
- **Corretto**: un file dei verdetti senza `schema` non viene piu' riscritto quando cambia solo un'impostazione.

### Aggiunto
- `src/tcv/leggi.py` (libreria di lettura) e il verbo `py <file|->`; descrizione delle viste in `AGENTS.md`.
- Campo `campi` nel registro e in `commands --json`; `stato --json` con `motore`.

### Modificato
- Regole di dettaglio della guida (2.24): `--opzione=valore` non si accetta; opzioni al posto sbagliato con il
  messaggio `non vale per`; E4 sui numeri di `--limite` e `--dopo`; `null` da JSON vale come mancante; `integer`
  accetta `3.0`; `si`/`sì` valgono vero; un riferimento per inizio dell'id non bada alle maiuscole; `inspect` trova
  i nomi che contengono punti, nasconde le chiavi interne ed esce compatto con `--json`; uno script `run` si legge
  ed esegue una riga alla volta e non stampa niente se sbaglia; dopo sole letture non si scrive niente.
- Un `.tcv.toml` che manca si crea solo se le impostazioni sono diverse da quelle predefinite; uno schema non numerico
  vale come versione piu' nuova; un file JSON rotto vale come assente.
- `dati` delle azioni: la cosa dopo il comando (`{"id"}` per una cancellazione, tutte le impostazioni per le
  impostazioni); `NON_COMANDI` con nome e motivo.

## [0.2.6] - 2026-12-21

### In breve

THE CODE VERIFIER si allarga: nuovi linguaggi, controlli Supabase, progetti non fidati e un sistema di comandi pensato per un'AI.

- **Analisi**: Java (PMD, SpotBugs), PHP (PHPStan, Psalm con il percorso dei dati), Ruby (RuboCop, Brakeman), C# (dotnet format) e Flawfinder per C/C++.
- **Supabase**: tabelle senza RLS, policy sempre vere, funzioni SECURITY DEFINER, viste che scavalcano RLS, bucket pubblici e chiavi service_role nel codice del browser, dai file del progetto e senza rete.
- **Sicurezza**: `--untrusted` per i progetti scaricati: salta gli strumenti che eseguono codice del progetto e ignora `[tests]` di `.tcv.toml`.
- **Report**: risultati in ordine di urgenza, i primi dieci nel terminale, `tcv report` riscrive un report senza rifare la scansione, avvisi per le chiavi sbagliate in `.tcv.toml`.
- **AI**: `tcv stato`, `tcv commands` e 22 comandi con nome per scansionare, rivedere, sopprimere e configurare (vedi `AGENTS.md`).
- **Corretto**: le build Docker a piu' stadi (`FROM builder`) non vengono piu' segnalate come immagini non fissate.

### Aggiunto
- Strumenti `pmd`, `spotbugs`, `phpstan`, `psalm`, `rubocop`, `brakeman`, `flawfinder`, `dotnet-format` (solo
  difetti e sicurezza, niente stile; percorsi SpotBugs ricondotti ai file del progetto;
  percorso dei dati di Psalm nel campo `trace`).
- Strumento interno `supabase`: regole SB-DB-001...SB-KEY-003 applicate alle migrazioni SQL,
  a `supabase/config.toml` e al codice del frontend; parte solo se il progetto usa Supabase.
- `--untrusted` / `TCV_UNTRUSTED` / `[scan] untrusted`; ogni strumento dichiara se esegue codice del progetto.
- Cache dei risultati (`--cache`, `[cache]`, `TCV_CACHE`) fuori dal progetto, solo per gli strumenti deterministici.
- Variabili d'ambiente `TCV_FAIL_ON`, `TCV_ONLY_NEW`, `TCV_FAIL_ON_TOOL_ERROR`, `TCV_JOBS`, `TCV_TIMEOUT`,
  `TCV_CACHE`, `TCV_UNTRUSTED`, `TCV_EXCLUDE`, `TCV_DISABLE`; precedenza: file < ambiente < riga di comando.
- `tcv report`, `tcv config [--strict]`, `--timeout`, `--top`, `--fail-on-tool-error` (uscita 3), `--fail-on none`.
- Rilevamento dell'infrastruttura (Docker, compose, Terraform, Kubernetes, CloudFormation, Ansible, Helm, CI) e
  dei file di build; `trivy` controlla anche l'infrastruttura quando checkov non e' installato.
- Plugin: un pacchetto installato puo' aggiungere strumenti con l'entry point `tcv.tools`.
- Supply chain: lockfile mancanti anche per Composer, Bundler, Go, Pipfile e Poetry; immagini non fissate nei
  file compose.
- Sistema dei comandi: registro `comandi.py`, verbi `commands`, `describe`, `exec`, `run`, `inspect`, `stato`,
  `eventi`, lanciatori `tcv.cmd` e `tcv.sh`, `AGENTS.md`.

### Modificato
- Ordine dei risultati in ogni report per priorita': gravita', poi segreti, dipendenze con correzione disponibile,
  verdetti confermati, percorso dei dati, novita', conferma da piu' strumenti.
- `tcv init`, `tcv hook` e `tcv review apply` passano dagli stessi comandi del registro (e scrivono un evento).
- Report HTML con Content-Security-Policy; report scritti in modo atomico; `report.json` ha `schema`.
- `.tcv-reviews.json` ha `schema`; un file scritto da una versione piu' nuova non viene toccato.
- `mypy` e `dependencies` non lanciano il Python dell'ambiente virtuale di un progetto non fidato.
- L'hook Git controlla anche `supabase`.

## [0.2.5] - 2026-12-21

### In breve

Il percorso dei dati non segnala più i nomi già ripuliti carattere per carattere.

- **Analisi**: riconosciute le pulizie che tengono solo lettere, numeri e pochi simboli, scritte con `isalnum`, con un elenco di caratteri o con `re.sub`.
- **Analisi**: conta quali simboli restano. Se passano `/`, `\` o `:` il percorso di file resta segnalato; un trattino va bene in un nome, non in una query SQL.
- **Analisi**: capite anche le condizioni con più alternative (`or`), prima ignorate.
- **Limiti noti**: gli elenchi di caratteri vietati, invece che ammessi, vengono riconosciuti solo con `re.sub`.

### Modificato
- `flow`: i controlli uniti da `or` valgono per cio' che tutte le alternative garantiscono; gli elenchi di
  caratteri si leggono da stringhe, costanti del modulo e `string.*`.

## [0.2.4] - 2026-12-21

### In breve

THE CODE VERIFIER segue da solo i dati esterni attraverso funzioni, classi e file Python, fino al punto in cui diventano pericolosi.

- **Analisi**: dalle richieste web, dai messaggi in chat, dalla rete e dall'utente fino a comandi, `eval`, pickle, SQL, file e indirizzi.
- **Analisi**: la gravità dipende da chi controlla il dato; i controlli già presenti nel codice vengono riconosciuti.
- **Report**: ogni risultato mostra il percorso completo, passo per passo; in SARIF lo mostra anche GitHub.
- **Git**: compreso nel controllo prima del commit.
- **Limiti noti**: solo Python; le chiamate decise durante l'esecuzione non vengono seguite.

### Aggiunto
- Strumento interno `flow`: per ogni funzione calcola quali parametri raggiungono un'operazione
  pericolosa, il valore restituito o un attributo, e ripete finche' nulla cambia; segue importazioni,
  riesportazioni, ereditarieta', tuple e dizionari. Non richiede programmi esterni.
- Campo `trace` nei risultati, mostrato in HTML, `review.md`, JSON e SARIF (`codeFlows`).

### Modificato
- Unendo due doppioni si conserva il percorso dei dati, da qualunque strumento arrivi.

## [0.2.3] - 2026-12-21

### In breve

Password, chiavi e token nel codice si trovano anche senza installare nulla.

- **Sicurezza**: riconosciuti quindici formati, tra cui AWS, GitHub, Telegram, Discord, Stripe, Google e password negli indirizzi.
- **Sicurezza**: segnalati anche i valori casuali assegnati a nomi come `password` o `api_key`; ignorati esempi e segnaposto.
- **Sicurezza**: il segreto non entra mai nel report; nei file esclusi da Git la gravità scende a informazione.
- **Git**: il controllo prima del commit ora comprende anche i segreti.
- **Limiti noti**: legge i file attuali; per la storia di Git serve ancora gitleaks.

### Aggiunto
- Strumento interno `secrets`: formati noti (gravita' alta) e assegnazioni generiche con misura
  della casualita' (gravita' media). Stesso CWE di gitleaks, quindi i doppioni vengono uniti.
- `secrets` tra gli strumenti di `tcv hook`.

## [0.2.2] - 2026-12-21

### In breve

Gli adattatori sono stati provati con sedici scanner veri su Linux, macOS e Windows: quattro difetti trovati e corretti.

- **Collaudi**: ogni scanner viene installato sulle macchine di GitHub e deve trovare un difetto noto.
- **Corretto**: clippy scartava gli errori più gravi, scambiandoli per un progetto che non compila.
- **Corretto**: su Windows checkov non partiva quasi mai e il report lo dava per riuscito.
- **Corretto**: su Windows una copia incompleta di cppcheck nascondeva quella buona.
- **Corretto**: uno strumento che si interrompe senza scrivere nulla ora risulta fallito, non pulito.

### Aggiunto
- `tests/test_real_tools.py` e workflow "Strumenti reali": per ogni scanner un progetto minimo con
  un difetto noto; controllati regola, file, riga, versione e che la scansione non lasci file nel
  progetto. In piu': gitleaks sulla storia Git, unione dei doppioni tra trivy, osv-scanner e
  pip-audit. Su Windows e macOS l'installazione passa da `tcv setup`, provato cosi' anche lui.

### Corretto
- `clippy`: i lint "deny" fanno fallire la build e venivano scartati come errore di compilazione.
- `checkov` su Windows: `checkov.cmd` funziona solo se i file .py sono associati al Python giusto;
  ora viene chiamato direttamente quel Python.
- `cppcheck` su Windows: scartata la copia senza cartella `cfg`; cercato anche in
  `Programmi\Cppcheck`, che l'installazione non aggiunge al PATH.
- shellcheck, hadolint, checkov, eslint, cppcheck: codice di uscita 1 senza report non vale piu'
  "nessun problema". Di un errore Python viene mostrata la riga utile.

### Modificato
- Azioni GitHub aggiornate (checkout v5, setup-python v6, upload-artifact v5).

## [0.2.1] - 2026-12-21

### In breve

Le Release si leggono in pochi secondi: una frase, pochi punti e il collegamento al dettaglio.

- **Release**: riscritte in questa forma anche le dieci già uscite.
- **Release**: seguono il CHANGELOG da sole, anche quando una descrizione viene corretta.
- **Corretto**: togliere un elemento da una lista e uscire subito dal ciclo non è più segnalato come errore.

### Modificato
- `scripts/release_notes.py --publish` crea le Release mancanti e aggiorna quelle diverse dal
  CHANGELOG; sostituisce il codice che stava dentro `release.yml`.
- Un test controlla che ogni versione abbia la sua parte breve.

### Corretto
- Strumento `logic`: `mutated-while-iterating` non segnala piu' `lista.remove(x)` seguito da
  `break` o `return`, che e' un uso corretto.

## [0.1.9] - 2026-12-21

Commit: 55ef845

### In breve

Prima prova con gli scanner veri su Windows: due difetti trovati e corretti.

- **Corretto**: gli strumenti installati con pip vengono trovati anche fuori dal PATH; prima risultavano mancanti subito dopo `tcv setup`.
- **Corretto**: su Windows semgrep falliva appena un file conteneva una lettera accentata.
- **Strumenti**: `tcv setup` installa anche hadolint su Windows.
- **Release**: nascono dai tag pubblicati con Git, senza token da creare.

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

### In breve

THE CODE VERIFIER si usa anche dentro gli altri repository, nelle pull request e prima di ogni commit.

- **GitHub**: azione riutilizzabile con riepilogo, commento sulla pull request, errori sulle righe del codice e soglia che blocca.
- **Git**: `tcv hook install` ferma i commit che introducono nuovi problemi di sicurezza.
- **Git**: hook pronto anche per il framework pre-commit.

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

### In breve

L'andamento del progetto nel tempo, in una pagina sola.

- **Storico**: ogni scansione aggiunge una riga con punteggi, risultati per gravità e commit.
- **Report**: `tcv dashboard` disegna i grafici e le variazioni; un file solo, che si apre senza connessione.

### Aggiunto
- Storico: ogni scansione aggiunge una riga a `.tcv-history.jsonl` (punteggi, risultati per
  gravita' e categoria, commit Git, strumenti eseguiti, risultati da rivedere);
  `--no-history` per escluderla.
- Dashboard `dashboard.html` (`tcv dashboard` o `--format dashboard`): grafici SVG
  dell'andamento, variazioni rispetto alla scansione precedente, regole piu' frequenti.
  Nessuna risorsa esterna.

## [0.1.6] - 2026-12-21

Commit: 557a00b

### In breve

Le dipendenze sotto controllo: licenze, nomi sospetti e inventario completo.

- **Dipendenze**: segnalate le licenze che possono obbligare a pubblicare il codice o vietano la vendita.
- **Sicurezza**: segnalati i pacchetti con un nome a una lettera da uno famoso.
- **Dipendenze**: controllo online facoltativo di pacchetti abbandonati, ritirati o deprecati.
- **Report**: inventario in formato CycloneDX con `--format sbom`.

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

### In breve

Il codice Python letto tutto insieme: errori tra file diversi e codice morto.

- **Analisi**: mypy trova le chiamate con argomenti sbagliati da un altro file e i valori `None` usati come numeri.
- **Analisi**: vulture trova il codice irraggiungibile e le funzioni mai usate.
- **Limiti noti**: Pysa resta sperimentale, in prova non trovava nulla.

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

### In breve

Arrivano i controlli sugli errori di logica, quelli che gli scanner di sicurezza non vedono.

- **Analisi**: risultati scartati per errore, confronti esatti tra decimali, liste modificate mentre si scorrono.
- **Analisi**: errori nascosti da `except: pass`, date senza fuso orario, task asyncio persi.
- **Test**: a richiesta esegue la suite del progetto e segnala le funzioni complesse mai provate.

### Aggiunto
- Strumento interno `logic`: risultati di funzioni pure scartati (`s.strip()` da solo),
  confronti esatti con numeri decimali, collezioni modificate mentre si scorrono.
- Regole ruff aggiuntive: `try/except/pass` e `continue` silenziosi, datetime senza fuso
  orario, task asyncio non conservati.
- Strumento `tests` (opzionale, `[tests] enabled = true`): esegue la suite del progetto con
  pytest e coverage; test falliti e funzioni complesse mai eseguite dai test diventano risultati.

## [0.1.3] - 2026-12-21

Commit: 20027ef

### In breve

Gli strumenti mancanti si installano con un comando.

- **Strumenti**: `tcv setup` usa pip, winget o brew e chiede conferma per ognuno.
- **Strumenti**: `--dry-run` mostra i comandi senza eseguirli; per chi non ha un pacchetto c'è il collegamento.

### Aggiunto
- `tcv setup`: installa gli strumenti mancanti con pip, winget (Windows) o brew (macOS),
  chiedendo conferma per ognuno; opzioni `--yes`, `--dry-run`, `--only`. Gli strumenti
  senza pacchetto disponibile vengono indicati con il link per l'installazione manuale.

## [0.1.2] - 2026-12-21

Commit: 4cddee1

### In breve

I risultati si rivedono una volta sola: il verdetto vale finché il codice non cambia.

- **Revisione**: `review.md` elenca ogni risultato con il codice attorno, pronto da giudicare.
- **Revisione**: i falsi positivi restano soppressi col motivo, i confermati mostrano la correzione proposta.
- **Report**: indicato quanti risultati restano da rivedere.

### Aggiunto
- Revisione assistita: `tcv scan --format review` produce `review.md` con ogni risultato
  da rivedere, il suo id e il codice attorno; `tcv review apply <verdetti.json>` salva i
  verdetti (`false_positive`, `confirmed`, `uncertain`, motivo obbligatorio, gravita' e
  correzione facoltative) in `.tcv-reviews.json`.
- Le scansioni successive applicano i verdetti finche' il codice segnalato non cambia;
  report HTML, JSON e SARIF mostrano il verdetto, il riepilogo indica i risultati da rivedere.

## [0.1.1] - 2026-12-21

Commit: b750b60

### In breve

Da raccoglitore di scanner a strumento completo: più veloce, con otto strumenti nuovi e il confronto tra scansioni.

- **Motore**: strumenti eseguiti in parallelo; confronto con una scansione precedente, anche se il codice si è spostato.
- **Strumenti**: aggiunti shellcheck, hadolint, checkov, osv-scanner, pip-audit, eslint, cppcheck e golangci-lint.
- **Sicurezza**: regole incluse che seguono i dati esterni fino a shell, `eval`, SQL e file.
- **Report**: formati SARIF e Markdown, codice attorno a ogni risultato.
- **Configurazione**: soppressioni nel codice con motivo obbligatorio, soglie in `.tcv.toml`, comando `tcv init`.
- **Corretto**: clippy lasciava un `Cargo.lock` nel progetto analizzato.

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

### In breve

Prima versione: lancia più scanner, toglie il rumore guardando il progetto e dà un voto pesato sulla gravità.

- **Motore**: opengrep o semgrep, pysa, bandit, ruff, clippy, gitleaks, trivy e controlli interni.
- **Motore**: soppresse col motivo le regole per librerie non usate, gli assert nei test e gli hash non di sicurezza.
- **Report**: HTML e JSON, senza doppioni tra strumenti.

### Aggiunto
- Prima versione: orchestratore di opengrep/semgrep, pysa, bandit, ruff, clippy,
  gitleaks, trivy e controlli interni sulla supply chain.
- Filtri di contesto (regole per librerie non usate, assert nei test, hash deboli),
  deduplica tra strumenti, punteggio pesato sulla gravita', report JSON e HTML.
- CI su Linux, Windows e macOS.
