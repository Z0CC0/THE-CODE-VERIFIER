# THE CODE VERIFIER

English: [README.md](README.md)

<a href="https://slint.dev"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/slint-ui/slint/master/logo/MadeWithSlint-logo-dark.svg"><img alt="Made with Slint" src="https://raw.githubusercontent.com/slint-ui/slint/master/logo/MadeWithSlint-logo-light.svg" height="50"></picture></a>

Orchestratore di analisi statica. Lancia piu' scanner, poi **filtra il rumore usando il contesto del progetto** e produce un report con un punteggio pesato sulla gravita'.

Per comandarlo da un'AI (scansioni, risultati, verdetti, impostazioni senza aprire report): vedi [AGENTS.md](AGENTS.md), si comincia con `tcv status`. Per le domande su migliaia di risultati c'e' `tcv py`: uno script con SQL in sola lettura, e nella conversazione entra solo la risposta. Dalla 1.1.6 comandi, parametri e campi hanno nomi inglesi (`findings.list severity=high`, `settings.change fail_on=high`); quelli italiani di prima (`risultati.list gravita=high`, `settings.cambia soglia=high`) restano accettati.

Nasce da un problema concreto: un report con 7.671 segnalazioni e voto di sicurezza 3/100, in cui quasi nulla era un problema reale. Le cause:

| Problema dei report "grezzi" | Cosa fa THE CODE VERIFIER |
|---|---|
| Regole per librerie che il progetto non usa (es. SQLAlchemy su un progetto `sqlite3`) | Legge gli import del progetto e sopprime le regole fuori contesto, spiegando il motivo |
| `assert` segnalati nei file di test | Riconosce i test e li tratta come tali |
| MD5/SHA1 sempre "alti" | Abbassa a "low" con nota di verifica; sopprime se `usedforsecurity=False` |
| Lo stesso problema riportato da piu' tool | Unisce i duplicati (stessa posizione + stesso CWE) |
| Un tool che non riesce a girare produce "errori" | Un fallimento del tool e' riportato come **copertura incompleta**, mai come difetto (es. `clippy` su un crate solo-Windows aperto dal Mac) |
| Voto basato sul numero di segnalazioni | Voto pesato sulla gravita'; lo stile non tocca il punteggio di sicurezza |
| Analisi riga per riga, senza sapere da dove arrivano i dati | Segue i dati esterni tra funzioni, classi e file Python (`flow`, incluso) e JavaScript/TypeScript (`flow-js`, con Node.js) e mostra il percorso; con Opengrep anche dentro un file JavaScript/TypeScript (regole incluse), con Psalm in PHP |
| Centinaia di righe nello stesso ordine | Ordina per urgenza: gravita', poi segreti, dipendenze con correzione disponibile, problemi confermati in revisione, nuovi |
| Analizzare un progetto scaricato puo' eseguirne il codice (build script, configurazioni, test) | `--untrusted` salta gli strumenti che eseguono codice del progetto e ignora `[tests]` di `.tcv.toml` |

Nessun risultato viene nascosto: i soppressi restano nel report con la motivazione.

## Strumenti

| Nome | Ruolo | Installazione |
|---|---|---|
| `opengrep` | SAST multi-linguaggio con taint tra funzioni (`--taint-intrafile`) + regole incluse. Se manca usa `semgrep` CE, ma `tcv setup` scarica comunque opengrep | [github.com/opengrep/opengrep/releases](https://github.com/opengrep/opengrep/releases) |
| `pysa` | Taint analysis Python tra funzioni e file (sperimentale: non verificato, richiede configurazione manuale) | `pip install pyre-check` (Windows: solo WSL) |
| `bandit` | SAST Python | `pip install bandit` |
| `ruff` | Solo probabili difetti Python (non lo stile): oltre alle regole di base una cinquantina scelte famiglia per famiglia sui progetti veri (`__eq__` senza `__hash__`, rami `if`/`else` identici, `open()` senza `encoding`, `sys.exit` dimenticato in un `if`, assegnamenti a se stessi, datetime senza fuso...), ognuna con la spiegazione in italiano | `pip install ruff` |
| `mypy` | Controllo dei tipi su tutto il progetto: errori tra file diversi, valori `None` usati come numeri | `pip install mypy` |
| `pyright` | Controllo dei tipi di Microsoft, alternativa a mypy che vede altri errori (variabili forse non assegnate, chiamate con argomenti sbagliati); su un progetto grande 6 secondi con 8 thread, quanto mypy senza cache. Parte se il progetto lo configura (`pyrightconfig.json`, `[tool.pyright]`) o se lo si chiede (`--only pyright`, `[types] pyright = true`); senza configurazione del progetto i suoi avvisi scendono di un gradino, come per mypy. Con mypy acceso lo stesso errore sulla stessa riga resta uno solo e il tipo di errore pesa una volta | `tcv setup --only pyright` (npm in una cartella di TCV, senza script) |
| `vulture` | Codice irraggiungibile e funzioni mai usate | `pip install vulture` |
| `clippy` | Linter Rust, consapevole della piattaforma; in piu' i punti che mandano in crash il programma (`unwrap()`, `expect()`, `panic!`, `todo!`, `unimplemented!`), senza i casi innocui (`build.rs`, `.lock().unwrap()`, `.parse()` di una costante, `tauri::Builder`, `Regex::new` di un testo fisso) e senza il codice generato nella cartella di compilazione | [rustup.rs](https://rustup.rs) + `rustup component add clippy` |
| `eslint` | JavaScript/TypeScript: con la configurazione ESLint del progetto; se il progetto non ne ha una (o non e' fidato), con le regole di difetti di TCV (`src/tcv/rules/eslint-difetti.mjs`: chiavi doppie, `typeof` sbagliati, `NaN` confrontato, `finally` che inghiotte gli errori, codice irraggiungibile... niente stile), anche sui file TypeScript con typescript-eslint installato da TCV (piu' sei regole di typescript-eslint che trovano difetti; un'interfaccia e una classe con lo stesso nome sono una voce sola, ed e' un'informazione di stile se il costruttore copia i campi con `Object.assign(this, ...)`); con eslint-plugin-no-unsanitized, anch'esso installato da `tcv setup`, l'HTML costruito con dati non fissi in `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write` | `tcv setup --only eslint` (npm in una cartella di TCV, senza script) |
| `tsc` | TypeScript: il controllo dei tipi del compilatore con il `tsconfig.json` del progetto. Vuole le dipendenze installate (`node_modules`); se mancano non parte, oppure con `[typescript] dipendenze = "installa"` (o `TCV_TS_DIPENDENZE=installa`) TCV le installa con il gestore del lockfile senza eseguire script ne' `.pnpmfile.cjs` (mai per un progetto non fidato). Errori di moduli mancanti esclusi | `tcv setup --only tsc` (o quello del progetto, mai con `--untrusted`) |
| `jscpd` | Blocchi di codice copiati in oltre 150 linguaggi (almeno 100 token): una correzione fatta in un punto va fatta anche nell'altro. Low dalle 40 righe, info sotto. Solo nei file di codice: csv, txt, Markdown e gli altri testi e dati non contano | `tcv setup --only jscpd` |
| `squawk` | Migrazioni SQL di PostgreSQL (cartelle `migrations`, `supabase/migrations`...) che bloccano il database: indici senza `CONCURRENTLY`, vincoli e chiavi esterne senza `NOT VALID`, cambi di tipo, colonne `NOT NULL` senza valore predefinito. Niente blocco se la tabella e' creata nello stesso file; le migrazioni di SQLite e MySQL si saltano | `tcv setup --only squawk` (scaricato da GitHub con l'impronta SHA-256) |
| `lychee` | Link rotti nei file Markdown: file spostati o cancellati e ancore verso titoli che non ci sono piu'. Di default senza rete, solo i link locali; con `[links] online = true` anche gli indirizzi internet (mai con `--untrusted`) | `tcv setup --only lychee` (scaricato da GitHub con l'impronta SHA-256) |
| `actionlint` | Workflow di GitHub Actions controllati come li legge GitHub: sintassi, espressioni `${{ }}`, job e dipendenze, eventi, etichette dei runner, credenziali, e con shellcheck gli script dei `run:` (zizmor guarda la sicurezza, actionlint la correttezza) | `tcv setup --only actionlint` |
| `redos` | Interno: espressioni regolari con tempo esponenziale (una ripetizione dentro un'altra che puo' riempirla, come `(a+)+` o `(\w+\s?)*`), in Python e JavaScript/TypeScript, analizzate senza eseguirle. Medium nei file che ricevono dati dalla rete, low altrove | incluso |
| `configurazioni` | Interno: `package.json`, `tsconfig.json` (con commenti), `composer.json` e altri file di configurazione JSON che non si leggono; in `package.json` campi del tipo sbagliato e dipendenze sia normali sia di sviluppo | incluso |
| `electron` | Interno: app Electron, `nodeIntegration`, `contextIsolation`, `webSecurity`, contenuti misti, modulo remote, sandbox, `shell.openExternal` con indirizzi non controllati, certificati ignorati, preload che passano tutto `ipcRenderer` o un canale qualsiasi, `loadURL` su http remoto. Piu' grave se la finestra carica un sito esterno. Per tutta l'app: navigazione e finestre nuove senza controllo (`will-navigate`, `setWindowOpenHandler`), permessi della pagina mai filtrati, `<webview>` non controllate, pagine senza Content-Security-Policy, fuse lasciate come sono (`runAsNode`, `NODE_OPTIONS`, `--inspect`, integrita' dell'asar). Per file: `executeJavaScript` con testo composto, protocolli registrati come privilegiati o come gestore predefinito, opzioni di Chromium pericolose (`--remote-debugging-port`, `--disable-web-security`...), funzioni sperimentali, avvisi di sicurezza spenti. Aggiornamento automatico che accetta versioni piu' vecchie, che non controlla la firma o che scarica in http. Canali `ipcMain` che scrivono file o avviano programmi senza guardare quale pagina chiama: una voce per progetto, solo se le finestre possono finire su un altro sito | incluso |
| `powershell` | Interno: script PowerShell che scaricano ed eseguono codice, spengono Windows Defender, il firewall o l'UAC, aggiungono eccezioni a Defender, accettano ogni certificato (anche `-SkipCertificateCheck`), forzano protocolli TLS vecchi, hanno password in chiaro | incluso |
| `psscriptanalyzer` | PowerShell: le regole di difetti e sicurezza di Microsoft, senza quelle di stile (le variabili `$global:` restano come informazione di stile); i catch vuoti scritti sulla stessa riga del try (`try { ... } catch { }`) sono un'informazione, quelli su piu' righe una voce per file con l'elenco delle righe; scaricato dal PowerShell Gallery con l'impronta SHA-512 pubblicata | `tcv setup --only psscriptanalyzer` |
| `csharp` | Interno: C# senza compilare, deserializzazione pericolosa (BinaryFormatter, TypeNameHandling), certificati accettati comunque, SQL costruito a mano, DLL non di sistema caricate per nome (DLL hijacking, P/Invoke e LoadLibrary), `async void`, `.Result`/`.Wait()`, catch vuoti (sulla stessa riga del try un'informazione, su piu' righe una voce per file con l'elenco delle righe), MD5/SHA1 | incluso |
| `cppcheck` | C/C++ | Windows: `winget install Cppcheck.Cppcheck` - macOS: `brew install cppcheck` |
| `flawfinder` | C/C++: funzioni di libreria rischiose (`strcpy`, `sprintf`, `system`), falsi positivi probabili esclusi | `pip install flawfinder` |
| `pmd` | Java: errori probabili, concorrenza, sicurezza (senza le regole di stile) | macOS: `brew install pmd` - altrove: [pmd.github.io](https://pmd.github.io) (richiede Java) |
| `spotbugs` | Java compilato (`target/classes`, `build/classes`); con Find Security Bugs anche le vulnerabilita' | macOS: `brew install spotbugs` - altrove: [spotbugs.github.io](https://spotbugs.github.io) |
| `phpstan` | PHP: errori di tipo, chiamate a metodi e classi inesistenti | `composer global require phpstan/phpstan` |
| `psalm` | PHP: tipi e percorso dei dati esterni fino ai punti pericolosi (serve `psalm.xml`) | `composer global require vimeo/psalm` |
| `rubocop` | Ruby: solo i reparti Lint e Security | `gem install rubocop` |
| `brakeman` | Ruby on Rails: SQL injection, XSS, redirect (licenza non OSI: verificarla per l'uso commerciale) | `gem install brakeman` |
| `swiftlint` | Swift: crash probabili (`as!`, `try!`, `!`), delegate forti (cicli di riferimenti), condizioni e chiavi doppie; solo 23 regole di difetti, niente stile | `tcv setup --only swiftlint` (su Windows lo zip ufficiale: senza la toolchain di Swift TCV lo lancia con `--disable-sourcekit`, e le 23 regole non ne hanno bisogno) |
| `detekt` | Kotlin: probabili difetti, eccezioni, coroutine (le serie di stile, nomi e complessita' non partono) | `tcv setup --only detekt` (serve Java; scarica la 2.x perche' la 1.23 non ha l'impronta pubblicata) |
| `dotnet` | C#/.NET: compila con gli analizzatori di sicurezza e affidabilita' (senza lo stile); i file di compilazione vanno fuori dal progetto | [.NET SDK](https://dotnet.microsoft.com/download) 8 o successivo |
| `golangci-lint` | Go, incluso gosec | Windows: `winget install GolangCI.golangci-lint` - macOS: `brew install golangci-lint` |
| `shellcheck` | Script sh/bash; le righe che finiscono con CR (SC1017) sono una voce per file, low se in git il file ha i fine riga LF e i CR li ha messi git estraendolo (`core.autocrlf`) | Windows: `winget install koalaman.shellcheck` - macOS: `brew install shellcheck` |
| `gitleaks` | Segreti nella storia Git (in un repository legge i commit: i file mai salvati in un commit li guarda `secrets`), nei file di una cartella senza Git e, con `--staged` e nell'hook, in cio' che e' nell'area di stage (il segreto non viene mai copiato nel report). Per quelli nella storia dice quanto sono esposti: in quali rami sono, se il commit e' gia' sul remoto, se il segreto e' ancora nel file, la prima e l'ultima data; con `[gitleaks] online = true` e `gh` autenticato chiede a GitHub se il repository e' pubblico (solo il nome owner/repo). Gravita' e consiglio cambiano di conseguenza: solo in locale (medium, high se e' ancora nel codice) «riscrivi la storia prima del push»; gia' sul remoto (high) «revoca la chiave»; pubblico (critical) «revoca la chiave subito» | Windows: `winget install Gitleaks.Gitleaks` - macOS: `brew install gitleaks` |
| `trufflehog` | **Solo su richiesta** (`--verifica-segreti` o `[trufflehog] enabled = true`): [trufflehog](https://github.com/trufflesecurity/trufflehog) cerca i segreti nei file e nella storia Git e **chiede al servizio** (GitHub, AWS, Slack, Stripe...) se funzionano ancora. Restano solo quelli che funzionano: critici, «va revocato subito», con la guida per revocarli; il valore non entra mai nel report. Manda i segreti trovati ai servizi a cui appartengono: per questo e' spento di default e mai con `--untrusted` | `tcv setup --only trufflehog` |
| `trivy` | Vulnerabilita' note nelle dipendenze; anche l'infrastruttura quando checkov non e' installato | macOS: `brew install trivy` - Windows: `winget install AquaSecurity.Trivy` |
| `trivy-immagini` | **Solo su richiesta** (`--immagini mia-app:latest` o `[trivy] immagini = [...]`): `trivy image` sulle immagini Docker gia' costruite, per le vulnerabilita' dei pacchetti dentro l'immagine (sistema operativo e librerie). Serve Docker: se manca o non e' avviato lo dice e la scansione va avanti | come `trivy`, piu' Docker |
| `osv-scanner` | Vulnerabilita' note (database OSV) | Windows: `winget install Google.OSVScanner` - macOS: `brew install osv-scanner` |
| `pip-audit` | Vulnerabilita' note nei pacchetti Python | `pip install pip-audit` |
| `checkov` | Infrastruttura come codice (Terraform, Kubernetes, Docker, CI) | `pip install checkov` |
| `hadolint` | Dockerfile | Windows: `winget install hadolint.hadolint` - macOS: `brew install hadolint` |
| `secrets` | Interno: password, chiavi e token scritti nei file, senza la storia Git. Il segreto non viene mai copiato nel report; nei file ignorati da Git la gravita' scende a "info" | incluso |
| `flow` | Interno: segue i dati esterni tra funzioni, classi e file Python fino alle operazioni pericolose, comprese le pagine HTML costruite con i dati (`HTMLResponse`, `Markup`, `mark_safe`, risposte di Flask e Django) | incluso |
| `flow-js` | JavaScript/TypeScript: segue i dati esterni tra funzioni, callback e file (CommonJS ed ESM, alias di `tsconfig.json`) fino alle operazioni pericolose, con Express, Koa, Fastify, Next.js, Electron e i plugin di Vencord (vedi sotto); anche la prototype pollution (`obj[a][b] = valore` con chiavi che arrivano da fuori). Legge i file con @babel/parser, l'analisi e' di TCV | `tcv setup --only flow-js` (npm in una cartella di TCV, senza script; serve Node.js) |
| `guida` | Interno: il programma rispetta il sistema dei comandi? Riconosce la versione: **v8, THE COMMAND** (nomi fissi e messaggi in inglese: `status`, `events`, `unknown command; see "commands"`) o **v7**, la GUIDA in italiano. Controlla `AGENTS.md`, i lanciatori `<nome>.cmd`/`<nome>.sh`, `.gitattributes`, e poi lancia il comando da terminale su dati provvisori: `commands`, `describe`, `status`, `events`, `inspect`, i messaggi d'errore e `--json`. Con `conformance.json` nel progetto e la variabile `TCV_COMMAND_CHECK` (il percorso di `conformance/check.py` di THE COMMAND) usa il controllo ufficiale. Riconosce i programmi con un motore sempre acceso (2.20). Esegue il programma, quindi non con `--untrusted` | incluso |
| `supabase` | Interno: tabelle senza RLS, policy sempre vere (anche cambiate con `ALTER POLICY`) o che guardano solo il login, funzioni SECURITY DEFINER, viste, bucket pubblici, chiavi service_role nel codice del browser e nella configurazione di Next e Vite (vedi sotto) | incluso |
| `tauri` | Interno: app [Tauri](https://tauri.app) 1 e 2: permessi troppo larghi (`allowlist` con `all`, file della home, comandi di shell con argomenti liberi, `http` verso qualsiasi sito), pagine remote che chiamano i comandi dell'app, CSP assente, `withGlobalTauri`, devtools nella versione distribuita; nel codice Rust, gli argomenti dei `#[tauri::command]` che arrivano a un programma (`Command::new`) o a un file senza controlli (vedi sotto) | incluso |
| `discord` | Interno: plugin di client mod di Discord (Vencord, Equicord, BetterDiscord, Replugged): il token dell'utente mandato fuori da Discord, ricerca del token nei file del client, servizi di raccolta dati, codice scaricato ed eseguito (vedi sotto) | incluso |
| `web` | Interno: CORS aperto (soprattutto con le credenziali), cookie e sessioni non protetti, JWT senza verifica o con `none`, redirect aperti in JavaScript, route che modificano dati senza il controllo dell'utente che le altre usano, numeri decimali della richiesta che accettano `nan` e `inf`, password e hash restituiti nelle risposte, permessi che in caso di errore dicono si', ambiente mostrato, accessi senza limite di tentativi (Express, Flask, FastAPI, Django; vedi sotto) | incluso |
| `crittografia` | Interno: chiavi e IV scritti nel codice, ECB, password con hash veloci o senza sale, `random`/`Math.random` per token e segreti, firme e token confrontati con `==` invece che in tempo costante (Python, JavaScript, TypeScript); in JavaScript anche cifrari superati (DES, 3DES, RC4), chiavi RSA sotto i 2048 bit, decifratura GCM che accetta tag corti, controllo dei certificati spento (`rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`) e protocolli TLS vecchi. Segreti e password con un valore di riserva nel codice (`process.env.JWT_SECRET \|\| "..."`), codici di recupero, d'invito e di sessione fatti con l'orario, un contatore o numeri prevedibili | incluso |
| `log` | Interno: password, token, chiavi e numeri di carta scritti nei log (logging, logger, console, winston, pino), intestazioni intere delle richieste nei log; solo valori passati cosi' come sono, i file di prova si saltano (Python, JavaScript, TypeScript) | incluso |
| `supplychain` | Interno: versioni non fissate, lockfile mancanti (npm, Cargo, Composer, Bundler, Go, Pipfile, Poetry), lockfile ritoccati (pacchetti da fuori del registro, impronte di integrita' mancanti), indici Python non ufficiali (`--extra-index-url`), gestori di pacchetti senza tempo d'attesa per le versioni nuove, azioni CI e immagini Docker o compose non bloccate | incluso |
| `workflow` | Interno: workflow di GitHub Actions con passi che scaricano ed eseguono uno script (`curl ... \| bash`, `iwr ... \| iex`), segreti nell'`env` di tutto il workflow | incluso |
| `compose` | Interno: file Docker Compose con contenitori privilegiati, socket di Docker montato, rete o processi dell'host, capacita' del kernel pericolose, seccomp o AppArmor spenti, porte dei database aperte su tutte le interfacce, password in chiaro in `environment` | incluso |
| `agenti` | Interno: impostazioni di Claude Code, hook, server MCP, file di istruzioni per l'AI e impostazioni di VS Code nel repository: permessi che saltano le conferme o approvano tutto, indirizzo dell'API cambiato, hook e server MCP che scaricano ed eseguono codice, server MCP senza versione fissa o su http, chiavi in chiaro, istruzioni nascoste rivolte all'agente, interpreti e task di VS Code presi dal repository o avviati all'apertura | incluso |
| `testo` | Interno: in ogni file di testo, caratteri che invertono la direzione del testo (Trojan Source), caratteri invisibili, caratteri tag e selettori di variante (testo nascosto per l'AI), conflitti di git rimasti (`<<<<<<<`) | incluso |
| `complexity` | Interno: complessita' ciclomatica delle funzioni Python | incluso |
| `semplifica` | Interno: codice che si puo' riscrivere molto piu' corto, con il prima, il dopo, le righe risparmiate e cosa controllare: Python, JavaScript/TypeScript, PowerShell e, dai suggerimenti di clippy, Rust; anche le funzioni scritte due volte nel progetto. Non sono errori e non cambiano il voto (vedi «Codice da semplificare») | incluso (JavaScript/TypeScript: Node.js e `tcv setup --only flow-js`; Rust: clippy) |
| `copertura` | Interno: file Python con funzioni complesse (da 10 in su) che nessun collaudo esegue, dai report di copertura gia' nel progetto (`coverage.xml`, `lcov.info`, `coverage.json`); senza report, quelle in file che nessun collaudo nomina. Esclusi i `main` degli script. Informativo (low se la funzione mai eseguita e' molto complessa); con `[tests] enabled = true` lo fa lo strumento `tests` | incluso |
| `todo` | Interno: commenti `TODO`, `FIXME`, `XXX` e `HACK` piu' vecchi di `[todo] days` (180 giorni), con la data presa da `git blame`; le righe non committate sono nuove. Informativo | incluso (serve git) |
| `dependencies` | Interno: licenze copyleft o non commerciali, nomi simili a pacchetti famosi (typosquatting), pacchetti abbandonati o ritirati (online, opzionale) | incluso |
| `logic` | Interno: errori di logica Python (risultati scartati, `==` tra decimali, liste modificate mentre si scorrono) | incluso |
| `mql` | Interno: Expert Advisor di MetaTrader 4 e 5 (`.mq4`, `.mq5`, `.mqh`), che nessuno strumento pubblico analizza: ordini il cui esito non si guarda (`OrderSend`, `OrderClose`, `trade.Buy`, `PositionClose`, `PositionModify`...), posizioni aperte con stop loss 0, ordini senza magic number, `Sleep()` dentro `OnTick`, `==` tra prezzi, `#import` di DLL (le modifiche, `OrderModify` e `PositionModify`, low: se rifiutate l'ordine resta com'era); e per tutto l'EA: nessun controllo del margine, del livello minimo degli stop o del trading permesso, slittamento oltre 100 punti, ordini dentro un `while` senza uscita. Legge anche i file UTF-16 di MetaEditor; commenti e testi tra virgolette non contano | incluso |
| `server-aperti` | Interno: server che ascoltano su tutta la rete (`0.0.0.0`, `::`, `listen(porta)` di Node senza indirizzo, `--host 0.0.0.0` negli script): medium senza token o password nel file, low con un controllo d'accesso o in un progetto con container. Server e WebSocket su 127.0.0.1 che scrivono file o avviano programmi senza controllare `Origin`, `Host` o un token: ci arriva anche una pagina web aperta nel browser (medium) | incluso |
| `rust` | Interno: progetti Rust: crate presi da un repository git invece che da crates.io, crate in piu' versioni nello stesso Cargo.lock, i blocchi `unsafe` contati per file (i punti da rileggere per primi), il controllo dei certificati spento (`danger_accept_invalid_certs`, verificatori di rustls che accettano tutto) | incluso |
| `trading` | Interno: bot di trading in Python (MetaTrader5, ccxt, Alpaca, Binance, IB, OANDA): ordini il cui esito non si guarda, `order_send` senza controllo di `retcode`, credenziali del broker scritte nel codice | incluso |
| `binari` | Interno: i programmi compilati nel progetto (`.exe`, `.dll`, `.so`, `.node`, `.dylib`... e i file senza estensione riconosciuti dai primi byte, come i programmi di macOS e Linux), letti dalle intestazioni senza eseguirli e senza dipendenze, per Windows (PE), Linux (ELF) e macOS (Mach-O a 32 e 64 bit e universali): protezioni spente (ASLR, DEP/NX; CFG, PIE, RELRO, stack eseguibile; CFG non negli assembly .NET con solo codice intermedio, dove non si applica), programmi senza firma digitale (su macOS anche la firma ad-hoc, che non dice chi l'ha fatto), librerie cercate in cartelle dove chiunque scrive (`LC_RPATH` e `LC_LOAD_DYLIB` in `/tmp` o relativi), funzioni di sistema che insieme permettono di scrivere in altri processi, leggere i tasti di tutto il sistema o scaricare ed eseguire programmi, file compressi o offuscati (UPX, Themida, VMProtect), token e chiavi dentro il file, programmi salvati in git invece che costruiti nella CI | incluso |
| `archivi` | Interno: gli archivi nel repository (`.zip`, `.jar`, `.war`, `.tar.gz`, `.tgz`, `.whl`..., e quelli dentro, fino a due livelli) aperti in memoria, mai estratti, con limiti di dimensione e di numero di file: nomi che estratti finirebbero fuori dalla cartella (`../`, percorsi assoluti, collegamenti che escono: *zip slip*), programmi compilati dentro, segreti nei file di testo dentro (le regole di `secrets`, il valore mai nel report), file come `.env` o chiavi private. Per le app mobili: nel **`.apk`** legge il manifest binario di Android (app di debug, backup dei dati permesso, traffico in chiaro, componenti esportati senza permesso) e le librerie native; nell'**`.ipa`** legge `Info.plist` (App Transport Security spenta o con eccezioni) e i programmi Mach-O dentro | incluso |
| `capa` | Programmi compilati: [capa](https://github.com/mandiant/capa) di Mandiant legge il codice macchina (PE, ELF, .NET) e riconosce cosa sa fare: iniezione in altri processi, codice caricato in memoria, registrazione dei tasti, avvio automatico, anti-analisi, cancellazione dei backup. Una voce per tipo e per file, con le regole che la provano e le tecniche ATT&CK. E' lento sui file grandi: oltre `[capa] max_mb` (10 MB) il file si salta e lo si dice | `tcv setup --only capa` |
| `kube-linter` | Manifest Kubernetes e chart Helm ([kube-linter](https://github.com/stackrox/kube-linter)): container privilegiati o con i privilegi che possono crescere, rete e processi dell'host condivisi, file system scrivibile, utente root, immagini `latest`, risorse senza limiti. Parte solo se il progetto ha manifest Kubernetes o chart Helm | `tcv setup --only kube-linter` |
| `zizmor` | Workflow di GitHub Actions ([zizmor](https://docs.zizmor.sh)): testi scelti da altri dentro i comandi (`${{ github.event.issue.title }}` in un `run:`), trigger pericolosi (`pull_request_target`, `workflow_run`), permessi piu' larghi del necessario, il token lasciato nella cartella da `actions/checkout`, cache avvelenabili. Con `GH_TOKEN` anche i controlli online (azioni con vulnerabilita' note, commit estranei al repository dell'azione) | `tcv setup --only zizmor` |
| `tests` | Esegue i test del progetto con la copertura (opzionale) | `pip install pytest coverage` nel progetto |
| `mutazioni` | Mutation testing, solo su richiesta (`--only mutazioni` o `[mutation] enabled = true`): cambia il codice a piccoli passi e guarda se i collaudi se ne accorgono; le mutazioni sopravvissute sono righe che potrebbero essere sbagliate senza che nessun collaudo fallisca. mutmut per Python, Stryker per JavaScript/TypeScript, su una copia del progetto. Lento (`[mutation] timeout`, un'ora) | `pip install mutmut` nel progetto, o `npm i -D @stryker-mutator/core` |

Gli strumenti che eseguono codice del progetto (clippy, phpstan, psalm, rubocop, dotnet, tests, mutazioni) sono segnati in `tcv tools` e saltati con `--untrusted`; eslint con `--untrusted` ignora la configurazione del progetto (che e' codice) e usa le regole di difetti di TCV, mai l'ESLint di `node_modules` del progetto. Un pacchetto Python puo' aggiungere strumenti propri con l'entry point `tcv.tools` (plugin: installare solo quelli fidati).

`tcv tools` mostra cosa e' installato e come installare il resto. `tcv setup` li installa da solo (vedi sotto). Gli strumenti non pertinenti al progetto (es. cppcheck senza file C) vengono saltati. Le stesse vulnerabilita' trovate da trivy, osv-scanner e pip-audit vengono unite in una sola voce (stesso pacchetto + stesso CVE/GHSA).

### Percorso dei dati (`flow`)

Non richiede programmi esterni. Un dato entra in un file, passa per funzioni e classi di altri file e finisce in un comando: ogni riga da sola sembra innocua, il percorso intero no. Il report lo mostra passo per passo.

La gravita' dipende da chi controlla il dato:

| Dove finisce | Richieste web, messaggi in chat | Risposte di rete | Utente, argomenti, ambiente |
|---|---|---|---|
| Comando di sistema, `eval`, pickle o YAML non sicuro, testo di un modello (Jinja, Mako, Django, Tornado, Bottle) | critica | alta | media |
| Testo di una query SQL | alta | alta | media |
| Percorso di un file | alta | media | non segnalato |
| Indirizzo da contattare | media | - | - |
| Destinazione di un redirect (`redirect`, `HttpResponseRedirect`, `RedirectResponse`) | media | - | - |
| Pagina HTML (`HTMLResponse`, `Markup`, `mark_safe`, `HttpResponse` e `make_response` senza un tipo diverso, testo HTML restituito da una route di Flask) | media | - | - |
| Espressione regolare (`re.compile(q)`, `re.search(q, testo)`) | media | - | - |

Una richiesta web verso un server che ascolta **solo su questo computer** pesa un livello in meno, con una nota che dice dove si avvia: tutti gli avvii che servono quel file devono ascoltare su `127.0.0.1`, `localhost` o `::1`. TCV legge `uvicorn.run` e `uvicorn.Config` (senza `host` e' 127.0.0.1), `app.run` di Flask, Quart e Sanic, le righe di comando `uvicorn modulo:app`, `gunicorn` e `hypercorn` (in script, `Dockerfile`, `Procfile`, `launch.json`, liste di argomenti in Python), e `[contesto] esposto = "locale"` di `.tcv.toml`. Se un avvio ascolta su `0.0.0.0`, se l'host non si legge (una variabile) o se l'avvio non si trova, la gravita' resta quella della tabella; `esposto = "internet"` la lascia sempre. Gli avvii nei collaudi non contano.

Riconosce i controlli gia' presenti: conversioni a numero, `shlex.quote`, `os.path.basename`, parametri `?`, confronto con un elenco di valori ammessi, `isalnum`, `fullmatch`, `is_relative_to`, `os.path.commonpath([base, p]) == base`; per i redirect `startswith("/")` insieme al rifiuto di `//` (da solo non basta: `//altro-sito` comincia con `/`), un prefisso che fissa la pagina (`startswith("/ordini/")`), `url_for`, `reverse` e le funzioni come `url_has_allowed_host_and_scheme` o `is_safe_url`.

Riconosce anche la pulizia carattere per carattere (`c if c.isalnum() or c in "_-" else "_"`, `re.sub(r"[^\w-]", "_", nome)`) e guarda quali simboli restano: un nome con `-` e' innocuo come file, non dentro una query SQL, dove `--` apre un commento. Se restano `/`, `\` o `:` il percorso continua a essere segnalato.

Un controllo che c'e' ma non basta non ferma il percorso: il risultato dice qual e', a quale riga, perche' non basta e come si scrive quello giusto. Per esempio `replace("../", "")` (con `....//` torna `../`), `startswith(BASE)` senza la barra finale, `"esempio.it" in indirizzo`, un'espressione regolare senza `^` e `$`, l'elenco dei caratteri vietati prima di un comando.

Il percorso si legge anche a parole, senza AI: e' la prima nota del risultato (e `tcv.percorsi.spiega(trace, regola)` da Python), per esempio «L'input arriva da una richiesta web (request.args) in src/app.py alla riga 10, passa a carica() alla riga 12 e finisce nel testo di una query SQL in src/db.py alla riga 41.» Funziona anche con i percorsi di Opengrep.

Riconosce i framework che tengono i dati fuori dal testo SQL o ne controllano la forma:

| Framework | Non segnalato | Segnalato |
|---|---|---|
| Django | l'ORM (`Model.objects.filter/get/...`, `get_object_or_404`), `raw(sql, [parametri])`, `extra(where=[...], params=[...])` | il testo di `raw()`, di `extra()` (`select`, `where`, `tables`, `order_by`) e di `RawSQL` composto con i dati |
| SQLAlchemy | `select()`/`insert()`/`update()`/`delete()` e l'ORM (`session.query(Model)`), `text("... :nome")` con i parametri a parte o con `.bindparams()` | `text()` e `literal_column()` composti con i dati (f-string, `+`, `%`) |
| Pydantic | i campi `int`, `float`, `bool`, `UUID`, date, `Literal`, `Enum`, `conint`, `constr(pattern=...)`, `Annotated[str, Field(pattern=...)]`, anche nei modelli annidati e dopo `Model.model_validate(dati)`; i campi controllati da un `@field_validator` che rifiuta il resto | i campi `str` liberi, `Optional[str]`, `EmailStr` (la parte prima della @ accetta `/ ' \| $`), `model_construct()` che non controlla nulla |
| FastAPI | i parametri con un tipo come sopra, `Query(pattern=...)`, `Depends(...)` (li riempie il programma) | `Query()`, `Body()`, `Header()`, `Form()` con testo libero: sono dati della richiesta |

Per un'espressione regolare conta cio' che lascia passare quando copre tutto il testo (`^[a-z0-9_-]+$`): `.`, `\S`, `[^...]` o un'alternativa fuori dalle parentesi la rendono inutile come controllo.

Limiti: solo Python (per JavaScript/TypeScript c'e' `flow-js`, sotto); non segue le chiamate decise durante l'esecuzione (`getattr`, callback) ne' gli elementi modificati attraverso un secondo nome. Un risultato e' un percorso possibile, da confermare in revisione.

### Percorso dei dati in JavaScript/TypeScript (`flow-js`)

Lo stesso lavoro di `flow` per JavaScript e TypeScript: ogni funzione ha un riassunto (cosa restituisce, dove finiscono i suoi parametri, cosa controlla) ricalcolato finche' non cambia piu', e il percorso attraversa funzioni, callback, classi e file (`require`, `import`, `export`, alias di `tsconfig.json`, `.js` che indica un `.ts`). Il report mostra il percorso nello stesso formato di `flow`.

Da dove entrano i dati:

- richieste web: Express, Koa, Fastify, `http.createServer`, WebSocket, le route di Next.js (`app/**/route.ts`, `pages/api`, `getServerSideProps`);
- Electron: i messaggi della finestra (`ipcMain.handle`, `ipcMain.on`, `webContents` `ipc-message`, le funzioni esposte dal preload con `contextBridge`, le funzioni esportate con un parametro `IpcMainInvokeEvent`), gli indirizzi di `will-navigate` e `setWindowOpenHandler`;
- la pagina: `location`, `document.URL`, `window.name`, i messaggi `postMessage`, il router;
- risposte di rete (`fetch`, axios, `http.get`) e, come dati locali, `process.argv` e `process.env`;
- plugin di Vencord: i messaggi e gli utenti che arrivano da Discord (eventi di `FluxDispatcher`, `flux` e `render*` di `definePlugin`, `addMessageAccessory`, `addMessagePopoverButton`, menu dei messaggi): chi scrive su Discord li controlla, quindi contano come alta verso file, HTML e SQL e critica verso comandi e codice.

La gravita' dipende da chi controlla il dato:

| Dove finisce | Richieste web | Pagina, messaggi tra finestre | Finestra di Electron (IPC) | Risposte di rete | Argomenti, ambiente |
|---|---|---|---|---|---|
| Comando di sistema (`exec`, `spawn` con la shell), codice (`eval`, `new Function`, `vm`), testo di un modello (EJS, Handlebars, Pug, Nunjucks), oggetti ricostruiti (`node-serialize`) | critica | alta | alta | alta | media |
| `require`/`import` di un nome che arriva da fuori | critica | alta | alta | alta | - |
| Testo di una query SQL (`query()`, `$queryRawUnsafe` di Prisma) | alta | alta | alta | alta | media |
| Filtro di MongoDB che puo' essere un oggetto (`{"$ne": null}`) | alta | - | - | - | - |
| Percorso di un file (`fs`, `path.join`, `res.sendFile`) | alta | media | media | media | - |
| HTML della pagina (`innerHTML`, `dangerouslySetInnerHTML`, `res.send` di HTML) | alta | alta | - | media | - |
| Programma esterno (`shell.openExternal`, `loadURL`, `open`) | alta | alta | alta | media | - |
| Redirect | media | media | - | - | - |
| Prototype pollution (`obj[a][b] = valore`, chiavi da fuori, senza un controllo di `__proto__`) | alta | media | media | media | - |
| Indirizzo contattato dal server | media | - | - | - | - |
| Espressione regolare (`new RegExp(q)`) | media | - | - | - | - |

Non vengono segnalati: `execFile` e `spawn` senza shell, le query con i parametri a parte (`?`, `$1`) e `$queryRaw`/`$executeRaw` di Prisma scritti come template, le conversioni a numero, `path.basename`, i confronti con valori fissi o con elenchi (`includes`, `has`, `switch`), le espressioni regolari che coprono tutto il testo, `startsWith` con un prefisso fisso, i controlli di `new URL(x).protocol`/`hostname`, i dialoghi di Electron (`showOpenDialog`), e le funzioni del progetto che restituiscono `true` solo per i valori buoni (`if (!isSafePath(p)) return`). Un controllo che c'e' ma non basta viene detto nel risultato, come in `flow`. I tipi di TypeScript, `as` e `!` non controllano niente durante l'esecuzione: il percorso li attraversa.

Si installa come eslint: `tcv setup --only flow-js` mette @babel/parser (versione fissata, senza eseguire script) in una cartella di TCV. Senza Node.js o senza il lettore lo strumento viene saltato con il motivo.

Prove sui progetti veri (TCV 0.8.x, flow-js, lettura + analisi): THE-CORD 613 file in 4 s, 7 risultati (6 in `rivela/native.ts`, una sola causa: la cartella scelta dalla pagina non e' limitata; 1 nell'aggiornamento, nome del file preso dalla release di GitHub); un altro progetto (Windows) 274 file in 8 s, nessun risultato, e su una copia con 4 gestori IPC pericolosi aggiunti li trova tutti; le vecchie `ui/` e `desktop/` di un progetto grande 37 file in 2 s, nessun risultato.

Limiti: non segue i gestori registrati con nomi calcolati (`require(variabile)` in una tabella, come `electron/ipc/*.cjs` di un altro progetto), le proprieta' calcolate e il codice generato; legge al massimo 4000 file, salta i file minimizzati e quelli oltre 512 KB, e si ferma dopo 4 minuti con i risultati parziali (scritto nel report). Un risultato e' un percorso possibile, da confermare in revisione.

### Supabase (`supabase`)

Parte solo se il progetto usa Supabase (cartella `supabase/` o la libreria tra le dipendenze). Le regole lavorano sui file, senza rete e senza chiavi:

| Regola | Cosa trova | Dove |
|---|---|---|
| SB-DB-001 | tabella dello schema `public` senza RLS (o con RLS disattivata dopo) | migrazioni SQL, in ordine |
| SB-DB-003 | policy sempre vera (`using (true)`, anche messa con `ALTER POLICY`) per anon o per ogni utente registrato; policy di scrittura che guarda solo il login (`auth.role() = 'authenticated'`, `auth.uid() is not null`) | |
| SB-DB-004 | policy che si fida di `user_metadata`, modificabile dall'utente | |
| SB-DB-005, 006 | funzione SECURITY DEFINER chiamabile dalle API o senza `search_path` fisso | |
| SB-DB-007, 010 | vista che scavalca RLS (manca `security_invoker`) o che espone `auth.users` | |
| SB-STO-001, 003, 004 | bucket pubblico; policy di storage che permette di scrivere senza login o vale per tutti i bucket | |
| SB-AUTH-004, 005, 006, SB-EDGE-001 | indirizzi di ritorno con `*`, token troppo lunghi, rotazione disattivata, Edge Function senza JWT | `supabase/config.toml` |
| SB-KEY-001, 002, 003 | chiave service_role o segreta: **critica** nel codice che arriva al browser; variabile `NEXT_PUBLIC_..._SERVICE_ROLE` | tutto il codice |
| SB-KEY-004 | `SUPABASE_SERVICE_ROLE_KEY` (o un altro nome della chiave service_role) e `auth.admin` usati nel codice del browser: file con `"use client"`, o un'app solo-browser (Vite, React, Vue senza Next, Nuxt, SvelteKit...) fuori dalle cartelle del server | codice JavaScript e TypeScript |
| SB-KEY-005 | la chiave service_role messa nel bundle da `next.config` (`env`) o `vite.config` (`define`, `envPrefix` con `SUPABASE_` o vuoto) | configurazione del bundler |

Il risultato descrive cio' che il progetto *scrive*: le modifiche fatte dalla dashboard di Supabase non sono nei file.

### Tauri (`tauri`)

Legge `tauri.conf.json` (anche JSON5 e `Tauri.toml`), le capability di Tauri 2 (`capabilities/*.json`, non quelle generate in `gen/`) e il `Cargo.toml` accanto. Cerca cio' che da' alla pagina piu' poteri del necessario: una pagina con un difetto (uno script iniettato, una libreria compromessa) puo' fare tutto cio' che i permessi concedono.

| Regola | Cosa trova |
|---|---|
| `tauri-allowlist-tutto` | Tauri 1, `allowlist` con `"all": true` |
| `tauri-fs-scope`, `tauri-asset-scope` | file raggiungibili ovunque (`**`, `$HOME/**`, `fs:allow-home-*`): **alta** se la pagina puo' anche scrivere |
| `tauri-shell`, `tauri-shell-open` | comandi di shell con argomenti liberi (**alta** se e' un interprete: `sh`, `cmd`, `powershell`, `python`...), `shell.open` che apre qualsiasi cosa |
| `tauri-http-scope` | richieste `http` verso qualsiasi sito |
| `tauri-remoto` | pagine remote che chiamano i comandi dell'app (`dangerousRemoteDomainIpcAccess`, `remote.urls` nelle capability) |
| `tauri-csp`, `tauri-csp-modifica` | CSP assente o `null`, `dangerousDisableAssetCspModification`; se le finestre caricano solo siti esterni la CSP mancante e' solo una nota |
| `tauri-global-tauri`, `tauri-devtools` | `withGlobalTauri` (le API in `window.__TAURI__` per ogni script) e la feature `devtools` attiva nella versione distribuita |
| `tauri-comando-processo`, `tauri-comando-file` | un argomento di testo di un `#[tauri::command]` (lo sceglie la pagina) arriva a `Command::new` o ai suoi argomenti (**alta** per il programma da lanciare) o a un percorso di `std::fs` senza confronto con valori fissi, `canonicalize` + `starts_with` o rifiuto di `..` |

### Plugin di Discord (`discord`)

Parte con i client mod (Vencord, Equicord, BetterDiscord, Replugged e i progetti derivati: cartelle `userplugins`, file `*.plugin.js`, `definePlugin` con gli import di Vencord). Non segnala ogni `fetch`: un plugin che parla con un altro servizio e' normale. Segnala cio' che un plugin onesto non fa:

| Regola | Cosa trova | Gravita' |
|---|---|---|
| `discord-token-fuori` | il token dell'utente (`getToken()`, `localStorage.token`) o i cookie mandati a un server che non e' di Discord, o a una destinazione che non si vede, o passati al codice nativo | **critica** se il server e' scritto, alta altrimenti |
| `discord-cerca-token` | ricerca del token nei file del client (`Local Storage\leveldb`, la forma dei token): e' cio' che fanno i programmi che rubano gli account | alta |
| `discord-token` | il plugin legge il token: bassa, alta se lo stesso file contatta server esterni | |
| `discord-raccolta` | indirizzi di servizi usati per raccogliere dati rubati (webhook di Discord, webhook.site, requestbin, bot di Telegram...) | media |
| `discord-codice-remoto`, `discord-script-remoto` | codice scaricato ed eseguito (`eval`, `new Function`, `import("https://...")`, `.then(eval)`), `<script>` caricati da siti esterni | alta, media |

### Sicurezza web (`web`)

Python (Flask, FastAPI/Starlette, Django) e JavaScript/TypeScript (Express, Koa, Next):

- **CORS**: qualsiasi origine insieme alle credenziali (**alta**: Flask-CORS, Starlette e django-cors-headers rimandano l'origine di chi chiama; `origin: true` in `cors()`); CORS aperto senza credenziali e' una nota bassa
- **Cookie e sessioni**: cookie di sessione o di accesso senza `HttpOnly` o `Secure`, `SESSION_COOKIE_HTTPONLY = False`, `SameSite=None`, sessioni con pickle, segreto di `express-session` scritto nel codice; Django in produzione (`DEBUG = False`) senza `SESSION_COOKIE_SECURE`
- **JWT**: firma non verificata (`verify_signature: False`, `jwt.decode` di jsonwebtoken senza mai `verify`), algoritmo `none`, `jwt.decode` senza `algorithms`, chiave scritta nel codice, `ignoreExpiration`
- **Redirect aperti** in JavaScript (`res.redirect(req.query.next)`, `location.href` dalla barra degli indirizzi); per Python li segue `flow`
- **Numeri decimali** (`numero-nan`): parametri `float` delle route FastAPI, `float()` sui dati della richiesta e modelli Pydantic ricevuti con campi decimali, senza rifiutare `nan` e `inf` (`allow_inf_nan=False`, `math.isfinite`)
- **Segreti nelle risposte** (`risposta-segreto`): una route FastAPI che restituisce un modello con un campo password, hash o chiave privata (anche ereditato o annidato; non con `Field(exclude=True)` o `SecretStr`), un `ModelSerializer` di Django REST Framework con `fields = "__all__"` sul modello degli utenti
- **Route senza controllo**: una route che modifica dati (POST, PUT, PATCH, DELETE) senza il controllo dell'utente che altre route della stessa app usano (`Depends(get_current_user)`, `@login_required`, un middleware come `requireAuth`, `if (!req.user)`). Le route di login, registrazione e webhook non contano. Un controllo che vale per tutta l'app (middleware che risponde 401/403, `before_request`, router montato dietro un controllo) protegge anche i router inclusi. Se un'app non controlla mai chi chiama, una sola nota informativa per tutto il progetto: va bene per un server che ascolta solo su 127.0.0.1
- **Permessi**: un controllo che, se si rompe, risponde si' (`permesso-in-errore`, media); un elenco di ammessi che da vuoto fa passare tutti (`elenco-vuoto`, bassa)
- **Pagine di servizio**: una route che restituisce tutto l'ambiente o tutta la configurazione (`mostra-ambiente`, alta se non controlla chi chiama), route di debug accese anche in produzione (`rotta-debug`), schema GraphQL leggibile da tutti con un valore fisso (`graphql-aperto`)
- **Accesso**: nessun limite di tentativi in tutto il progetto (`login-senza-limite`, una voce sola), risposte diverse se l'utente non esiste o se la password e' sbagliata (`login-rivela-utente`), sessione di Express non rinnovata dopo l'accesso (`sessione-non-rinnovata`): basse
- **Elenchi senza massimo** (`limite-senza-massimo`, bassa): quante righe leggere lo decide la richiesta

Queste voci non escono per il codice che gira solo in sviluppo; se il server ascolta solo su 127.0.0.1 le route di debug e gli elenchi senza massimo diventano note.

Nei test la gravita' scende come per gli altri strumenti.

### Regole incluse

`src/tcv/rules/python-taint.yml` segue i dati che arrivano da fuori (input, argomenti, variabili d'ambiente, risposte di rete, socket) fino a:

- comandi di shell (CWE-78)
- `eval`/`exec`, `pickle`, `yaml.load` non sicuro (CWE-94, CWE-502)
- testo di una query SQL (CWE-89); i parametri `?`/`%s` non vengono segnalati, e con SQLAlchemy nemmeno `select()`/`insert()`/... e `bindparams()`; `text()`, `literal_column()` e `Model.objects.raw()` composti con i dati si'
- percorsi di file (CWE-22)

Piu' due controlli semplici: richieste di rete senza `timeout` e verifica TLS disattivata. `int()`, `float()`, `shlex.quote()` sono considerati sanificanti. Con Opengrep il percorso viene seguito anche attraverso le funzioni dello stesso file.

`src/tcv/rules/javascript-taint.yml` fa lo stesso per JavaScript e TypeScript. Le sorgenti sono le richieste HTTP (`req.query`, `req.body`, `req.params`, header e cookie in Express, Koa e simili), la barra degli indirizzi del browser (`location.search`, `location.hash`, `document.URL`), la riga di comando e l'ambiente. Il percorso arriva fino a:

- comandi di shell con `child_process` (CWE-78); `execFile` e `spawn` con una lista di argomenti non vengono segnalati
- `eval`, `new Function`, `vm` e `setTimeout` con una stringa (CWE-94)
- testo di una query SQL (CWE-89); i parametri (`?`, `$1`) non vengono segnalati
- percorsi di file in `fs` e `res.sendFile` (CWE-22)
- HTML della pagina: `innerHTML`, `document.write`, `insertAdjacentHTML` (CWE-79); `textContent` e `DOMPurify.sanitize` no
- redirect (CWE-601) e indirizzi contattati dal server (SSRF, CWE-918)

`parseInt`, `Number` e simili sono considerati sanificanti. Con Opengrep il dato viene seguito tra le funzioni dello stesso file e il report mostra il percorso passo per passo; con Semgrep CE solo dentro una funzione.

`src/tcv/rules/web-sicurezza.yml` ripete con Opengrep i controlli di `web` e `crittografia` che conviene leggere come albero (oggetti su piu' righe, chiavi in un altro ordine): CORS con qualsiasi origine e credenziali (Express, Starlette, Flask-CORS), JWT con `none`, chiave dei JWT scritta nel codice, `jwt.decode` senza verifica in Python, ECB (Node, CryptoJS, PyCryptodome). Hanno le stesse CWE degli strumenti interni, quindi sulla stessa riga diventano una voce sola.

## Installazione

Serve Python 3.11 o superiore ([python.org](https://www.python.org/downloads/); su Windows spuntare "Add Python to PATH").

1. Scarica il repository (GitHub Desktop: *Clone repository*, oppure *Code > Download ZIP*).
2. Apri un terminale nella cartella del repository (Windows: tasto destro nella cartella > *Apri nel terminale*; macOS: Terminale, poi `cd ` e trascina la cartella).
3. Esegui (Windows):

```
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[scanners]"
```

Su macOS e Linux: `python3 -m venv .venv` e poi `.venv/bin/python -m pip install -e ".[scanners]"`.

Il primo comando crea `.venv`, un ambiente Python solo per TCV dentro la cartella del repository; il secondo ci
installa TCV **modificabile** (`-e`): il codice resta quello della cartella, quindi dopo un `git pull` vale subito la
versione nuova, e ci mette anche bandit, ruff, mypy e vulture. Da li' in poi si lancia con `tcv.cmd` (Windows) o
`./tcv.sh` dalla cartella del repository, oppure con `.venv\Scripts\tcv`. Non usare `pip install .` senza `-e`:
copia TCV nel Python, che dopo un `git pull` resta alla versione vecchia, e la skill di Claude Code e la finestra,
che cercano il `.venv` del repository, non lo vedono. Installato cosi' comunque (lo fa per esempio l'azione di
GitHub), AGENTS.md, il manuale dei comandi, viaggia dentro il pacchetto: `tcv --help` dice in fondo dove sta.

Senza installare niente, dalla cartella del repository: `tcv.cmd` (Windows) e `./tcv.sh` (macOS, Linux) usano il Python di `.venv` accanto a loro se c'e', poi quello di `TCV_PYTHON`, poi `python`: lo stesso ordine della finestra. Se non trovano Python 3.11 o superiore lo dicono. Non cercano mai Python (ne' altri programmi) nella cartella corrente, e lo avviano con `-P`, cosi' i moduli della cartella da cui si lancia non entrano in gioco. La finestra (`tcv finestra`) fa lo stesso con il tcv dei suoi bottoni.

### Oppure: l'immagine Docker con tutto dentro

Un solo download, gli stessi strumenti su ogni computer e nella CI (serve Docker):

```
docker run --rm -v "%cd%:/progetto" ghcr.io/z0cc0/the-code-verifier verifica /progetto --no-installa
docker run --rm -v "$PWD:/progetto" ghcr.io/z0cc0/the-code-verifier scan /progetto
```

La prima riga e' per il Prompt dei comandi di Windows, la seconda per macOS, Linux e PowerShell (`${PWD}`). Contiene Python, Java, PHP, Ruby, Node, Go, Rust, .NET e tutti gli strumenti di `tcv tools`; gli strumenti pubblicati su GitHub li scarica TCV stesso, con l'impronta controllata. Viene ricostruita e pubblicata a ogni versione (`:latest` e `:<versione>`). L'immagine e' pubblica: si scarica senza accesso.

### Installare gli strumenti: `tcv setup`

```
tcv setup                  # quelli che servono ai progetti seguiti e mancano: MB di ognuno, totale, una domanda
tcv setup <cartella>       # quelli che servono a una cartella (senza progetti seguiti: la cartella corrente)
tcv setup --all            # tutti quelli che mancano su questo computer
tcv setup --only gitleaks,trivy
tcv setup --dry-run        # mostra solo i comandi
tcv setup --yes            # senza la domanda
tcv setup --aggiorna       # versioni nuove (scaricati da TCV, pip e npm) e impronte mancanti, senza riscaricare
tcv dottore                # cartelle, strumenti mancanti, impronte, versioni nuove (--rete: le richiede)
```

«Servono» vuol dire che la verifica li userebbe, secondo i file e il `.tcv.toml` di ogni progetto: niente SpotBugs
senza Java. Un progetto in rete o che non si trova piu' vale per gli strumenti mancanti della sua ultima verifica.
I MB sono quelli delle release di dicembre 2026 (per pip e npm una stima): una versione nuova puo' pesare un po' di
piu' o di meno. Uno strumento arrivato con una versione nuova di TCV (lychee, SwiftLint su Windows) non si installa
da solo: `tcv projects.list` (campi `installable` e `install`), `tcv progetti verifica` e il cruscotto dicono quali
mancano e il comando, `tcv setup --progetti`. I consigli d'installazione (`tcv tools`, report) cominciano con
`tcv setup --only <nome>` quando TCV lo installa da solo; winget, brew e i siti vengono dopo.

TCV ricorda l'impronta di ogni eseguibile che scarica: `tcv dottore` dice se nel frattempo e' cambiato (e
`tcv setup --aggiorna` lo riscarica). Per quelli scaricati prima che TCV tenesse l'impronta, `tcv setup --aggiorna`
la registra senza riscaricare: un eseguibile pubblicato cosi' com'e' (osv-scanner, hadolint) si confronta con
l'impronta della release, gia' nel manifesto; uno estratto da un archivio (zip, tar.gz, msi) si registra com'e',
perche' la release ha solo l'impronta dell'archivio (per confrontarlo: `tcv tools.download tools=<nome>`, che
lo riscarica). Le versioni nuove degli strumenti installati con pip e npm (checkov, eslint, tsc, jscpd, pyright,
flow-js, e bandit, ruff, mypy nell'ambiente di TCV) si chiedono a PyPI e al registro npm al massimo una volta al
giorno; senza rete vale l'ultima risposta. Per un pacchetto che TCV fissa a un intervallo (`typescript@~6.0.0`)
conta l'ultima versione dentro l'intervallo. Le versioni nel report sono il numero (`1.9.4`, non `bandit.EXE 1.9.4`).
Tutte le cartelle di TCV (strumenti, progetti, cache) stanno nella **cartella
di TCV**: `%USERPROFILE%\.the-code-verifier` su Windows, `~/Library/Application Support/THE-CODE-VERIFIER` su macOS,
`~/.local/share/the-code-verifier` su Linux; `TCV_HOME` le sposta insieme dove si vuole. Su Windows sta nel profilo e
non in AppData di proposito: un programma lanciato dall'app di Claude (o da un'altra app del Microsoft Store) scrive
le cartelle nuove di AppData in una copia privata dell'app, che il menu Start, il terminale e la finestra non vedono e
che sparisce disinstallando l'app. Fino alla 1.1.2 era `%LOCALAPPDATA%\THE-CODE-VERIFIER`: al primo avvio TCV sposta
da li', e dalle copie private delle app, tutto nella cartella nuova (una volta sola; lascia nella vecchia
`SPOSTATA.txt` e lo dice). Se un pezzo e' in uso resta dov'e' e TCV riprova all'avvio dopo; `tcv dottore` dice dove
sono i dati e se in una cartella vecchia e' rimasto qualcosa. I percorsi che TCV salva nella sua cartella
(`strumenti.json`, `progetti.json`) sono relativi: spostandola non si perde niente.

Gli strumenti che pubblicano un eseguibile su GitHub (gitleaks, trivy, osv-scanner, hadolint, opengrep, shellcheck, golangci-lint (se c'e' Go), capa, zizmor, kube-linter, trufflehog, actionlint, squawk, lychee, cppcheck su Windows (dall'installatore ufficiale TCV estrae i file con `msiexec /a`, senza installarlo), swiftlint, se c'e' Java anche pmd, spotbugs e detekt, e solo su Linux e macOS, se c'e' PHP, phpstan e psalm: su Windows si installano con composer) li **scarica THE CODE VERIFIER stesso**, senza gestori di pacchetti ne' permessi di amministratore; PSScriptAnalyzer viene dal PowerShell Gallery, con l'impronta SHA-512 controllata:

- solo dal repository ufficiale di ogni strumento, scritto nel codice di TCV;
- solo file di cui GitHub pubblica l'impronta SHA-256, ricontrollata dopo lo scaricamento: un file diverso viene buttato;
- nella cartella `%USERPROFILE%\.the-code-verifier\strumenti` (Windows), `~/Library/Application Support/THE-CODE-VERIFIER/strumenti` (macOS) o `~/.local/share/the-code-verifier/strumenti` (Linux), oppure in `TCV_TOOLS_DIR`. TCV li trova da solo, senza toccare il PATH. Con `TCV_TOOLS_READONLY_DIR` TCV cerca anche in un'altra cartella di strumenti, che legge soltanto: installazioni, aggiornamenti e il manifesto restano in quella di prima (cosi' i collaudi di TCV usano gli strumenti veri senza poterli toccare).

Per gli altri usa `pip` (strumenti Python), `winget` su Windows e `brew` su macOS; quelli senza un pacchetto disponibile vengono indicati con il link per l'installazione manuale.

## Quanto pesa

Versione 1.2.2, su Windows 11 con un Ryzen 9 9950X3D (32 thread).

| | Memoria | Processore | Scheda grafica | Disco |
|---|---|---|---|---|
| Finestra, ferma | 12 MB | 0% | 0% | 20 MB |
| Finestra, in uso | 13 MB | 0,1% | 0% | |
| Motore, durante un controllo completo | 2,9 GB al massimo | 6% per circa 2 minuti | non usata | 6 MB |
| Strumenti di analisi (`tcv setup`) | | | | 1,2 GB |
| Pacchetti Python, con quelli facoltativi | | | | 0,65 GB |

- **Il controllo completo** e' su un progetto vero (TCV stesso alla 1.2.0, senza la finestra), con la cache vuota e gli strumenti gia' installati. Memoria e processore comprendono tutti gli strumenti che TCV avvia. Senza un controllo in corso il motore non e' acceso.
- **Per rimisurare**: `python scripts/footprint.py engine` e `python scripts/footprint.py window <pid>`.

## Usarlo con Claude Code

Dopo aver scaricato il repository (anche sul Desktop), una volta sola: doppio clic su `installa-per-claude.cmd` (Windows) oppure `./tcv.sh claude installa` (macOS, Linux). Installa la skill `the-code-verifier` nelle skill di Claude Code dell'utente, con scritto dove sta TCV su questo computer. Da quel momento, in qualunque sessione, basta chiedere:

- «verifica il progetto C:\progetti\bot» → `tcv verifica`, poi il riassunto e i problemi da guardare;
- «verifica e correggi questo progetto» → verifica, correzioni automatiche sicure (`tcv fix`), revisione dei risultati fatta da Claude stesso (senza API e senza costi: i verdetti vanno in `.tcv-reviews.json`), correzione nel codice dei problemi confermati e nuova verifica;
- «controlla tutti i miei progetti» → `tcv progetti verifica` e il cruscotto;
- «rispetta il sistema dei comandi?» → lo strumento `guida`.

Se si sposta la cartella di TCV, rilanciare `installa-per-claude.cmd` da quella nuova. Dopo un aggiornamento di TCV la skill installata resta quella di prima: `tcv dottore` e `tcv verifica` avvisano quando e' di un'altra versione (o indica una cartella che non c'e' piu') e scrivono il comando per aggiornarla (`tcv claude installa`, oppure di nuovo `installa-per-claude.cmd`). `tcv claude mostra` stampa la skill, `tcv claude togli` la toglie. Per far controllare a TCV ogni file mentre Claude lo modifica c'e' anche l'hook per Claude Code (`tcv claude hook install`, vedi [Hook per Claude Code](#hook-per-claude-code-il-controllo-mentre-claude-lavora)): solo se lo si vuole.

## Prompt pronti per Claude Code: `tcv prompt.build`

Per dare il lavoro a Claude Code (o a un'altra chat) senza scrivere il prompt a mano:

```
tcv prompt.list                                         # le richieste, in quattro gruppi, con i loro campi
tcv prompt.build activity=fix                           # sistemare i problemi del progetto in --data
tcv prompt.build activity=fix project=my-app scope=security count=5 mode=proceed after=commit
tcv prompt.build activity=fix_one findings=9e6e6d85     # un problema preciso
tcv prompt.build activity=question question="cosa devo sistemare prima del rilascio?"
```

Le richieste sono in quattro gruppi:

- **Capire**: `results` (spiegami i risultati), `review` (e' un falso allarme? i verdetti da dare, salvati con `verdicts.add`), `start` (da dove comincio), `explain` (un problema a parole semplici), `question` (una domanda libera);
- **Controllare**: `recheck` (ricontrolla e confronta), `security` (controllo di sicurezza), `release` (pronto o no per un rilascio, con la soglia del gate);
- **Correggere**: `fix` (sistema i problemi), `deps` (aggiorna le librerie, una per pacchetto), `simplify` (accorcia il codice: le riscritture trovate da TCV, le funzioni gemelle e quelle troppo intricate), `fix_one` (correggi questo problema);
- **Migliorare**: `tests` (test per il codice a rischio), `ci_setup` (workflow, Dependabot, hook), `handover` (un rapporto da inoltrare).

Ogni richiesta usa solo alcuni campi, con un valore predefinito (`prompt.list` li elenca con le voci e l'aiuto): **su cosa** (`scope=`: `all`, `security`, `bugs`, `deps`, `complexity`, i quattro numeri di `summary.read`), **quanti** (`count=`: `5`, `10`, `all`), **come** (`mode=`: `ask_first` prima spiega e aspetta l'ok, `proceed` procede da solo, `list_only` solo un elenco senza toccare il codice), **alla fine** (`after=`: `recheck` rifai il controllo di TCV e confronta, `commit` un commit senza firme di Claude e senza push, `nothing`) e **note** (`notes=`, poche parole; i segreti vengono coperti). Il prompt comincia con la richiesta e le scelte fatte, poi dice dove sono il progetto e i report, i comandi tcv esatti da lanciare (con il percorso di `tcv.cmd` di questo computer), i problemi in forma compatta, le regole (niente codice che non c'entra, collaudi, niente commit se non chiesti) e quando il lavoro e' finito. Dei segreti dice solo file, riga e regola, mai il valore ne' il codice attorno. E' nella lingua in uso e non scrive file: con `--json` arrivano anche gli id dei problemi inclusi, le scelte e la lunghezza. I nomi di prima (`max_findings=`, `severity=`) valgono ancora.

## Lingua

I messaggi, l'aiuto, i report, la finestra e le pagine delle regole sono in inglese (predefinito) o in italiano. La lingua si sceglie, in quest'ordine (vince la prima che c'e'):

1. l'opzione `--lang it` o `--lang en`, su qualsiasi comando (`tcv --lang en scan .`, `tcv --lang en status`);
2. la variabile d'ambiente `TCV_LANG` (`it` o `en`);
3. la chiave `lingua` nel `.tcv.toml` del progetto:

```toml
[generale]
lingua = "en"
```

4. la preferenza della persona, valida per tutti i progetti, che si cambia dalla finestra (Impostazioni) o con il comando:

```
tcv exec preferences.change language=it     # italiano, per tutti i progetti di questo utente
tcv exec preferences.change language=auto   # segue la lingua del sistema
tcv exec preferences.change expert=true     # la vista esperta della finestra (predefinita: spenta)
tcv exec preferences.read                   # lingua scelta, lingua in uso e da dove viene, vista esperta
```

   La preferenza sta in `preferences.json` nella cartella di TCV (`%USERPROFILE%\.the-code-verifier`, o `TCV_HOME`), mai in un progetto;
5. altrimenti inglese. Con la preferenza `auto` TCV segue il sistema: italiano se la lingua dell'interfaccia di Windows (o `LANG` su Linux e macOS) comincia con `it`, altrimenti inglese. Chi usava gia' TCV prima della 1.2.2 senza aver scelto una lingua resta su `auto` e lo ritrova com'era.

Cambiano solo i testi per le persone: nomi dei comandi, opzioni, chiavi dei JSON e id delle regole restano uguali in tutte e due le lingue. I messaggi dei controlli di TCV (e i passi del percorso dei dati), le lacune, gli avvisi, i limiti, la formula del punteggio e i dettagli degli strumenti sono salvati in tutte e due le lingue, quindi un report gia' scritto si rilegge nell'altra lingua senza rifare la scansione; i messaggi degli strumenti esterni (bandit, ruff, semgrep...) restano come li scrive lo strumento, di solito in inglese. I file che TCV scrive in un progetto (`tcv.yml`, `dependabot.yml`, il `.tcv.toml` di `tcv init`, le righe aggiunte da `tcv fix`) hanno i commenti nella lingua in uso.

## Uso

Il modo piu' semplice: un comando che fa tutto.

```
tcv verifica C:\percorso\progetto      # strumenti mancanti, scansione, confronto, problemi da guardare
tcv verifica . --yes                   # installa senza chiedere gli strumenti utili che mancano
tcv verifica . --claude                # in piu' fa giudicare a Claude i risultati da rivedere (costa)
```

`tcv verifica` controlla quali strumenti servirebbero a questo progetto e mancano e propone di installarli (scaricati da TCV quando si puo'). Poi analizza il progetto, confronta con la verifica precedente (nuovi e risolti), scrive `tcv-report/` (HTML, Markdown, `review.md`, `report.pdf` e `report.txt`) e stampa i problemi da guardare per primi. Con `--claude` aggiunge la revisione automatica e riscrive il report con i verdetti. Esce con 1 se la soglia `[gate] fail_on` di `.tcv.toml` e' superata.

**In Windows PowerShell 5.1** (il `powershell.exe` di Windows) due cose che TCV sistema da solo:

- un percorso tra virgolette che finisce con `\`, come lo scrive il completamento con Tab (`tcv scan "C:\i miei progetti\bot\" --only secrets`), per PowerShell 5.1 diventa `C:\i miei progetti\bot" --only secrets`, un argomento solo che si mangia le opzioni: TCV lo divide di nuovo come era scritto;
- l'uscita catturata (`$x = tcv ...`, `tcv ... > file.txt`, `tcv ... | Select-String ...`) PowerShell la legge con la code page della console (di solito 850), non in UTF-8: TCV se ne accorge e scrive in quella code page, cosi' le lettere accentate arrivano giuste (i caratteri che la code page non ha diventano `?`). Il sistema dei comandi (`tcv exec ... --json`, `tcv run`, `tcv commands`...) invece scrive sempre UTF-8, come vuole THE COMMAND: per catturarlo da PowerShell 5.1, una volta nella sessione (o nel profilo):

```
[Console]::OutputEncoding = [Text.Encoding]::UTF8
```

Con questa riga anche le altre uscite di TCV restano in UTF-8, senza nessun carattere perso. Il Prompt dei comandi (`cmd /c tcv ... > file.txt` scrive UTF-8), l'uscita mostrata a schermo, la finestra e l'estensione di VS Code non ne hanno bisogno.

### Nella CI di GitHub dei tuoi progetti: `tcv ci installa`

```
tcv ci installa C:\progetti\bot                 # scrive .github/workflows/tcv.yml
tcv ci installa . --fail-on critical             # il job fallisce con un problema critical
tcv ci leggi .                                   # c'e'? di che versione?
tcv ci dependabot .                              # scrive .github/dependabot.yml
```

Opzioni di `tcv ci installa`:

- `--runner self-hosted` (o etichette: `--runner self-hosted,windows`): il job gira su un PC registrato come runner del repository invece che sui server di GitHub, e non consuma minuti. Va registrato una volta dal repository (Settings > Actions > Runners > New self-hosted runner) e resta acceso come servizio; usarlo solo nei repository privati, perche' chi apre una pull request in un repository pubblico potrebbe far girare codice su quel PC. Sul runner servono Python, Git e una shell bash (su Windows quella di Git).
- `--riutilizzabile`: il `tcv.yml` diventa corto e chiama il workflow riutilizzabile di TCV (`.github/workflows/tcv-riutilizzabile.yml`), bloccato allo SHA della versione: per aggiornare tutti i passi in un progetto basta cambiare quella riga.

Nelle pull request il commento elenca solo i **problemi nuovi**: l'azione analizza anche la base sugli stessi file e confronta (`only-new-in-pr: false` per avere tutto come prima). Lo stesso a mano: `tcv scan <base> --files @elenco.txt` e poi `tcv scan . --baseline <base>/report.json --format pr` scrive `report-pr.md`.

`tcv ci dependabot` scrive la configurazione di Dependabot per gli ecosistemi che trova (npm, pip, Cargo, Go, Docker, NuGet, Maven, Gradle, Composer, Bundler e le azioni dei workflow, ognuno nella sua cartella): ogni settimana una pull request con le versioni nuove, minori e correzioni raggruppate. Sostituisce solo un file scritto da TCV.

Poi il file va nel repository con un commit. A ogni push e pull request TCV controlla i file cambiati, ogni lunedi' tutto il progetto (per le vulnerabilita' pubblicate nel frattempo), e a mano quando si vuole. Il riepilogo va nella pagina del job e in un commento della pull request, il report completo nell'artifact `tcv-report`, i risultati nella scheda **Security** se il repository la ha (pubblico, o privato con GitHub Code Security: se manca, quel passo non ferma il job). Prima della scansione l'azione scarica da sola gitleaks, trivy, osv-scanner, opengrep, shellcheck e hadolint, con l'impronta controllata. L'azione e' bloccata allo SHA del commit della versione di TCV.

L'azione e' pubblica: la puo' usare ogni repository. In un repository privato ogni esecuzione consuma minuti di GitHub Actions del piano (circa 3-6 minuti; i controlli dei push guardano solo i file cambiati): se i minuti o il limite di spesa finiscono, il job non parte e risulta fallito dopo pochi secondi.

### Tutti i progetti in un posto: `tcv progetti`

```
tcv progetti aggiungi C:\progetti\bot          # una cartella
tcv progetti aggiungi github:proprietario/nome  # un repository GitHub (clonato da TCV)
tcv progetti aggiungi C:\progetti\bot --nome BOT   # con un nome scelto (default: quello della cartella o del repository)
tcv progetti verifica --apri                    # verifica tutti e apre il cruscotto
tcv progetti verifica my-app                    # solo uno
tcv progetti verifica --tutto                   # anche quelli invariati
tcv progetti elenco                             # dal piu' a rischio
```

L'elenco e' di TCV, non di un progetto: sta in `%USERPROFILE%\.the-code-verifier\progetti` (o `TCV_PROGETTI_DIR`). Un repository GitHub viene clonato li' con il git del computer e aggiornato prima di ogni verifica. Per ogni progetto `tcv progetti verifica` fa cio' che fa `tcv verifica` (confronto con la volta prima, report in `tcv-report/`, storico), poi scrive `cruscotto.html`: un progetto per riga, prima i piu' a rischio, con punteggi, problemi gravi, nuovi, da rivedere, l'esito del controllo della guida, l'andamento delle ultime verifiche e il link al report. Sotto, una scheda per progetto (aperte le tre piu' a rischio): come e' cambiata la sicurezza dall'ultima verifica, quanti problemi nuovi e risolti, **i tre da guardare per primi** (solo quelli che contano nel punteggio, in ordine di priorita') e **i comandi per sistemarli** (`tcv fix` se ci sono correzioni sicure, `tcv setup` per gli strumenti che mancano, la revisione dei risultati). Per i progetti su GitHub i comandi indicano la propria copia: quella di TCV si azzera a ogni verifica. `--untrusted` all'aggiunta per i progetti di cui non ci si fida. Per una **cartella** TCV non scrive niente nel progetto: report e storico stanno nella sua cartella (`--report-dentro` per il contrario). Vanno bene anche le cartelle in rete, come quelle del Mac (`\\\\192.0.2.10\\...`): TCV ne fa una copia locale provvisoria e analizza quella. Un repository GitHub si clona partendo da un tuo clone dello stesso repository, se c'e' (`TCV_CLONI_LOCALI`, altrimenti le cartelle solite). Un progetto invariato (stesso commit senza modifiche, stessa versione di TCV, verificato da meno di 20 ore) non si riverifica: il cruscotto resta quello di prima e il comando lo dice (`unchanged=...`).

**Il cruscotto** (`cruscotto.html`, un file solo, senza librerie ne' indirizzi esterni): in alto i numeri d'insieme e **cosa e' cambiato da ieri** (problemi di sicurezza comparsi e risolti, punteggi saliti o scesi, rispetto allo stato salvato l'ultimo giorno prima di oggi); poi l'**andamento di tutti i progetti** in un grafico (una linea per progetto e la media, con i valori al passaggio del mouse e la tabella dei numeri), le **famiglie** con il punteggio d'insieme, la tabella dei progetti con **ricerca, filtri** (famiglia, solo con problemi gravi, solo con novita' da ieri, solo con verifiche non riuscite) e **ordinamento** cliccando le colonne, e per ogni progetto il grafico di sicurezza e probabili difetti nel tempo. Chiaro o scuro come il sistema.

**Famiglie**: i progetti con lo stesso inizio del nome stanno insieme (shop, shop-web, shop-app -> shop; un inizio fatto solo di articoli, come THE in THE-SHOP e THE-BLOG, non conta). La sicurezza d'insieme e' la media dei progetti verificati, con accanto il piu' debole. Per sceglierla a mano: `tcv progetti cambia my-app --famiglia apps` (`-` nessuna, `auto` di nuovo dal nome); `tcv progetti famiglie` le elenca.

```
tcv progetti notte                       # il giro di ogni notte, a mano
tcv progetti pianifica --ora 03:00       # crea l'attivita' di Windows che lo lancia ogni notte
tcv progetti pianifica --prova           # mostra il comando schtasks che lancerebbe, senza cambiare niente
tcv progetti pianifica --togli           # toglie l'attivita'
tcv progetti settimanale                 # scrive adesso il rapporto della settimana
tcv progetti rapporti                    # i rapporti pronti da inoltrare alle chat dei progetti
tcv progetti cambia my-app --chat "My App"
tcv progetti cambia my-app --nome App      # il nome da mostrare
tcv notifiche telegram --chat 123456789  # chiede il token del bot senza mostrarlo
tcv notifiche telegram --chat 123456789 --token <token>   # senza domanda (il token resta nella cronologia del terminale)
tcv notifiche prova | spegni | accendi | togli
```

**Il giro di ogni notte** (`tcv progetti notte`) verifica i progetti uno alla volta e salva subito report e storico di ognuno, con lo stato del giro in `progetti\giro.json`: se il computer si spegne a meta', il giro dopo (entro 36 ore) riparte dal progetto a cui era arrivato; un giro finito da meno di 20 ore non si rifa' (`--tutto` per rifarlo). L'attivita' creata da `tcv progetti pianifica` (con `schtasks` e un file XML, senza permessi di amministratore e senza finestra) lo lancia ogni notte all'ora scelta, **appena possibile se a quell'ora il computer era spento**, e 10 minuti dopo l'accesso: cosi' un giro interrotto riparte da solo. L'uscita va in `progetti\notte.log`. La cartella di TCV sta nel profilo, fuori da AppData: l'attivita' e l'app di Claude vedono la stessa. Un'attivita' creata prima della 1.1.3 punta ancora alla cartella vecchia: si rifa' con `tcv progetti pianifica`.

Dopo ogni verifica dei progetti (notturna o a mano) TCV salva lo stato del giorno (`progetti\storico\AAAA-MM-GG.json`, tenuto 400 giorni), riscrive il cruscotto e:

- **rapporti per le chat dei progetti**: per ogni progetto con novita' (problemi nuovi o risolti, punteggi cambiati) scrive `progetti\rapporti\<progetto>.md`, con solo cio' che riguarda quel progetto, pronto da inoltrare alla sua chat (per esempio «My App»: `--chat` di `tcv progetti cambia`, se no il nome del progetto). `tcv progetti rapporti` li elenca dal piu' recente.
- **rapporto settimanale**: all'inizio di ogni settimana `progetti\settimanali\AAAA-Www.md` e `.html`, con cosa e' cambiato in sette giorni, famiglia per famiglia e progetto per progetto.
- **notifica su Telegram**, solo se configurata: un messaggio quando compare un problema di sicurezza **critical o high nuovo** (la prima volta registra quelli che ci sono, senza mandare niente). Token del bot e chat stanno in `notifiche.json` nella cartella di TCV (`%USERPROFILE%\.the-code-verifier`), mai nei progetti, nei report o nei log, e il token non si mostra mai. Se Telegram non risponde, il messaggio si riprova alla verifica dopo. E' l'unica cosa del giro che contatta un servizio esterno, e solo se la si configura.

### La finestra: `tcv finestra`

Una finestra semplice per chi preferisce i bottoni al terminale (nero, rosso `#ff1f1f`, linee sottili). Tre schermate nella barra a sinistra, ognuna con una riga sotto il titolo che dice a cosa serve, e le impostazioni dietro l'ingranaggio:

- **Controlla**: si sceglie il progetto dalla tendina (l'ultima voce, «Aggiungi una cartella…», ne aggiunge uno con `projects.add`) e si preme **CONTROLLA**; mentre lavora dice cosa sta facendo e da quanto, con **FERMA**. Poi, e anche all'apertura, una scheda dice com'e' andata in una frase («Da sistemare: 3 problemi gravi»; «Nessun problema grave, ma 7 da guardare»; «Non valutabile: 3 file Go non controllati»; «Tutto a posto» solo se non ci sono problemi gravi, tutto il codice e' stato guardato, il voto di sicurezza e' verde e quello del codice non e' rosso), con punteggio, quando e i report salvati; **quattro numeri** (Sicurezza, Errori nel codice, Librerie vecchie, Codice difficile), ognuno con quanti sono gravi; **i tre problemi peggiori** in parole semplici con file e riga (lo stesso problema in piu' posti conta una volta, con «+ altri N»); sotto i numeri, se c'e' codice che si puo' accorciare, una riga («12 punti si possono semplificare: 85 righe in meno») che apre quel gruppo nei Problemi: non e' un quinto numero, perche' non e' un errore; i bottoni **SISTEMALI CON CLAUDE** (il Prompt con «Sistema i problemi» gia' fatto), **APRI IL REPORT PDF** (e TXT, pagina HTML, cartella), **VEDI TUTTI** e **CORREZIONI AUTOMATICHE**: le modifiche che TCV sa fare da solo (anche quelle degli strumenti, quindi possono essere piu' dei problemi contati), mostrate riga per riga (prima e dopo) e applicate dopo una conferma, con INDIETRO per tornare (quelle che accorciano soltanto il codice si scelgono una per una: TUTTE non le prende). Tutto viene da `summary.read`;
- **Problemi**: i problemi del progetto scelto, dal piu' urgente, con i bottoni Tutti, Gravi, Sicurezza, Errori, Librerie, Codice difficile (gli stessi numeri di Controlla, `findings.list counted=true bucket=...`); ogni riga ha il pallino della gravita', il problema in parole semplici e il file con la riga. Aperto, la spiegazione di `findings.explain` (cos'e', perche' e' un problema, come si corregge, l'esempio sbagliato e quello corretto), il codice attorno e **CHIEDI A CLAUDE: SPIEGAMELO / CORREGGILO / È UN FALSO ALLARME?**, che aprono il Prompt con quella richiesta e quel problema, gia' fatto. L'ultimo bottone, **Si può semplificare**, mostra i pezzi che fanno la stessa cosa con meno righe, dal risparmio piu' grande: al posto della gravita' c'e' quante righe si tolgono («−8 RIGHE») e, aperto, quanto ci si puo' fidare (fa la stessa cosa, da controllare, un'idea), il codice **COM'È** e **COME DIVENTA**, a cosa stare attenti e gli altri posti con gli stessi passaggi. **SEMPLIFICALO** apre il Prompt con quella richiesta; **NON MI SERVE** toglie il punto dalla lista (un verdetto con il motivo gia' scritto) e lo mette in **MESSI DA PARTE**, da dove si puo' rimettere;
- **Prompt**: il messaggio per Claude Code, guidato passo per passo. Si sceglie **cosa vuoi fare** (Capire, Controllare, Correggere, Migliorare) e la richiesta, poi si toccano i campi a bottoni (su cosa, quanti, come, alla fine) e, se serve, una nota; le scelte predefinite sono gia' accese, e a ogni clic tcv riscrive il messaggio (`prompt.build`) a destra. **COPIA** lo mette negli appunti e diventa «✓ COPIATO»; accanto, quanti problemi sono entrati e quanti caratteri. Le richieste, i campi e le voci arrivano tutti da `prompt.list`;
- **Impostazioni** (l'ingranaggio): la **lingua** (automatica, italiano, English: `preferences.change`; la finestra cambia subito, e i comandi e i report seguono la stessa scelta) e la **vista esperta**.

La **vista esperta** (spenta all'inizio, salvata in `preferences.json` come `expert`) non toglie niente, mostra di piu': in Controlla **CONTROLLA TUTTI** (con «rifai anche gli invariati» e il riepilogo di tutti i progetti), «cosa fare adesso» (al massimo tre passi con il loro bottone) e la tabella dei progetti seguiti con sicurezza (e quanto e' cambiata), difetti, gravi, attivi, nuovi, da rivedere, l'ultimo controllo e l'andamento; nei Problemi attivi, soppressi o tutti, la gravita', da rivedere, nuovi, la regola e lo strumento, il percorso dei dati e il verdetto (confermato, falso positivo, incerto, con il perche'); nelle Impostazioni le scelte essenziali di `.tcv.toml` del progetto (soglia, solo nuovi, cache, dipendenze in rete, test, tempo massimo, cartelle escluse), l'hook Git e l'elenco dei progetti seguiti.

I report si aprono con il programma di Windows per quel tipo di file. Se un progetto e' stato controllato da una versione che non scriveva ancora il PDF o il TXT, il menu dice «crea» e la finestra li fa scrivere a `report.write` prima di aprirli (il riepilogo a `projects.dashboard`). Con `TCV_LANG` (o `tcv --lang`) la lingua resta quella data all'apertura, e le Impostazioni lo dicono.

La finestra non ha logica sua: ogni bottone lancia un comando del registro (`tcv exec <comando> --json`, le letture con `tcv run - --json`) e mostra cio' che torna, quindi fa esattamente cio' che fa il terminale; la tabella dei bottoni e' in `finestra/src/bottoni.rs`. Una volta al secondo guarda se i file di stato sono cambiati (per esempio da un comando dato dal terminale) e si rilegge da sola.

E' un programma in Rust e [Slint](https://slint.dev) nella cartella `finestra/`. Si costruisce una volta (serve [Rust](https://rustup.rs); la prima volta cargo scarica le librerie da crates.io, qualche minuto):

```
cargo build --release --manifest-path finestra\Cargo.toml
tcv finestra                     # apre la finestra
tcv finestra --menu-start        # mette «THE CODE VERIFIER» nel menu Start (Windows), con la sua icona
```

`tcv finestra` senza la finestra costruita stampa il comando che la costruisce. Il collegamento del menu Start apre la finestra con lo stesso Python di chi l'ha creato: va rifatto se si cambia ambiente Python o si sposta il repository.

### Correzioni automatiche: `tcv fix`

```
tcv fix . --dry-run                    # mostra le modifiche, non tocca niente
tcv fix .                              # mostra le modifiche e chiede conferma
tcv fix . --yes --only unpinned-action # solo le azioni GitHub, senza chiedere
```

Corregge da solo cio' che ha una sola soluzione sicura:

- azioni GitHub (`uses: actions/checkout@v5`, nei workflow e negli `action.yml`) -> lo SHA del commit a cui il tag punta oggi, con il tag in un commento: stesso codice, ma non cambia piu' da solo;
- requisiti Python senza versione (`flask`) -> la versione installata nell'ambiente virtuale del progetto (nessuna versione inventata: senza ambiente il requisito resta com'e');
- immagini Docker Hub senza tag o con `latest` (`FROM python`, `image: postgres`) -> il digest di oggi;
- ordini degli Expert Advisor su una riga da soli (`trade.Buy(...);`, `OrderSend(...);`) (`--only mql-esito-ignorato`) -> `if(!trade.Buy(...)) Print(...)` con il codice d'errore del broker; le chiamate su piu' righe restano da sistemare a mano;
- installazioni senza versione nei workflow (`npm install -g eslint`, `pip install ruff`) (`--only installazione-senza-versione`) -> l'ultima versione di oggi (`eslint@10.17.0`, `ruff==0.12.3`): ogni esecuzione installa la stessa, non quella pubblicata domani (anche compromessa); `-r requirements.txt`, percorsi, espressioni `${{ }}` e argomenti tra virgolette restano come sono;
- `${{ github.event.issue.title }}` e simili dentro `run:` (`--only template-injection`) -> il valore passa in una variabile `env:` del passo e lo script la legge come variabile (`"${ISSUE_TITLE}"`, in PowerShell `${env:ISSUE_TITLE}`): un titolo come `"; curl ... | sh` non diventa piu' un comando. Le espressioni tra apici singoli e i job con `runs-on` da una matrice vengono elencati;
- workflow senza `permissions:` (`--only permessi-workflow`) -> i permessi che servono a cio' che fa il workflow (`contents: read`, piu' `contents: write` per le release, `pull-requests: write` per i commenti, `id-token: write` per la pubblicazione con OIDC...); se il workflow usa il token in modi che TCV non sa leggere (`github-script`, `gh api`) viene elencato;
- Python (`--only timeout-mancante,yaml-load,shell-fisso,usedforsecurity`): `timeout=30` alle chiamate `requests` che non l'hanno, `yaml.load(x)` -> `yaml.safe_load(x)`, `subprocess.run("git status", shell=True)` -> `subprocess.run(["git", "status"])` (solo comandi fissi senza caratteri speciali e che non sono comandi di cmd.exe), `usedforsecurity=False` agli `md5`/`sha1` usati per cache, nomi e chiavi (quelli che potrebbero servire alla sicurezza vengono elencati). Ogni file corretto deve ancora leggersi, se no niente;
- codice Python e JavaScript, solo dove una regola di TCV segnala il caso (`--only` con il nome della correzione). Sicure: `breakpoint()` e `pdb.set_trace()` dimenticati vengono tolti, con l'import rimasto inutile (`debugger-dimenticato`); `x: list = []` in una dataclass diventa `field(default_factory=list)` (`dataclass-mutabile`). Le altre sono proposte (vedi sotto):
  - confronti di firme e token -> `hmac.compare_digest` o `crypto.timingSafeEqual` (`confronto-non-costante`);
  - `extractall(d)` di tar -> `filter="data"`, con un avviso se il progetto chiede un Python senza quel parametro (`tar-senza-filtro`);
  - `random` per i segreti -> `secrets` (`random-per-segreti`); `tempfile.mktemp()` -> `NamedTemporaryFile(delete=False).name` (`mktemp`);
  - `jinja2.Environment` senza autoescape (`jinja2-autoescape`); cookie di sessione senza `secure`/`httponly`/`samesite` (`cookie-insicuro`); `jwt.decode` senza verifica della firma, quando chiave e algoritmi ci sono (`jwt-senza-firma`); `send_file(f"dir/{nome}")` con un nome da fuori -> `send_from_directory` (`send-file-percorso`);
  - `with threading.Lock():` -> un lock creato una volta sola (`lock-inutile`); `x == np.nan` -> `np.isnan(x)` (`confronto-nan`); `float()` e i campi `float` di Pydantic con dati da fuori -> nan e inf rifiutati (`numero-nan`);
  - query SQL concatenate -> segnaposto e parametri: sqlite3, psycopg/MySQL, SQLAlchemy `text` (`sql-concatenato`).

  `verify=False` (`certificato-non-controllato`) e i casi che TCV non riconosce (per esempio il nome di una tabella nella query) restano come note, da sistemare a mano;
- **le correzioni degli strumenti**, quelle che ruff, zizmor, ESLint, shellcheck, PSScriptAnalyzer, Opengrep e clippy sanno fare da soli (`--only ruff`, `--only zizmor`...). Ogni strumento corregge in una copia provvisoria, mai nella cartella vera; TCV ne fa una correzione per pezzo cambiato, con la regola che l'ha chiesta (`ruff/F632`), e la tiene solo se riverificando la copia il problema sparisce e non ne compaiono altri:
  - ruff: le correzioni sicure delle regole di difetti che TCV gli fa controllare (import inutili, `x is "a"`, f-string senza segnaposto...); quelle che ruff dice non sicure (`def f(a=[])` -> `a=None`) sono proposte. Non si propongono quelle che zittiscono soltanto (`zip(..., strict=False)`, `encoding="locale"`, la variabile rinominata) ne' la variabile inutilizzata tolta (spesso e' un difetto: doveva servire);
  - zizmor: le sicure (`--fix=safe`: `github.actor` che si puo' falsificare, percorsi `uses:` offuscati), le altre come proposte; template-injection e artipacked no, li corregge gia' TCV (`template-injection`, `checkout-token`);
  - ESLint: con la configurazione del progetto (solo se fidato) le correzioni automatiche delle regole che trovano problemi, non lo stile; con le regole di TCV i suggerimenti, come proposte (`x === NaN` -> `Number.isNaN(x)`);
  - shellcheck (il diff di `-f diff`) e PSScriptAnalyzer (`-Fix`, solo nei file dove l'ultima scansione l'ha sentito, o tutti con `--only psscriptanalyzer`): proposte;
  - Opengrep: il campo `fix` delle regole che ce l'hanno, come proposta; solo chiesto (`--only opengrep`), perche' rifa' tutta la scansione;
  - clippy: `cargo clippy --fix`, solo chiesto (`--only clippy`) e mai con `--untrusted`, perche' compila il progetto. Il compilatore riverifica: se una correzione non compila cargo le toglie tutte, e TCV riprova senza quella regola (al massimo tre volte).

  Le righe con `tcv: ignore` non si toccano;
- file con segreti tenuti in git, solo su richiesta (`--only file-sensibili`): `.env`, chiavi private, keystore, `credentials.json`... vanno in `.gitignore` e escono dall'indice con `git rm --cached` (restano sul disco). Restano nella storia: le chiavi vere vanno cambiate;
- `actions/checkout` senza `persist-credentials: false` (`--only checkout-token`) -> lo aggiunge, cosi' il token di GitHub non resta nella cartella per i passi dopo; non nei job che usano git con le credenziali (`git push`, `git commit`, azioni che pubblicano), che vengono elencati;
- **dipendenze vulnerabili** (`--only vulnerable-dependency`), chieste a osv-scanner, trivy e pip-audit, quando c'e' una versione corretta nella stessa linea (stessa versione principale; per le 0.x la stessa minore):
  - `requirements*.txt` con `nome==versione` -> la versione corretta;
  - pnpm -> un `overrides` in `pnpm-workspace.yaml` (o in `package.json`) che tocca solo le versioni colpite (`"ws@>=8.0.0 <8.23.0": "^8.23.0"`), poi `pnpm install --lockfile-only --ignore-scripts`;
  - npm -> lo stesso negli `overrides` di `package.json`, poi `npm install --package-lock-only --ignore-scripts`;
  - Cargo -> `cargo update -p nome@versione --precise <corretta>`.

  Per un salto di versione principale TCV dice anche da dove arriva il pacchetto: «jszip 2.7.0 arriva da zip-local (zip-local > jszip): si sistema aggiornando zip-local» (letto da pnpm-lock.yaml, package-lock.json o Cargo.lock). La stessa catena compare nelle note di ogni avviso delle dipendenze. Per npm e pnpm TCV chiede anche al registro quale versione della dipendenza diretta usa gia' una versione corretta («wait-on 9.0.0 usa axios ^1.12.1, che comprende la 1.21.0»), o dice che nessuna lo fa e la libreria va sostituita.

  Se `pnpm-workspace.yaml` ha `minimumReleaseAge`, una versione corretta uscita da poco verrebbe bloccata dall'attesa: TCV la mette in `minimumReleaseAgeExclude` (solo quella versione esatta, `"ws@8.23.0"`), cosi' la correzione di sicurezza passa subito. Con `min-release-age` in `.npmrc` TCV avvisa che il pacchetto puo' servire in `min-release-age-exclude`.

  I comandi aggiornano solo il lockfile e non eseguono gli script dei pacchetti; `tcv fix --yes` li lancia se il programma c'e', se no dice di lanciarli. Un salto di versione principale (jszip 2 -> 3) non si fa da solo: puo' cambiare l'API, quindi viene elencato. Gli avvisi RUSTSEC «non piu' mantenuta» non sono vulnerabilita' e scendono a low.

- **tempo d'attesa per le versioni nuove** (`--only dipendenze-senza-attesa`): una riga che fa aspettare 7 giorni prima di installare una versione appena uscita: `minimumReleaseAge: 10080` (minuti) in `pnpm-workspace.yaml`, `min-release-age=7` in `.npmrc`, `exclude-newer = "7 days"` in `[tool.uv]` di `pyproject.toml` (o in `uv.toml`), `minimumReleaseAge = 604800` (secondi) in `[install]` di `bunfig.toml`, `cooldown: default-days: 7` in ogni voce di `.github/dependabot.yml`. Anche il `dependabot.yml` scritto da `tcv ci dependabot` ha il cooldown (gli aggiornamenti di sicurezza arrivano subito lo stesso).

Le **proposte** cambiano cio' che il programma fa in qualche caso: `tcv fix` le mostra a parte, ciascuna con il suo diff e il suo id, e non le applica (nemmeno con `--yes`); si applicano una per una con `tcv exec fixes.apply fixes=<id>`. Nel registro hanno `sicura=false`, e `fixes.apply` con `tutte` le salta e le elenca (`da_scegliere`).

Con `--pr` le correzioni vanno in un ramo nuovo (`tcv/correzioni-<data>`), con un commit, il push e la pull request (con `gh`; senza, TCV scrive l'indirizzo per aprirla); poi si torna al ramo di prima. Serve una cartella senza modifiche non salvate. Gli hook git del progetto (pre-commit, commit-msg, pre-push...) girano come se il commit lo facessi tu; con `--untrusted` no.

Serve la rete (GitHub con `git ls-remote`, Docker Hub, i database delle vulnerabilita'). Cio' che non si puo' correggere viene elencato e lasciato com'e'; una riga cambiata nel frattempo viene saltata; i file mantengono i loro a capo.

Tutti i comandi:

```
tcv tools                              # strumenti disponibili
tcv --version                          # versione di TCV
tcv init                               # crea un .tcv.toml commentato nel progetto
tcv init --force                       # lo riscrive anche se c'e' gia'
tcv scan C:\percorso\progetto          # analizza una cartella
tcv scan . --only bandit,gitleaks      # solo alcuni strumenti
tcv scan . --skip trivy,checkov        # tutti tranne questi
tcv scan . --format json,html,sarif,md # formati del report
tcv scan . --baseline vecchio/report.json          # segna nuovi / gia presenti / risolti
tcv scan . --baseline vecchio/report.json --fail-on high --only-new   # blocca solo i problemi nuovi
tcv scan C:\scaricati\progetto --untrusted     # progetto non fidato: non esegue il suo codice
tcv scan . --verifica-segreti          # chiede ai servizi se i segreti trovati funzionano ancora
tcv scan . --immagini mia-app:latest   # anche le immagini Docker gia' costruite (serve Docker)
tcv dast http://localhost:3000         # prova dal vivo il sito con ZAP (serve Docker)
tcv fuzz mioprogetto.lettore:leggi --secondi 60   # prova una funzione con dati a caso (atheris)
tcv scan . --changed                   # solo i file con modifiche non ancora committate
tcv scan . --changed origin/main       # solo cio' che il ramo ha cambiato (pull request)
tcv scan . --staged                    # solo i file del prossimo commit (lo usa l'hook Git)
tcv scan . --cache                     # riusa i risultati se nessun file e' cambiato
tcv scan . --fail-on-tool-error        # esce con 3 se uno strumento non riesce a girare
tcv scan . --timeout 600 --jobs 2      # al massimo 600 secondi per strumento (default 1800), 2 alla volta (default fino a 4)
tcv scan . --quiet                     # senza avanzamento e senza i dieci da guardare: riepilogo e report
tcv scan . --verbose                   # nel riepilogo anche gli strumenti saltati
tcv report tcv-report/report.json --format md,sarif   # riscrive il report senza rifare la scansione
tcv config .                           # configurazione effettiva e chiavi sconosciute in .tcv.toml
tcv --lang en scan .                   # messaggi e report in inglese (vedi «Lingua»)
```

Con `--changed`, `--staged` o `--files` restano solo i risultati nei file dati (e quelli il cui percorso dei dati passa da uno di loro), e gli strumenti che quei file non riguardano vengono saltati: cambiare solo un README non lancia bandit ne' trivy. Gli strumenti che lo permettono ricevono solo quei file invece del progetto intero: bandit, ruff, Opengrep (un `--include` per file, cosi' valgono `.semgrepignore` ed `--exclude`), gitleaks (i file come sono adesso e, con `--changed RIF`, i commit da RIF in poi: la storia intera la guarda la scansione completa), ESLint (con le regole di TCV o con un `eslint.config.*`), cppcheck (se e' cambiata un'intestazione `.h`, tutto il progetto), PSScriptAnalyzer, come gia' shellcheck e flawfinder; flow segue i dati nei file dati, in quelli che importano e in quelli che li importano e usano la rete o un server web. Gli strumenti che hanno senso solo su tutto il progetto (mypy, pyright, tsc, vulture, jscpd, pysa, la guida del programma) nelle scansioni parziali si saltano, con il motivo nel dettaglio, salvo che li si chieda per nome (`--only mypy`) o che siano in `[gate] require`. Gli altri (dipendenze, trivy, clippy...) girano su tutto il progetto come prima, se fra i file dati c'e' qualcosa che li riguarda. Sulla copia di un progetto grande un file con gli strumenti dell'hook passa da 20-24 secondi a circa 4, e `--changed` con un file cambiato da 34-40 a 6-9. Una scansione parziale non entra nello storico. Nell'azione GitHub: `changed: ${{ github.event.pull_request.base.sha }}` con `actions/checkout` e `fetch-depth: 0`.

Codici di uscita di `tcv scan`: `0` riuscito, `1` soglia superata, `2` uso o configurazione sbagliati, `3` uno strumento e' fallito (solo con `--fail-on-tool-error` o `[gate] fail_on_tool_error = true`).

Nel terminale compaiono i dieci risultati da guardare per primi (`--top N` per cambiare il numero). In tutti i report i risultati sono in ordine di urgenza: gravita', poi segreti, dipendenze con una versione corretta disponibile, problemi confermati in revisione, percorso dei dati, nuovi, segnalati da piu' strumenti.

Il report finisce in `<progetto>/tcv-report/`:

| File | Uso |
|---|---|
| `report.html` | da aprire nel browser: filtri, codice colorato attorno a ogni risultato, percorso dei dati da seguire passo per passo, confronto, e in fondo le pagine delle regole del report (cosa significa, esempio sbagliato e corretto) |
| `report.json` | dati completi; serve anche come `--baseline` per la scansione successiva |
| `report.sarif` | formato standard: GitHub code scanning, estensione SARIF di VS Code. Ogni regola porta la sua pagina (cosa significa, perche', come correggere, gli esempi) in testo e Markdown, il link al file delle pagine e, solo per le regole di sicurezza, il tag `security` e `security-severity` (la gravita' piu' alta tra i suoi risultati), che GitHub usa per ordinare e filtrare gli avvisi |
| `report.md` | riepilogo da incollare in una pull request o in una nota |
| `report-pr.md` | come `report.md`, ma con un confronto (`--baseline`) elenca solo i problemi nuovi: e' il commento delle pull request (`--format pr`) |
| `review.md` | documento per la revisione assistita (vedi sotto) |
| `dashboard.html` | andamento di punteggi e risultati tra le scansioni, con `--format dashboard` o `tcv dashboard` |
| `sbom.cdx.json` | elenco di tutte le dipendenze con versione e licenza (CycloneDX 1.5), scritto da `tcv verifica` o con `--format sbom`; le licenze dei pacchetti non installati vengono da deps.dev (`[dependencies] licenze_online = false` per non chiederle) |
| `report.openvex.json` | con `--format vex`: le vulnerabilita' delle dipendenze che non toccano il progetto, in formato OpenVEX (vedi «VEX» sotto) |
| `attestato.html` | attestato di verifica da stampare o salvare in PDF per chi riceve il programma: punteggi, problemi per gravita', strumenti con versione, impronte SHA-256 di report e SBOM; con `tcv attestato` (`--nome` per il nome del programma da mostrare) |

Il confronto riconosce lo stesso problema anche se il codice si e' spostato di riga.

### Un risultato spiegato: `tcv spiega` e `tcv regola`

```
tcv spiega 9e6e6d85                     # un risultato dell'ultima verifica, in italiano semplice
tcv spiega 9e6e6d85 C:\progetti\bot     # di un altro progetto
tcv regola B608                         # la pagina di una regola (anche S608, ruff/S608, bandit/B608)
tcv regola --strumento zizmor           # le pagine di uno strumento; --cerca pickle per cercare
```

`tcv spiega` mette insieme, senza AI, cio' che si sa del risultato: cosa succede, il codice attorno (la riga segnata con `>`), il percorso dei dati a parole («l'input arriva da qui, passa di qui, finisce li'»), perche' e' un problema, come correggerlo con un esempio sbagliato e uno corretto, il verdetto della revisione e gli altri strumenti che lo segnalano. L'id e' quello del report (bastano i primi 8 caratteri; `tcv findings.list` li elenca).

Le pagine delle regole sono dati di TCV (`src/tcv/regole/<strumento>.pagine.toml`, 752 pagine): tutte le regole interne di TCV, una pagina generica per gli strumenti aggiunti come plugin e le piu' frequenti degli strumenti esterni (bandit e le regole S di ruff che dicono la stessa cosa, ruff, opengrep, zizmor, actionlint, gitleaks, eslint, mypy, PSScriptAnalyzer, clippy, shellcheck, osv-scanner, trivy, pip-audit...), con una pagina generica per le regole di uno strumento che non ne hanno una propria. Sui report veri dei progetti seguiti il 99% dei risultati ha la sua pagina. Il report HTML ci rimanda da ogni risultato, `tcv spiega` le usa, `tcv regola` le mostra; per un'AI: `rules.list`, `rules.read`, `findings.explain`. Ogni pagina ha il suo testo italiano e, accanto, quello inglese (`titolo_en`, `significa_en`, `perche_en`, `correggi_en`), mostrato con `--lang en`; in inglese anche i commenti e le righe di testo degli esempi sono tradotti (`src/tcv/regole/esempi.en.toml`, una riga per commento, valida in tutte le pagine).

### Confronto tra due versioni: `tcv confronta`

```
tcv confronta v0.8.3 v0.8.4             # due tag (o commit, o rami) del progetto nella cartella corrente
tcv confronta HEAD~10                   # dieci commit fa contro l'ultimo
tcv confronta C:\vecchia C:\nuova       # due cartelle
tcv confronta v1 --only bandit,secrets --path C:\progetti\bot --out C:\temp\confronto
```

Ogni versione Git si verifica in un clone provvisorio (`git clone --shared` e poi il checkout del commit), che alla fine si cancella: la cartella del progetto, le sue modifiche non salvate e i suoi worktree non cambiano. La seconda versione si confronta con la prima come con `--baseline`: problemi nuovi (peggiorato), risolti (migliorato), punteggi e conteggi per gravita' prima e dopo, in `confronto.html`, `confronto.md` e `confronto.json`. Gli strumenti che eseguono codice del progetto restano spenti, salvo `--fidato`.

### Riverificare mentre si scrive: `tcv scan --watch`

```
tcv scan . --watch                      # Ctrl+C per fermare
tcv scan . --watch --only bandit,secrets --intervallo 5
```

Resta acceso e ogni due secondi guarda data e dimensione dei file del progetto (niente dipendenze nuove); quando un file cambia aspetta che il salvataggio finisca e riverifica **solo i file toccati**, solo con gli strumenti veloci (gli stessi dell'hook prima del commit), stampando i risultati con la pagina della loro regola (`tcv regola bandit/B301`: cosa significa, perche' e' un problema, come si corregge). Non scrive report ne' storico: per `tcv spiega <id>` serve una verifica normale.

### Andamento nel tempo

Ogni `tcv scan` aggiunge una riga a `.tcv-history.jsonl` nel progetto (punteggi, risultati per gravita', commit Git, strumenti eseguiti). `tcv dashboard` o `--format dashboard` produce `dashboard.html`: grafici dei punteggi e dei risultati per gravita', variazioni rispetto alla scansione precedente, regole piu' frequenti. Il file e' autonomo e si apre anche senza connessione. `--no-history` esclude una scansione dallo storico. Tenere `.tcv-history.jsonl` nel repository permette di conservare lo storico tra computer diversi.

### Dipendenze e licenze

Lo strumento `dependencies` legge `requirements*.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `package-lock.json`, `Cargo.lock` e `go.mod`, e segnala:

| Controllo | Perche' conta |
|---|---|
| Licenze GPL/AGPL/SSPL | se il programma viene venduto o distribuito, possono obbligare a pubblicarne il codice |
| Licenze non commerciali | vietano la vendita |
| Nomi a una lettera da un pacchetto famoso (`reqests`) | errore di battitura o pacchetto malevolo |
| Pacchetti senza versioni da oltre 2 anni, versioni ritirate, pacchetti deprecati | solo con `[dependencies] online = true` (interroga PyPI e npm) |
| Pacchetti deprecati (da deps.dev) | gia' senza `online = true`: chi li mantiene dice di non usarli piu' |
| Versioni pubblicate da meno di 7 giorni | i pacchetti compromessi di solito vengono scoperti e ritirati nei primi giorni; le varianti per sistema e processore della stessa release (`@esbuild/win32-x64`...) sono una voce sola, quella del pacchetto principale |
| Pubblicatore cambiato tra le ultime due versioni | con `online = true`: un altro account ha pubblicato la versione nuova (succede anche nei furti di account) |
| Pacchetti con script di installazione (`hasInstallScript` nel package-lock) | eseguono codice durante `npm install`: nota informativa |

Il dettaglio dello strumento dice quante dipendenze hanno una provenienza firmata (SLSA o attestazioni di npm).

Con `[dependencies] online = true`, per le **dipendenze dirette** (quelle scritte dal progetto) che deps.dev conosce:

| Controllo | Perche' conta |
|---|---|
| Progetto in quarantena su PyPI (critical) | e' lo stato dei pacchetti sospetti di malware |
| Progetto archiviato o deprecato su PyPI (medium) | non riceve piu' correzioni |
| Repository poco mantenuto (low): OpenSSF Scorecard sotto 3, o nessuna attivita' negli ultimi 90 giorni | le correzioni future potrebbero non arrivare |
| Nome simile a un pacchetto scaricato almeno 100 volte di piu' (medium) | un pacchetto finto con un nome a un errore di battitura (`loadash` per `lodash`) |

A deps.dev vanno solo nomi e versioni di pacchetti pubblici, mai nomi di repository privati o codice. Le risposte restano nella cache di TCV (7 giorni per Scorecard, 30 per i nomi simili).

Gli **avvisi di sicurezza** delle dipendenze (osv-scanner, trivy, pip-audit) scendono di un gradino quando il pacchetto serve solo a costruire o collaudare il programma (dipendenze di sviluppo nel lockfile: non arriva a chi lo usa; Electron resta com'e' perche' viaggia con l'app), quando una dipendenza diretta non viene mai importata dal codice, e quando osv-scanner dice che la funzione vulnerabile non viene mai chiamata. Se un avviso e' solo nelle dipendenze di sviluppo **e** il difetto e' di tipo blocco o rallentamento (CWE-400, 770, 1333 ReDoS, 835, 674, 1050, 407 e simili, o un vettore CVSS senza danni a riservatezza e integrita'), scende a info: al massimo si ferma uno strumento sul computer di chi sviluppa.

Per **Rust e Go**, senza compilare: se il record OSV dice quali funzioni sono colpite (`affects.functions` di RustSec) o quali pacchetti Go (`imports`), e nessun file `.rs` o `.go` del progetto li nomina, l'avviso di una dipendenza diretta scende di un gradino (mai sotto low), con la nota che e' una stima. Se osv-scanner ha gia' seguito le chiamate vale la sua analisi.

**Quanto e' probabile un attacco vero.** Con `[dependencies] online = true` (mai con `--untrusted`) TCV chiede due fonti pubbliche per gli avvisi con un id CVE, mandando solo gli id:

- **EPSS** di FIRST (https://www.first.org/epss/, dati da `api.first.org`): la probabilita' che la CVE venga usata in un attacco nei prossimi 30 giorni. Sopra il 10% l'avviso sale nell'ordine con una nota («Probabilita' di un attacco nei prossimi 30 giorni: 34%»); sotto l'1% (e non nel KEV) scende di poco nell'ordine, mai di gravita'.
- Il catalogo **KEV** di CISA (Known Exploited Vulnerabilities, https://www.cisa.gov/known-exploited-vulnerabilities-catalog, licenza CC0): le CVE gia' sfruttate davvero. Si scarica il file intero e si cerca qui. Un avviso nel catalogo sale ad almeno high e in cima all'ordine, con la nota «Gia' sfruttata davvero (catalogo CISA KEV, dal ...)», piu' «usata anche dai ransomware» quando CISA lo dice.

I due valori compaiono nei dettagli del risultato, nelle etichette del report HTML e nella vista `risultati` (`epss`, `kev`). Cache di 24 ore.

**Un aggiornamento per pacchetto.** Il report HTML e quello Markdown raggruppano gli avvisi della stessa versione di un pacchetto: «lodash 4.17.20: 4 avvisi, aggiornare a 4.18.0 li chiude tutti». Per un'AI: `findings.list group=true`.

**Accettare un rischio.** Oltre a `[[suppress]]` in `.tcv.toml` (con `fino_alla_correzione = true` la soppressione decade da sola quando esce una versione corretta), TCV legge le eccezioni scritte per osv-scanner in `osv-scanner.toml`:

```toml
[[IgnoredVulns]]
id = "GHSA-xxxx-xxxx-xxxx"
effectiveUntil = 2027-03-31
reason = "la funzione colpita non e' usata"
```

Valgono anche per gli stessi avvisi trovati da trivy e pip-audit, per i file della stessa cartella; dopo la data l'avviso torna con una nota.

**Dove gira il programma.** Con `[contesto] esposto = "locale"` in `.tcv.toml` (un programma che non risponde alla rete: un'app desktop, uno strumento da terminale), gli avvisi delle dipendenze attaccabili solo dalla rete (CVSS `AV:N`) e i percorsi dei dati che partono da una richiesta web (`flow`) scendono di un gradino con la nota; `esposto = "internet"` lascia tutto com'e'.

**VEX.** `--format vex` (o `findings.export formats=vex`) scrive `tcv-report/report.openvex.json` in formato OpenVEX: gli avvisi delle dipendenze giudicati falsi positivi in una revisione e quelli in cui la funzione vulnerabile non viene mai chiamata o la dipendenza non viene mai importata, come `not_affected` con la giustificazione. Le stime (Rust e Go senza compilare, solo sviluppo, contesto) restano fuori. Altri strumenti lo leggono e smettono di mostrare quegli avvisi, per esempio trivy:

```
trivy fs --vex tcv-report/report.openvex.json .
```

**Controllare un pacchetto prima di installarlo.** `tcv exec dependencies.check package=npm:nome@versione` (anche `pypi:`, `cargo:`, `golang:`, `nuget:`, `maven:`; senza `@versione` quella che si installa oggi) chiede a OSV le vulnerabilita' e i pacchetti malevoli (id MAL- o CWE-506) e a deps.dev l'eta' della versione, lo stato, lo Scorecard e i nomi simili, e risponde con un verdetto: `no`, `attenzione` o `ok`, con i motivi. Manda solo nome e versione del pacchetto. I lockfile ritoccati (pacchetti scaricati da fuori del registro ufficiale, impronte di integrita' tolte) li controlla invece, senza rete, lo strumento `supplychain`, anche nell'hook di commit quando un lockfile cambia.

**Lockfile e indici.** `supplychain` segnala anche i pacchetti di `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `uv.lock` e `poetry.lock` scaricati da fuori del registro ufficiale (http: high; un altro sito: medium; git: low), le voci senza impronta di integrita' quando le altre ce l'hanno, `--extra-index-url` in requirements, `pip.conf`, Dockerfile e workflow (rischio di dependency confusion: pip prende la versione piu' alta fra gli indici) e `--index-url` verso un indice diverso da PyPI. E la regola `dipendenze-senza-attesa`: pnpm, npm, uv, bun o Dependabot senza un tempo d'attesa per le versioni appena uscite (low; info con pnpm 11 e successivi, che aspettano gia' un giorno); `tcv fix` aggiunge la riga dei 7 giorni. I lockfile dentro cartelle di collaudi ed esempi non contano.

Le licenze Python vengono lette dai pacchetti installati nel Python del progetto: quelli non installati risultano "licenza sconosciuta" nei dettagli dello strumento. `--format sbom` produce l'inventario completo in formato CycloneDX.

### Errori di logica

L'analisi statica classica cerca vulnerabilita'; gli errori di logica richiedono altro. THE CODE VERIFIER combina:

| Controllo | Esempio di errore trovato |
|---|---|
| `logic` | `s.strip()` su una riga da sola (non fa nulla), `if prezzo == 0.1`, `orders.remove(o)` dentro `for o in orders` |
| `ruff` (regole aggiunte) | `except: pass` che nasconde i fallimenti, `datetime.now()` senza fuso orario, task asyncio persi, `__eq__` senza `__hash__`, rami `if`/`else` identici |
| `pyright` (su richiesta) | `"get" is not a known attribute of "None"`, variabili forse non assegnate, nomi non definiti |
| `clippy` (crash) | `unwrap()` su un valore che puo' mancare, `panic!` lasciato nel codice |
| `copertura` | la funzione piu' complicata del file non e' mai eseguita dai collaudi |
| `tests` (opzionale) | test che falliscono; funzioni complesse che nessun test esegue mai |
| `mutazioni` (su richiesta) | `if saldo > 0` diventato `if saldo >= 0` e i collaudi passano lo stesso |

Il gruppo di regole ruff e' stato scelto provando ogni famiglia su quattro progetti veri: entrano solo le regole che li' trovavano difetti veri. Restano fuori `BLE001` (41 `except Exception` voluti e registrati), `PLR0124` (12 controlli `x != x` per i NaN), `PLW2901`, `PLW1510`, `RUF012`, `PERF401` e le regole di stile.

`mutazioni` e' il modo piu' diretto di misurare quanto valgono i collaudi, ma esegue la suite centinaia di volte: e' spento di default, non parte mai con `--untrusted` e lavora su una copia del progetto nella cartella provvisoria di TCV (mutmut e Stryker scrivono accanto al codice). Si chiede per nome:

```
tcv scan . --only mutazioni
```

oppure con `[mutation] enabled = true` (e `timeout`, in secondi). Servono mutmut nel Python del progetto o Stryker tra le sue dipendenze. Ogni risultato e' una funzione (Python) o un file (JS/TS) con le mutazioni sopravvissute; il dettaglio dice quante su quante sono state scoperte.

`tests` esegue la suite del progetto: e' **disattivato di default** perche' i test eseguono il codice (per un bot di trading possono contattare broker o API). Per abilitarlo:

```toml
[tests]
enabled = true
command = ["pytest", "-q", "tests/unit"]   # facoltativo, default: pytest -q
```

Usa il Python del progetto (`.venv`, `venv` o `env` se presenti) e, se installato, `coverage` per sapere quali funzioni non vengono mai eseguite.

### Codice da semplificare (`semplifica`)

Trova il codice che si puo' scrivere molto piu' corto e mostra il prima, il dopo e quante righe si risparmiano. Parla solo quando ne spariscono almeno tre, contate sul «dopo» gia' impaginato con la lunghezza di riga del progetto, e quando il «dopo» si legge meglio. Ogni punto ha un livello: `safe` (stesso risultato), `check` (c'e' una cosa da controllare, scritta a parole) o `idea` (solo uno schema).

| Regola | Cosa trova |
|---|---|
| `any-all`, `first-match` | cicli che rispondono si' o no, o che cercano il primo che va bene: `any`, `all`, `in`, `next` (in JavaScript `some`, `every`, `find`) |
| `comprehension` | cicli che riempiono una lista, un insieme o un dizionario (`filter`, `map`; in PowerShell il `+=` dentro un `foreach`) |
| `sum-count`, `group-by`, `stdlib` | somme, conteggi, massimi, gruppi e doppioni fatti a mano: `sum`, `max`, `Counter`, `setdefault`, `dict.fromkeys` |
| `lookup-table`, `repeated-lines` | una fila di `if` o uno `switch` di soli valori che e' una tabella; cinque o piu' istruzioni uguali tranne i valori |
| `with-close`, `promise-wrapper` | `try`/`finally` che chiude un file; `new Promise` attorno a una promessa che c'e' gia' |
| `clippy-rewrite` | Rust: i suggerimenti di clippy che tolgono almeno tre righe, dalla stessa esecuzione di sempre |
| `twin-functions` | la stessa funzione scritta in piu' posti del progetto, uguale a meno dei nomi delle variabili o di tre valori: dice quale tenere e dove |

Non sono errori: stanno in un gruppo a parte («Si puo' semplificare», `simplify` in `summary.read` e `tcv findings.list bucket=simplify`, dal risparmio piu' grande), non entrano nei quattro numeri e non cambiano il voto. Nei report c'e' una sezione breve con i dieci che tolgono piu' righe. TCV non esegue mai il codice del progetto per provarli: che prima e dopo diano lo stesso lo provano i collaudi di TCV, su codice scritto apposta.

Le riscritture pronte sono anche in `fixes.list` (`semplifica/<regola>`), ma non si applicano mai con «tutte»: solo per id (`tcv fixes.apply fixes=<id>`) o per regola (`rules=semplifica/any-all`, `tcv fix --only semplifica/any-all`). Dopo ogni cambio il file deve ancora leggersi e il punto sparire, altrimenti quella riscrittura si annulla. `tcv prompt.build activity=simplify` prepara la richiesta per Claude Code, anche per un punto solo (`findings=<id>`).

### Prove dal vivo: `tcv dast`, `tcv fuzz` e `tcv api` (solo su richiesta)

Le altre analisi leggono i file; queste fanno girare qualcosa, quindi partono solo quando le si chiede e mai da sole in una scansione. I risultati entrano nel report del progetto (`tcv-report/`), al posto di quelli della prova precedente dello stesso tipo; lo storico non cambia.

- **`tcv dast <indirizzo>`** (comando `scans.dast`): [ZAP](https://www.zaproxy.org/docs/docker/baseline-scan/) visita il sito per qualche minuto (`--minuti`, default 1) e guarda le risposte senza attaccarlo (scansione *baseline*, passiva): intestazioni di sicurezza mancanti, cookie senza `Secure` o `HttpOnly`, informazioni di troppo negli errori. Gira nell'immagine Docker ufficiale `ghcr.io/zaproxy/zaproxy:stable`: senza Docker lo dice e non fa niente. Per un sito sul proprio computer (`http://localhost:3000`) TCV fa vedere a Docker il computer con `host.docker.internal`. Solo siti propri: anche una visita passiva lascia tracce nei log di chi la riceve. `--mostra` scrive il comando senza lanciarlo.
- **`tcv fuzz <modulo:funzione>`** (comando `scans.fuzz`): [atheris](https://github.com/google/atheris) chiama per `--secondi` (default 60) una funzione Python che legge dati (un parser, un lettore di file) con testi costruiti apposta per farla sbagliare, in un processo a parte (`--ingresso bytes` se la funzione riceve byte invece di testo; default `testo`). Un'eccezione diversa da quelle previste per un dato sbagliato (`--attese`, default `ValueError`), un blocco o la memoria esaurita diventano un risultato, con il punto del codice e il dato che lo provoca salvato in `tcv-report/fuzz/`. Esegue il codice del progetto: mai con `--untrusted`. atheris non gira su Windows: TCV lo dice e consiglia WSL, Linux o macOS (`pip install atheris` nell'ambiente del progetto).
- **`tcv api <schema>`** (comando `scans.api`): [Schemathesis](https://schemathesis.readthedocs.io/) legge lo schema OpenAPI di un'API **gia' avviata** (`http://127.0.0.1:8000/openapi.json`, oppure un file del progetto con `--indirizzo`) e le manda richieste costruite dallo schema, anche sbagliate apposta (`--esempi` per operazione, default 50; `--minuti`, default 5). Diventano risultati dello strumento `api`: errori del server (500), risposte che non rispettano lo schema, operazioni protette che rispondono anche senza credenziali, risorse cancellate che si leggono ancora, dati non validi accettati, stati e formati non documentati; nelle note c'e' il comando `curl` che lo riproduce. TCV non avvia l'app. Le richieste possono scrivere o cancellare dati: solo un'app propria in prova; un indirizzo che non e' `localhost` vuole `--remoto`. Con `--solo-lettura` manda solo richieste GET: nessuna prova puo' creare, cambiare o cancellare dati (utile su una copia dell'app con una cartella dati vuota). Mai con `--untrusted`. Schemathesis e' un programma a parte: `pip install schemathesis` in un ambiente suo (TCV lo cerca sul PATH e in `<cartella degli strumenti>/schemathesis/venv`); senza, il comando dice come installarlo. Provato su un'app FastAPI con due errori messi apposta: trovati tutti e due, piu' un 400 davvero non documentato.

### Revisione assistita

Gli strumenti non sanno se una segnalazione e' reale nel tuo contesto. La revisione serve a deciderlo una volta, in modo che resti valida finche' il codice non cambia.

1. `tcv scan . --format json,html,review` produce anche `review.md`: ogni risultato da rivedere con il suo id, il codice attorno e il formato della risposta.
2. Una persona o un assistente IA lo legge e scrive i verdetti in un file JSON:

```json
{"reviews": [
  {"fingerprint": "9e6e6d85fcb3643534d0", "verdict": "false_positive",
   "reason": "col e' verificato contro l'elenco fisso ALLOWED; il valore passa come ?"},
  {"fingerprint": "2f6e1bb3742adc6631b2", "verdict": "confirmed", "severity": "high",
   "reason": "la variabile d'ambiente entra nel testo della query",
   "fix": "conn.execute(\"SELECT ... WHERE s = ?\", (sym,))"}
]}
```

3. `tcv review apply verdetti.json` li salva in `.tcv-reviews.json` nel progetto (da tenere nel repository; `--project <cartella>` per un progetto che non e' la cartella corrente).
4. Dalla scansione successiva i falsi positivi sono soppressi con il motivo, i confermati mostrano la correzione proposta e il report indica quanti risultati restano da rivedere.

Se il codice segnalato cambia, il suo id cambia e il risultato torna da rivedere. Verdetti: `false_positive`, `confirmed`, `uncertain`; il motivo e' obbligatorio.

### Revisione automatica con Claude

`tcv review auto` fa i passi 2 e 3 da solo: per ogni file con risultati da rivedere manda a Claude i risultati e il codice del file con i numeri di riga, e salva i verdetti (revisore `claude:<modello>`) come quelli scritti a mano.

```bash
pip install "the-code-verifier[ai]"        # il pacchetto anthropic, solo per le funzioni con Claude
ant auth login                             # oppure: export ANTHROPIC_API_KEY=...
tcv review auto . --estimate               # cosa verrebbe inviato e quanto costerebbe, subito e con la Batch API
tcv review auto . --limit 30               # di default solo critical, high e medium
tcv review auto . --tool bandit --path-prefix src/   # solo i risultati di bandit nei file sotto src/
tcv review auto . --jobs 8                 # richieste contemporanee (default 4)
tcv review auto . --batch                  # meta' prezzo, risposte entro 24 ore: rilanciarlo per ritirarle
tcv review auto . --batch --attendi 30     # come sopra, aspettando fino a 30 minuti
tcv scan .                                 # il report con i verdetti applicati
```

- **Cosa esce dal computer**: il codice dei file con risultati da rivedere. Le righe in cui c'e' una password o una chiave vengono oscurate prima dell'invio e i risultati sui segreti non vengono mai inviati.
- **Quanto costa**: una richiesta per file (fino a 25 risultati ciascuna), con il modello predefinito `claude-opus-5-6`; `--estimate` mostra la stima (grossolana: il ragionamento del modello non si conosce prima), il comando stampa il costo reale. Per spendere meno: di default solo `critical`, `high` e `medium` (`--min-severity low` per tutti); la parte fissa del prompt e' in cache, e il codice di un file diviso in piu' richieste anche (dalla seconda costa il 5% del prezzo d'ingresso); con `--batch` le richieste passano dalla Batch API, che costa la meta'. Il lotto inviato si ricorda in `tcv-report/claude-batch.json`: lo stesso comando, rilanciato, ritira i verdetti; finche' e' in corso non se ne manda un altro. `--model` e `--effort` cambiano modello e ragionamento.
- **Conservazione dei dati**: Claude Opus 5.6 richiede che l'organizzazione Anthropic conservi i dati 30 giorni; con zero data retention usare `--model claude-opus-5-5`.
- **Fiducia**: Claude riceve l'istruzione di trattare il codice come dato e di rispondere `uncertain` quando gli manca il contesto, ma un progetto scritto apposta potrebbe provare a ingannarlo con dei commenti. Per un progetto non fidato i risultati `high` e `critical` vanno riletti a mano (`tcv verdicts.list` mostra il revisore di ogni verdetto).
- Se il modello rifiuta una richiesta, l'API la riprova da sola su un altro modello (`fallbacks`, non con la Batch API); un file che fallisce non ferma gli altri.
- **Falsi positivi**: per ogni risultato c'e' anche la domanda a parte «e' un falso positivo?» (certo, probabile, no). `false_positive` vale solo con «certo», gli altri diventano `uncertain`: un problema vero scartato costa piu' di uno da rileggere. La richiesta porta l'affidabilita' della regola (la fiducia di TCV, la confidenza dello strumento) e i verdetti gia' dati sulla stessa regola, in questo progetto e negli altri.
- **Modello locale**: `[ai] fornitore = "locale"` (o `TCV_AI_FORNITORE=locale`) fa scrivere verdetti e correzioni (`tcv fix --ai`) a un modello sul computer, con un server compatibile con OpenAI come llama-server. Indirizzo e modello in `[ai] indirizzo` e `[ai] modello` (predefiniti `http://127.0.0.1:8091/v1` e `Qwen3.5-9B`). Niente esce dal computer, costo zero, niente Batch API, una richiesta alla volta; il revisore dei verdetti diventa `locale:<modello>`. Solo indirizzi di questo computer: `[ai] solo_locale = false` per un server su un altro computer, mai con un progetto non fidato. `tcv chiedi` con il fornitore locale si rifiuta. TCV non accende il server: se e' spento il comando si ferma e lo dice.
- **Triage dei risultati nuovi**: `tcv review auto . --nuovi --batch` (o il comando `verdicts.triage`, o da Python `tcv.autoreview.triage(cartella)`) giudica solo i risultati nuovi rispetto alla scansione prima, nel modo piu' economico: e' il passo da mettere dopo una verifica pianificata.

### Domande sui risultati: `tcv chiedi`

```bash
tcv chiedi "quali problemi gravi ci sono nei file di rete?"
tcv chiedi "cosa devo sistemare prima del rilascio?" --progetto C:\progetti\app
tcv chiedi "..." --estimate                # quanto costerebbe, senza inviare
```

Claude non riceve il report intero: ha cinque funzioni che girano sul computer e gli danno solo cio' che serve alla domanda (cercare e contare i risultati con dei filtri, leggerne uno per intero, il riassunto della scansione, una query SQL in sola lettura sulle viste di `tcv py`). Ad Anthropic vanno la domanda e cio' che le funzioni restituiscono: messaggi, percorsi, note e poche righe di codice attorno ai risultati, mai quelle dei segreti. La risposta cita i risultati con file, riga e id; in fondo ci sono richieste fatte e costo. Lo stesso dal registro: `tcv exec findings.ask question="..."`.

### Correzioni scritte da Claude, provate prima: `tcv fix --ai`

```bash
tcv fix . --ai --dry-run                   # quali problemi manderebbe e quanto costerebbe
tcv fix . --ai                             # chiede conferma prima di inviare e prima di applicare
tcv fix . --ai --risultati 9e6e6d85 --collaudi    # un risultato preciso, con i collaudi del progetto
```

Per i problemi confermati dalla revisione (o `critical` e `high` non giudicati falsi positivi) Claude scrive la correzione piu' piccola. TCV la prova in una **copia provvisoria** del progetto, mai nella cartella vera: applica le modifiche (sostituzioni esatte: un pezzo che non c'e' o c'e' due volte la fa scartare), controlla che il codice Python si legga ancora, riverifica il file con gli strumenti che avevano segnalato il problema e con quelli di base (segreti, percorsi dei dati, logica; bandit e ruff per Python) e la tiene solo se il problema sparisce e non ne compaiono di nuovi. Un commento che zittisce lo strumento non conta come correzione. Con `--collaudi` (o `[tests] enabled = true`) lancia anche i collaudi del progetto nella copia, prima e dopo: devono passare; mai con `--untrusted`. Le correzioni che passano compaiono come diff con l'esito della prova e si applicano dopo conferma, solo se il file non e' cambiato nel frattempo. Le proposte restano in `tcv-report/correzioni-ai.json` (comandi `fixes.propose_ai`, `fixes.list_ai`, `fixes.apply_ai`). Segreti e dipendenze non si mandano: hanno le loro correzioni (`tcv fix`).

- **Nuovi tentativi**: quando la prova scarta una correzione, il motivo torna a Claude, che riprova; al massimo 3 richieste per file (`fixes.propose_ai attempts=1` per una sola). La stima dice anche il costo massimo con tutti i tentativi.
- Una correzione si scarta anche se **cancella codice** (oltre 40 righe tolte, piu' di 12 in meno, funzioni, classi o `return` spariti) o importa un pacchetto che il progetto non ha.
- Con `--collaudi` i collaudi pytest si confrontano **uno per uno**: devono passare quelli che passavano prima (uno gia' rotto non ferma la correzione). Le correzioni in JavaScript e TypeScript si riverificano anche con ESLint e tsc.

### Soppressioni nel codice

```python
sql = f"SELECT {col} FROM t WHERE id = ?"  # tcv: ignore[B608] colonne da elenco fisso, valori parametrizzati
```

Il commento vale per la sua riga o, se sta da solo su una riga (senza codice davanti), per quella sotto: `x = f()  # tcv: ignore[...]` non copre la riga dopo. Accetta id della regola, CWE (`CWE-89`), nome dello strumento o `*`. Vale anche per lo stesso problema segnalato da un altro strumento sulla stessa riga: `B608` copre `S608` di ruff e `formatted-sql-query` di Opengrep, `B102` copre `exec-detected`, `B310` copre `dynamic-urllib-use-detected`, e cosi' via (l'elenco e' `EQUIVALENTI` in `src/tcv/enrich.py`). **Il motivo e' obbligatorio**: senza motivo il commento viene ignorato e segnalato. Una scadenza nel motivo, `(fino al 2027-03-31)` o `(fino alla 2.0)`, fa tornare l'avviso dopo quella data o versione.

Le soppressioni di `.tcv.toml`, i commenti `tcv: ignore` e i verdetti con una scadenza (`scade` nel verdetto, `tcv exec verdicts.add ... expires=2027-03-31`) che arriva **entro 10 giorni** sono elencati nel riquadro «Scadono entro 10 giorni» del report, nel dettaglio del progetto nel cruscotto e in una nota di `tcv status` (su stderr: le righe di status restano quelle fisse di THE COMMAND). Un verdetto scaduto non vale piu': il risultato torna da rivedere, con una nota.

### Eta' dei problemi, SLA e problemi tornati

Ogni risultato porta il giorno in cui e' comparso la prima volta (`prima_vista`), che resta da una scansione all'altra; `report.json` tiene anche le impronte dei problemi spariti (per 400 giorni) con il giorno in cui sono spariti. Un problema dello strumento che questa volta non ha girato, o di un file fuori da una scansione parziale, non «sparisce».

- **SLA**: un problema di sicurezza che conta nel punteggio ha tanti giorni per essere corretto, secondo la gravita' (`[sla]`: critical 7, high 30, medium 90, low 180; `0` = nessuna scadenza). Report e cruscotto scrivono «scade il ...» o «fuori SLA da N giorni»; la carta «Fuori SLA» compare in cima al cruscotto quando ce ne sono. Il gate fallisce solo se lo si chiede: `[gate] fail_on_sla = true` o `--fail-on-sla`. Con le notifiche su Telegram gia' configurate, il giorno prima della scadenza arriva un avviso (una volta per problema; `[sla] avvisa = false` lo spegne). Il rapporto settimanale dice il tempo medio di correzione per gravita' dei problemi spariti in settimana.
- **Problemi tornati**: un problema che c'era, era stato corretto e ricompare e' «tornato» (`novita` = `tornato` nel report e nelle domande sui dati, `returned` nel confronto): pesa in priorita' come un nuovo, fa fallire `only_new` come un nuovo, e ha la sua sezione nei rapporti per le chat, nel rapporto settimanale e nel cruscotto.

### Variabili segrete e strumenti lanciati

Gli strumenti che TCV lancia (e i collaudi, i build script, i plugin) non ricevono le variabili d'ambiente con un nome da segreto (`*TOKEN*`, `*SECRET*`, `*PASSWORD*`, `*_KEY`, `*_PAT`, `AWS_*`, `DATABASE_URL`...) ne' quelle il cui valore ha la forma di un segreto noto (un token di GitHub, una chiave AWS, un URL con la password): uno strumento o un plugin del progetto non le puo' leggere ne' mandare altrove. Restano PATH, cartelle, proxy e le variabili normali. Ogni strumento riceve solo quelle che gli servono, per nome: `GH_TOKEN`/`GITHUB_TOKEN` a `gh` e a git per i repository privati (`tcv progetti`, `tcv fix --pr`) e a zizmor online, `GITHUB_TOKEN` a lychee con la rete accesa, `TRIVY_*` a trivy. Se ai collaudi del progetto serve una variabile segreta, si nomina in `.tcv.toml`: `[ambiente] passa = ["DATABASE_URL"]` (mai con `--untrusted`).

### Report da condividere

Estratti di codice, messaggi, note e percorsi dei dati nei report (JSON, HTML, Markdown, SARIF, `review.md`) passano per le regole di `secrets`: un segreto che compare li' diventa `ghp_***` (i primi caratteri e basta). `tcv scan --senza-percorsi` (o `tcv exec findings.export no_paths=true`, che scrive in `tcv-report/condividi/`) toglie anche i percorsi assoluti: in `report.json` `root` diventa il nome della cartella, nel SARIF sparisce `originalUriBaseIds`.

### Report da leggere o stampare: `report.txt` e `report.pdf`

Ogni scansione che scrive `report.json` (`tcv scan`, `tcv verifica`, `scans.run`, `projects.verify`, il giro di ogni notte) scrive accanto anche `report.txt` e `report.pdf`, con tutto: intestazione, punteggi e conteggi, cosa fare per primo, strumenti eseguiti, mancanti e falliti, ogni risultato attivo per gravita' (strumento e regola, file e riga, messaggio, CWE, percorso dei dati, verdetto e motivo, come si corregge), poi i soppressi in breve e i risolti. Stessa protezione dei segreti degli altri report, nella lingua in uso. Il PDF lo scrive TCV da solo (A4, font standard, nessuna libreria in piu'): 3000 risultati in meno di un secondo. `tcv exec report.write` li riscrive dal `report.json` (per esempio dopo aver cambiato lingua), `tcv exec report.read` dice dove sono. `projects.verify` scrive anche `riepilogo.txt` e `riepilogo.pdf` di tutti i progetti, accanto al cruscotto.

### Verdetti condivisi tra progetti

Un verdetto «falso positivo» dato in un progetto (`tcv review`, `.tcv-reviews.json`) insegna lo schema: stesso strumento, stessa regola, stessa riga di codice. Lo stesso codice negli altri file e negli altri progetti seguiti diventa «probabile falso positivo» (un gradino in meno e la nota con il progetto e il motivo del verdetto; mai nascosto). Gli schemi stanno in `verdetti-condivisi.json` nella cartella di TCV (`tcv exec verdicts.shared` li elenca); i segreti e le dipendenze non si imparano.

## Strumenti tuoi: i plugin

Un programma che scrive i suoi risultati in SARIF o in un JSON semplice diventa uno strumento di TCV con un file TOML, senza toccare il codice di TCV: si mette nella cartella dei plugin (vale per tutti i progetti) o in `.tcv.toml` come `[[plugin]]` (solo per quel progetto, e solo se fidato). La guida, con un esempio che funziona (`esempi/plugin/`), e' in [PLUGIN.md](PLUGIN.md).

## Estensione per VS Code

La cartella `vscode/` contiene un'estensione che lancia `tcv scan` sul file salvato, solo quello e con gli strumenti veloci dell'hook dei commit (qualche secondo), e mostra i risultati come avvisi nell'editor, con la gravita' e il link al report; la verifica completa (il file aperto, i file cambiati, tutto il progetto, con tutti gli strumenti) e' a comando. Trova TCV anche senza pip: il `tcv.cmd` del repository nel PATH, sul Desktop, in `source\repos` o nella cartella scritta nella skill di Claude Code, avviato come fa lui (il Python di `.venv`, senza shell); oppure `tcv.comando` = il percorso di `tcv.cmd`. Si costruisce con `npm ci --ignore-scripts && npm run pacchetto` dentro `vscode/` e si installa il `.vsix` da VS Code (Estensioni > ... > Installa da VSIX). In un workspace non attendibile usa sempre `--untrusted`. Lancia tcv da una cartella provvisoria e non lo cerca mai nella cartella aperta: un `tcv.exe` messo nel progetto non parte. Dettagli e impostazioni in [vscode/README.md](vscode/README.md).

## Integrazione con GitHub e Git

### Azione per i workflow

Nei tuoi altri repository:

```yaml
# .github/workflows/tcv.yml
name: Verifica codice
on: [push, pull_request]
permissions:
  contents: read
  pull-requests: write   # per il commento sulle pull request
jobs:
  tcv:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5
        with:
          persist-credentials: false
      - uses: Z0CC0/THE-CODE-VERIFIER@v1.2.2   # una versione rilasciata, mai @main (tcv ci installa la blocca allo SHA del suo commit)
        with:
          fail-on: high              # facoltativo: fa fallire il job
          extra-tools: semgrep,pip-audit
```

Il checkout e' bloccato allo SHA del commit (con il tag in un commento) e non lascia il token nella cartella; TCV a una versione rilasciata, mai a `@main`, che cambia a ogni commit. `tcv ci installa` scrive un workflow completo con anche TCV bloccato allo SHA (vedi sopra).

Nelle pull request da fork conviene `untrusted: true` con `changed: ${{ github.event.pull_request.base.sha }}`: configurazione, commenti `tcv: ignore` e verdetti valgono come sono nel ramo di destinazione, non come li cambia la pull request; `require: gitleaks` fa fallire il job se gitleaks non gira, `require: auto` se manca un motore di sicurezza previsto per i linguaggi del progetto (spento di suo).

Fa: installazione, scansione, riepilogo nella pagina del workflow, commento aggiornato sulla pull request, report come artifact, errori annotati sulle righe del codice. Uscite: `security` (vuota se il voto non e' valutabile), `security-state` (`full`, `partial`, `none`), `quality`, `active`, `report-dir`.

Questo repository e' pubblico: gli altri possono usare l'azione senza impostare niente.

### Hook prima del commit

```
tcv hook install              # blocca i commit con nuovi problemi di sicurezza >= high
tcv hook install --fail-on medium
tcv hook install --force      # sostituisce un hook pre-commit che c'e' gia'
tcv hook uninstall
```

L'hook lancia `tcv hook run`: gli strumenti veloci (anche `secrets`) sui file dell'area di stage, gitleaks su cio' che e' nell'area (`gitleaks git --staged`), solo le regole di Opengrep incluse in TCV. Se esiste `tcv-report/report.json`, blocca solo i problemi **nuovi** rispetto a quel report. Quando blocca scrive una riga per problema (file:riga, gravita', regola, messaggio) e solo `.git/tcv-hook/report.json`. Lo script usa il Python con cui e' stato installato, con `PYTHONPATH` verso la cartella di TCV e `-P` (un `tcv/` nel repository non viene importato al posto di TCV); `tcv hook install` prova prima che TCV parta, e se poi non parte l'hook scrive «TCV non parte: rilanciare tcv hook install». Per saltarlo una volta: `git commit --no-verify`. Il framework pre-commit usa la stessa verifica (`id: tcv`, voce `tcv hook run --fail-on high`).

### Hook per Claude Code: il controllo mentre Claude lavora

```
tcv claude hook install <progetto>               # solo in quel progetto: <progetto>/.claude/settings.local.json
tcv claude hook install <progetto> --scope user  # in tutti i progetti: ~/.claude/settings.json
tcv claude hook status <progetto>
tcv claude hook uninstall <progetto>             # (--scope user per l'altro)
```

Da installare solo se lo si vuole: dopo, ogni file che Claude Code modifica (Edit, Write, MultiEdit, NotebookEdit) viene controllato subito con gli strumenti veloci (gli stessi dell'hook dei commit), e se compaiono falle **nuove** Claude le riceve in poche righe accanto alla modifica (file:riga, gravita', regola, cosa fare) e le corregge; se non c'e' niente, silenzio. Nuove vuol dire che non c'erano prima della prima modifica di quel file nella sessione (un hook PreToolUse ne prende la linea di base, oppure usa `tcv-report/report.json` se e' piu' recente del file) e che non sono gia' state dette. Alla fine (hook Stop) TCV ricontrolla insieme i file cambiati nella sessione e, se restano falle di sicurezza nuove `high` o `critical`, lo dice a Claude una volta sola (mai quando Claude sta gia' continuando per un hook Stop: niente giri infiniti).

Ogni controllo ha un tetto di tempo (`--seconds`, 15 di default; Stop quattro volte tanto): oltre lascia stare senza bloccare, e un errore di TCV non ferma mai Claude. I gestori sono in forma exec (il Python di TCV e `src/tcv/claude_hook_avvio.py`, con `-P`): niente shell, vanno anche senza Git Bash. L'installazione unisce, non sostituisce: gli altri hook e le altre impostazioni restano come sono, rilanciarla aggiorna i percorsi senza doppioni, `uninstall` toglie solo i gestori di TCV. `.claude/settings.local.json` finisce in `.git/info/exclude`. Lo stato delle sessioni sta nella cartella di TCV (`claude-hook/`), mai nel progetto. Dal registro: `settings.install_claude_hook scope=project|user seconds=15`, `settings.remove_claude_hook`, `settings.read` (campo `claude_hook`).

## Configurazione per progetto (`.tcv.toml`)

File opzionale nella cartella del progetto analizzato:

```toml
[scan]
exclude = ["vendor/", "legacy/"]   # cartelle o glob da ignorare
disable = ["ruff"]                 # strumenti da non eseguire

[semgrep]
config = ["p/python", "regole/nostre.yml"]   # regole Opengrep/Semgrep (default: p/default)

[gate]
fail_on = "high"   # tcv scan esce con codice 1 se ci sono problemi di sicurezza >= high
only_new = true    # con --baseline, solo quelli nuovi

[complexity]
threshold = 15

[semplifica]
min_saved = 3       # righe da risparmiare perche' TCV proponga una riscrittura

[types]
pyright = true      # pyright anche se il progetto non lo configura

[links]
online = false      # lychee: true = controlla anche gli indirizzi internet

[todo]
days = 180          # TODO e FIXME piu' vecchi di cosi' si segnalano

[mutation]
enabled = false     # mutation testing (lento, esegue i collaudi)
timeout = 3600

[contesto]
esposto = "locale"  # "internet" o "locale": con locale gli avvisi attaccabili solo dalla rete e le richieste web di flow scendono di un gradino

[generale]
lingua = "en"       # lingua di messaggi e report: "en" (default) o "it"

[[suppress]]
rule = "B608"
path = "src/db.py"
reason = "i nomi di colonna vengono da un elenco fisso; i valori passano come ?"

[[suppress]]
rule = "GHSA-xxxx-xxxx-xxxx"
reason = "nessuna versione corretta pubblicata"
fino_alla_correzione = true   # decade da sola quando esce la versione corretta

[sla]
high = 14           # giorni per correggere un problema di sicurezza high (0 = nessuna scadenza)

[severita]
"ruff/E501" = "info"          # gravita' cambiata per regola ("strumento/regola", "regola" o "strumento/*")
```

`extends = "../comune.tcv.toml"` (prima di ogni sezione) parte da una configurazione comune: le chiavi del progetto valgono sopra, le soppressioni si sommano; `extends = "tcv:azienda"` usa `basi/azienda.tcv.toml` nella cartella di TCV. Le basi possono averne un'altra sopra (fino a 5, senza giri). Con `[severita]` il risultato tiene la gravita' originale e una nota che dice quale chiave l'ha cambiata.

Ogni soppressione richiede un `reason`, che compare nel report; `tool = "bandit"` la limita a uno strumento. Con `scade = "2027-03-31"` (o `scade = "2.0"`, una versione del progetto letta da pyproject.toml, package.json, Cargo.toml o dall'ultimo tag git) la soppressione vale fino a quella data o versione, poi l'avviso torna con una nota.

Altre sezioni: `[scan] timeout`, `[gate] fail_on_tool_error`, `fail_on_sla` e `require` (strumenti che devono girare per forza, come `--require`; `"auto"` = i motori di sicurezza previsti per i linguaggi del progetto), `[ambiente] passa`, `[gitleaks] online`, `[cache] enabled`/`ttl_hours`/`directory`, `[trivy] misconfig` (`"auto"`, `true`, `false`) e `immagini` (immagini Docker da analizzare), `[trufflehog] enabled` (verifica dei segreti, spenta di default), `[phpstan] level`, `[flawfinder] minlevel`, `[spotbugs] classes`/`findsecbugs_jar`, `[ai] fornitore`/`indirizzo`/`modello`/`solo_locale` (il modello locale, vedi la revisione automatica), `[generale] lingua` (vedi «Lingua»). Una sezione o una chiave sconosciuta (es. `fail_ob`) viene segnalata con un suggerimento, senza fermare la scansione: `tcv config . --strict` esce con 1 se ce ne sono.

### Variabili d'ambiente

Prevalgono su `.tcv.toml`; la riga di comando prevale su tutto. Un valore vuoto non conta.

| Variabile | Effetto |
|---|---|
| `TCV_FAIL_ON` | soglia del gate (`critical` ... `info`, oppure `none`) |
| `TCV_ONLY_NEW`, `TCV_FAIL_ON_TOOL_ERROR`, `TCV_FAIL_ON_SLA`, `TCV_CACHE`, `TCV_UNTRUSTED` | `true` / `false` |
| `TCV_JOBS`, `TCV_TIMEOUT` | strumenti in parallelo, secondi massimi per strumento |
| `TCV_EXCLUDE`, `TCV_DISABLE` | cartelle e strumenti in piu', separati da virgola |
| `TCV_AI_FORNITORE`, `TCV_AI_INDIRIZZO`, `TCV_AI_MODELLO` | chi scrive verdetti e correzioni (`anthropic` o `locale`), indirizzo e modello del server locale |
| `TCV_LANG` | lingua di messaggi, report e prompt (`it` o `en`, vedi «Lingua») |

### Progetti non fidati (`--untrusted`)

Analizzare un progetto puo' eseguirne il codice: `cargo clippy` lancia i build script, ESLint e RuboCop caricano configurazioni scritte in un linguaggio di programmazione, PHPStan e Psalm i bootstrap e i plugin, `dotnet build` i target MSBuild e i generatori di codice, `tests` la suite. E `.tcv.toml` stesso, se il progetto non e' tuo, potrebbe chiedere di eseguire un comando qualsiasi con `[tests] command`. Con `--untrusted` (o `TCV_UNTRUSTED=1`, o l'input `untrusted: true` dell'azione GitHub):

- il `.tcv.toml` del progetto **non si usa** se e' nel repository: una pull request non puo' alzare la soglia, aggiungere soppressioni o escludere cartelle. Vale la configurazione del ramo di destinazione (`--config-base RIF`, o il riferimento di `--changed`, letta con `git show`), oppure un file indicato (`--config-base percorso`), oppure un `.tcv.toml` scritto qui e non tracciato da Git, oppure `basi/base.tcv.toml` della cartella di TCV, oppure i valori predefiniti; il report e `tcv config` dicono quale;
- lo stesso per i commenti `tcv: ignore` (un commento vale solo se ne' la sua riga ne' quella segnalata sono state aggiunte o cambiate rispetto al ramo di destinazione: copiare sopra il codice nuovo un commento che c'era gia' altrove non basta; senza riferimento nessuno vale) e per i verdetti di `.tcv-reviews.json`;
- gli strumenti non leggono le configurazioni e i file da ignorare scritti nel progetto, ne' i commenti che spengono un avviso: TCV passa i suoi o l'opzione che li spegne. gitleaks senza `.gitleaks.toml`, `.gitleaksignore` e `gitleaks:allow`; trivy senza `.trivyignore` e `trivy.yaml`; osv-scanner senza `osv-scanner.toml` (e TCV non applica i suoi `[[IgnoredVulns]]` agli avvisi di trivy e pip-audit); bandit senza `.bandit` e `# nosec`; ruff senza la configurazione del progetto e `# noqa`; Opengrep/Semgrep senza `.semgrepignore` e `nosemgrep`; hadolint senza `.hadolint.yaml` e `# hadolint ignore=`; zizmor senza `zizmor.yml` e `# zizmor: ignore[...]`; shellcheck senza `.shellcheckrc`; vulture senza `[tool.vulture]`; flawfinder senza `flawfinder: ignore`; cppcheck senza `cppcheck-suppress`; golangci-lint senza `.golangci.yml`;
- `--require gitleaks,zizmor` (o `[gate] require`, o l'input `require` dell'azione) fa uscire con 3 se uno di quegli strumenti non gira davvero (mancante, fallito o saltato); `--require auto` (o `require = "auto"`) lascia scegliere a TCV: i motori di sicurezza previsti per i linguaggi del progetto, quelli che se mancano rendono il voto parziale o non valutabile;
- gli strumenti che eseguono codice del progetto vengono saltati, con il motivo;
- `[tests]`, `[mutation]`, `[links] online`, `[dependencies] online` (niente EPSS, KEV, Scorecard e nomi simili), `[spotbugs] findsecbugs_jar`, `[cache] directory`, `[trufflehog] enabled`, `[gitleaks] online`, `[ambiente] passa` e `[trivy] immagini` vengono ignorati anche dalla configurazione fidata, e `--verifica-segreti` non fa niente: un progetto estraneo non decide cosa eseguire o cosa mandare ai servizi esterni;
- `tcv fuzz` e `tcv api` si rifiutano di partire;
- `tcv fix` non chiede le correzioni a clippy e usa ESLint con le regole di TCV; il modello locale resta su questo computer (`[ai] solo_locale` del progetto ignorato);
- mypy e il controllo delle licenze usano il Python di THE CODE VERIFIER, non quello dell'ambiente virtuale del progetto;
- i programmi del progetto in `node_modules/.bin` (ESLint, tsc) non partono, neanche per chiedere la versione: si usano quelli di TCV (`tcv setup --only eslint,tsc`), altrimenti lo strumento salta e dice perche';
- checkov non legge il `.checkov.yaml` del progetto (con `external-checks-dir` farebbe girare Python del progetto, con `skip-check` spegnerebbe controlli) e non parte dalla sua cartella;
- pip-audit non installa niente: controlla solo le versioni esatte (`nome==versione`) in una copia dei requirements scritta da TCV, senza pip; percorsi (`./cartella`, che farebbe eseguire il suo `setup.py`), indirizzi, `-e`, `--index-url`, versioni non esatte e `-r` verso file fuori dal progetto vengono scartati e contati nella nota.

Anche senza `--untrusted` TCV non esegue per sbaglio programmi o file del progetto: non cerca i programmi nella cartella corrente (su Windows imposta `NoDefaultCurrentDirectoryInExePath`, che vale anche per i programmi che lancia), ogni git lanciato da TCV o dai suoi strumenti (gitleaks, trivy, opengrep...) ha `core.fsmonitor=false` e `core.hooksPath` vuoto, cosi' il `.git/config` di un progetto scaricato non esegue niente (solo `tcv fix --pr` senza `--untrusted` lascia girare gli hook della persona su commit, push e cambio di ramo, come se li facesse lei; fsmonitor resta spento), PSScriptAnalyzer usa sempre le impostazioni di TCV (mai `PSScriptAnalyzerSettings.psd1`, che con `CustomRulePath` caricherebbe un modulo del progetto e con `ExcludeRules` spegnerebbe regole di sicurezza) e checkov parte con `python -P` (un `yaml.py` del progetto non viene importato).

### Cache (accesa; `--no-cache` per spegnerla)

La cache e' accesa per impostazione predefinita (`[cache] enabled = false` o `TCV_CACHE=0` per spegnerla). Se nessun file del progetto e' cambiato, gli strumenti locali e deterministici (bandit, ruff, shellcheck, cppcheck, pmd, spotbugs, phpstan, psalm, rubocop, brakeman, flawfinder e gli interni) riusano il risultato precedente. Trivy, Opengrep, osv-scanner e pip-audit no: i loro database e le regole cambiano da soli. Una scansione parziale (`--files`, `--changed`, `--staged`) ha voci sue per ogni elenco di file: i suoi risultati non passano mai a quella completa; la sua chiave legge il contenuto dei soli file dati (degli altri bastano dimensione e data di modifica). I file che TCV stesso scrive nel progetto (`.tcv-history.jsonl`, `.tcv-reviews.json`, `events.jsonl`) non contano: una scansione non cambia la chiave della successiva, e `--changed` non li conta fra le modifiche (`.tcv.toml` invece conta: e' configurazione). Su un progetto grande la seconda scansione completa di fila prende dalla cache tutti i 30 strumenti che la usano e dura 37 secondi invece di circa 125. La cache sta fuori dal progetto (`%USERPROFILE%\.the-code-verifier\cache` su Windows, `~/Library/Caches` su macOS, `~/.cache` su Linux), scade dopo 24 ore e non e' mai un errore: una voce rovinata conta come assente. Nella stessa cartella TCV ricorda la versione di ogni programma esterno (finche' il file del programma non cambia, al massimo 6 ore: semgrep impiega 2 secondi solo per dirla) e gli import dei file Python (finche' il file non cambia).

**Cartelle di lavoro di clippy e mypy.** Ogni progetto fidato ha le sue in `<cartella cache>/lavoro-strumenti/` (la `--target-dir` di cargo, la `--cache-dir` di mypy): dalla seconda passata ricompilano solo cio' che e' cambiato (su un progetto grande `desktop/` clippy passa da 123 a 12 secondi e da 3,6 GB di memoria a 0,2, con una cartella di 1,8 GB). Tetto: 2 GB per clippy e 512 MB per mypy; oltre, si cancellano le cartelle dei progetti usati meno di recente (mai quella appena usata ne' una usata nelle ultime 2 ore). `tcv dottore` dice quanto occupano, `tcv dottore --svuota-cache` le cancella (con le versioni ricordate). Con `--untrusted` o con la cache spenta si usa la cartella provvisoria della scansione, come prima.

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

Due problemi "high" danno 50/100. Mille note "low" soppresse non contano nulla. Piu' avvisi sullo stesso pacchetto alla stessa versione contano come il piu' grave piu' un decimo degli altri (al massimo il doppio): si chiudono tutti con un solo aggiornamento. Il punteggio di sicurezza e quello dei probabili difetti sono separati.

**Quanto vale il voto di sicurezza.** Un codice che nessuno ha guardato non prende 100. Per ogni linguaggio del progetto (i file scritti a mano: non collaudi, esempi e file generati) TCV sa quali strumenti ne guardano la sicurezza (`src/tcv/voto.py`; ruff, mypy, eslint e clippy non sono fra questi) e dice una di tre cose, in ogni uscita (terminale, report, attestato, cruscotto, storico, rapporti, finestra):
- **il numero**: ogni linguaggio e' stato guardato da tutti i motori previsti;
- **il numero con «parziale» accanto**: un motore previsto manca, non e' riuscito o e' spento, oppure un linguaggio che fa almeno il 10% dei file di codice non lo ha guardato nessuno. Il numero vale per la parte controllata;
- **non valutabile**, senza numero: nessun motore ha guardato il codice («3 file Go, Java e PHP non controllati: manca opengrep»).

«Previsto» e' un motore che TCV ha di suo o sa scaricare su questo computer (`tcv setup`). Uno facoltativo, da installare a mano (SpotBugs, Brakeman, Psalm e Pysa dove non si scaricano), se c'e' conta, se manca non toglie niente. Per Swift, Dart e Lua TCV non ha un motore di sicurezza: lo dice sempre, e se sono almeno il 10% del codice il voto e' parziale. Un progetto senza codice ha il numero di sempre.

In `report.json` (e in `summary.read`, `projects.*`, `scans.*`): `scores.security` e' `null` quando non e' valutabile, `scores.security_state` e' `full`, `partial` o `none`, `scores.not_checked` dice per linguaggio quanti file, quali motori mancano e perche' (`[{language, files, state, missing, reason}]`). I report di prima, senza questi campi, si leggono e si mostrano come prima. Nei grafici una scansione non valutabile non ha il punto, e nella media di una famiglia non entra. Perche' la CI si fermi quando il voto non e' intero: `--require auto` (vedi sopra).

Nei **probabili difetti** una regola pesa al massimo come i suoi 5 risultati peggiori: trecento errori di tipo uguali dicono una cosa sola (il progetto non usa i tipi), non trecento. Si vedono tutti nel report. La sicurezza conta invece ogni risultato per intero. Se il progetto non configura mypy (`mypy.ini`, `[tool.mypy]`, `[mypy]` in `setup.cfg`), i suoi avvisi passano a info: sono indizi, non difetti dichiarati; pyright, che gira solo se chiesto, senza la sua configurazione (`pyrightconfig.json`, `[tool.pyright]`) scende di un gradino. `var-annotated` di mypy (manca l'annotazione di una variabile) e' sempre info, nella qualita'. Per mypy e pyright la "regola" e' il tipo di errore (attributo, argomento, indice, ritorno...), uguale per i due: accenderli insieme non raddoppia il peso.

**I quattro numeri** del riassunto (Sicurezza, Errori nel codice, Librerie vecchie, Codice difficile: `summary.read`, la schermata Controlla, `findings.list counted=true`) contano i problemi attivi che contano nel punteggio, **non di livello info** e senza un verdetto falso positivo. I risultati info restano nel report e in `findings.list`.

**Gravita' finale**, dopo il contesto e la fiducia:
- grave (critical o high) solo con fiducia almeno media: con fiducia bassa scende a medium, con una nota. Restano gravi i segreti e le vulnerabilita' note delle dipendenze;
- la complessita' (e il codice duplicato) non e' mai grave, di nessuno strumento: low sopra la soglia, medium dal doppio in su. La misura resta nel messaggio;
- la gravita' scelta in `[severita]` di `.tcv.toml` vince su tutte e due.

Gli avvisi nel codice dei collaudi (cartelle `tests`, `test`, `collaudi`… e quelle il cui nome finisce con `-test`, `_test`, `.test`, come `e2e-test`; file `test_*.py`, `collaudo*.py`, `*.test.js`, `*.Tests.ps1`…) restano nel report ma **non contano**: un collaudo che confronta decimali o importa con `*` non dice niente del programma. Contano comunque i segreti, le dipendenze vulnerabili e la catena di fornitura. Lo stesso vale per esempi, dati dei collaudi e documentazione (cartelle `examples`, `samples`, `fixtures`, `testdata`, `docs`, `demo`, `benchmarks`, file `*.stories.*`…) e per il **codice morto**: un difetto dentro una funzione che vulture dice mai usata, senza decoratori e il cui nome non compare in nessun altro file, si vede ma non conta. Il report dice quanti sono ("Collaudi, esempi, codice morto").

**Esposizione**: un difetto di sicurezza del codice pesa 1,5 volte in un file che risponde alla rete (Flask, FastAPI, Django, `http.server`, Express, `createServer`, route...) e la meta' in uno script di sviluppo (cartelle `scripts`, `tools`, `dev`, `ci`, file `setup.py`, `*.config.js`...). Segreti, dipendenze e workflow pesano uguale ovunque.

**Fiducia**: ogni risultato ha una fiducia `alta`, `media` o `bassa` (campo `fiducia` del report.json): la alzano un secondo strumento sullo stesso punto, il percorso dei dati, una revisione che conferma, un avviso pubblicato per quella versione; la abbassano una regola che segnala un uso e non un difetto (B404, B603, `detect-object-injection`...), una gravita' gia' ridotta dal contesto, un verdetto condiviso di falso positivo. Decide l'ordine del report insieme alla gravita'.

### Falsi positivi riconosciuti da soli

Quanti pericoli veri trova TCV e quanti falsi allarmi da', con i numeri e il comando per rifarli: [PRECISION.it.md](PRECISION.it.md).

Ogni caso lascia una nota nel risultato, che resta nel report:

| Avviso | Cosa fa TCV | Perche' |
|---|---|---|
| lo stesso avviso da ruff (`S110`) e da bandit (`B110`) | uno solo, "anche da" l'altro | e' la stessa regola |
| `B404`, `B603`, `B607` (subprocess) | gravita' info | importare subprocess o chiamarlo con una lista, senza shell, non e' un problema; il PATH lo e' solo se altri possono cambiarlo |
| `B310` e urllib dinamico | soppresso | se l'indirizzo e' scritto nel codice: locale (127.0.0.1, localhost) o con lo schema http/https fisso; TCV segue la variabile o la costante fino a quattro passi indietro, senza indovinare |
| `B608` e SQL composto | un gradino in meno | se i valori passano come parametri (`?`, `%s`, `:nome`, anche in una variabile messa poco sopra, o con i pezzi della query: `sql, valori = pezzo()`, `dove.append("a = ?")`); resta da controllare che i nomi di colonna non vengano da fuori |
| `B604` (`shell=` a una funzione qualunque) | soppresso | se la funzione e' del progetto e non avvia processi, ne' lei ne' quelle che chiama (come `tr(..., shell=...)`); chi avvia processi, un metodo o una libreria esterna restano |
| `F821` su un nome solo in un'annotazione tra virgolette (`-> "Serie"`) o con `from __future__ import annotations` | low | Python non la valuta quando il programma gira; resta grave nei file che usano pydantic, FastAPI, Typer e le altre librerie che leggono le annotazioni |
| `B904` (raise in un except senza `from`), `F541` (f-string senza segnaposto) | info, qualita' | lo stile: l'errore di partenza resta nel traceback, il testo della f-string e' giusto |
| `B008` su `Depends()`, `Query()`, `Body()` e gli altri parametri di FastAPI e Typer | non segnalato | il framework legge la chiamata come una dichiarazione; TCV lo dice a ruff (`extend-immutable-calls`), salvo che il progetto abbia la sua lista |
| vulture su funzioni con i decoratori dei framework (route, `@property`, fixture, comandi di click e typer, validatori di pydantic, `@receiver`) | non segnalato | le chiama il framework; si aggiungono gli `ignore_decorators` di `[tool.vulture]` del progetto |
| confronto con `0.0` (`x == 0.0`) | non segnalato | lo zero e' esatto: non e' il confronto tra decimali che sbaglia |
| l'intestazione `-----BEGIN ... PRIVATE KEY-----` senza il corpo della chiave | non segnalato | in un collaudo, un'espressione regolare o un messaggio non e' una chiave; con il corpo (anche in un testo su una riga con `\n`) si', come prima |
| `except: pass` / `continue` con un commento accanto | gravita' info | l'errore e' ignorato di proposito e il motivo e' scritto |
| http verso 127.0.0.1 o localhost | soppresso | i dati non escono dal computer |
| JavaScript/TypeScript: `path.join`, `new RegExp` o un percorso dal terminale con una variabile, in un file senza ingressi dalla rete (nessun server o richiesta HTTP, `fetch`, indirizzo della pagina, messaggi tra finestre, IPC di Electron) | info | in uno script, un hook o uno strumento da terminale il valore lo sceglie chi lancia il programma, non chi sta fuori |
| `new RegExp` su un testo passato per l'escape dei caratteri speciali (`'\\$&'`, `escapeRegExp`) | info | l'espressione non si puo' manipolare |
| JavaScript: `spawn`/`execFile` con gli argomenti in una lista e senza `shell: true` | info | niente iniezione di comandi, come `subprocess` con una lista in Python |
| codice generato o copiato: `// Code generated ... DO NOT EDIT`, `@generated`, `<auto-generated>` nelle prime righe; bundle di webpack e codice di Emscripten; file minificati (poche righe lunghissime); `vendor/`, `third_party/`, `*.min.js`, `*_pb2.py`, `*.pb.go` | info (i segreti no) | si corregge alla fonte, aggiornando la libreria o rigenerando il file |
| Python: SQL con nomi di tabelle o colonne da un elenco fisso (`for t in TABELLE`, un dizionario scritto poco sopra, `if x not in (...)`) | info | i valori non li sceglie chi sta fuori |
| Python: `ElementTree`, `minidom`, `sax` (B313-B319, use-defused-xml) | low | dal Python 3.7.1 non risolvono le entita' esterne; con expat 2.4.1+ resistono al billion laughs |
| Python: `importlib.import_module(f"pacchetto.{nome}")` con un prefisso fisso | info | si importano solo moduli del pacchetto stesso |
| Python: un percorso da `sys.argv` o dall'ambiente in un file senza ingressi dalla rete | info | lo sceglie chi lancia il programma |
| Python e JavaScript/TypeScript: comandi, query, percorsi, indirizzi, redirect, pagine e codice composti con un dato che un controllo ha gia' reso sicuro (Opengrep, bandit, ruff, `flow`, `flow-js`, `web`) | info | TCV segue il dato fino a quel punto e trova il controllo, anche in una funzione a parte, un decoratore, un middleware o uno schema: un numero, un elenco fisso, un percorso controllato dentro una cartella, un testo protetto, i parametri della query. La nota dice quale controllo e a quale riga. Vale solo per il tipo di pericolo giusto (`html.escape` non protegge una query) e solo se copre ogni strada; un controllo che non basta (`startswith` senza separatore, `replace("../", "")`) non cambia niente |
| una chiave pubblica nota (per ora: quella di Google Traduttore usata da Vencord) | soppresso | sta nel codice pubblico di tutti i client di quel servizio; TCV la riconosce dall'impronta SHA-256, cosi' la chiave non e' scritta in TCV |
| una chiave di Google in `apiKey` della configurazione web di Firebase | gravita' low | e' pubblica per natura (la usa il browser): contano le regole di Firebase e le limitazioni della chiave |

## Limiti

- L'analisi statica non vede gli errori di logica (calcoli sbagliati, ordini rifiutati, condizioni di mercato non gestite): servono test che eseguono il programma.
- Il punteggio dipende dagli strumenti effettivamente eseguiti: quando manca un motore di sicurezza il voto lo dice da solo («parziale», «non valutabile»); per il resto controllare la sezione "Copertura incompleta" del report.
- La sezione "Copertura incompleta" dice anche i file che la verifica non ha letto, una riga per causa con i file e cosa fare:
  - file Python con la sintassi di un Python più nuovo di quello con cui gira TCV (gli strumenti interni e bandit non li leggono);
  - file aperti in esclusiva da un altro programma o senza permesso: esclusi da tutti gli strumenti, che altrimenti fallirebbero per un solo file;
  - percorsi di 260 caratteri o più quando in Windows i percorsi lunghi sono spenti (`LongPathsEnabled = 0`): li leggono gli strumenti interni di TCV, quelli esterni no;
  - per `secrets`, i file oltre 1 MB e le righe oltre 2000 caratteri (codice minimizzato, dati): per quei file serve gitleaks;
  - gli strumenti chiesti per nome e non eseguiti, come `trivy-immagini` senza Docker (che `tcv tools` mostra `MISSING`).
- Junction e link simbolici non si seguono: TCV li salta e li esclude anche per gli strumenti esterni che visitano la cartella da soli (bandit, opengrep, mypy, vulture...); gli avvisi del report li elencano. Se fanno parte del progetto, analizzare la loro cartella vera.
- I file di dipendenze in UTF-16 (quelli di `pip freeze >` in Windows PowerShell 5.1) si leggono: osv-scanner, che li salterebbe, li riceve copiati in UTF-8.
- mypy con due moduli dallo stesso nome in cartelle senza `__init__.py` (due `main.py`) gira una volta per cartella principale invece di fallire.
- Le regole Opengrep/Semgrep dal registry (`p/...`) richiedono connessione al primo avvio.

## Sviluppo

I collaudi su Linux senza i minuti di GitHub: `scripts\collaudo-linux.cmd` li fa girare in WSL se c'e', se no in Docker (immagine `python:3.12-slim`), su una copia del progetto. Per avere WSL serve `wsl --install -d Ubuntu` da amministratore e un riavvio.

```
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev,scanners]"
.venv\Scripts\python -m pytest
```

La CI esegue i test su Linux e Windows a ogni push, su macOS una volta a settimana e a mano. Il workflow "Real tools" installa gli scanner sulle macchine di GitHub e verifica che ognuno trovi un difetto noto (`tests/test_real_tools.py`, un caso per strumento; un collaudo controlla che non ne manchi nessuno), poi rifa' la misura di [PRECISION.it.md](PRECISION.it.md) con Opengrep e bandit: su Linux parte quando cambia un adattatore o la misura, su Windows anche una volta a settimana, su macOS solo a mano (*Actions > Strumenti reali > Run workflow*). Senza un difetto noto: capa (legge un programma vero del sistema), trufflehog (un segreto che funziona davvero non puo' stare in un collaudo: si prova che gira e che uno finto non viene riportato), Pysa e le immagini Docker di trivy.

## Prossimi passi previsti

- Regole Opengrep specifiche per i progetti (sorgenti e punti pericolosi propri)

## Licenza

THE CODE VERIFIER e' gratuito ma non e' open source: la licenza e' la [PolyForm Noncommercial 1.0.0](LICENSE) con condizioni aggiuntive.

- **Si puo'**: usarlo, copiarlo con un fork, modificarlo e condividerlo gratis per scopi non commerciali; un'azienda puo' usarlo per il proprio lavoro interno, anche sul codice che scrive per i clienti.
- **Si deve**: dare il credito a Z0CC0, con il link a questo repository, in ogni copia e versione modificata che si condivide, e dire se e' stata modificata.
- **Non si puo'**: venderlo, nemmeno dando credito, offrirlo ad altri come servizio, presentarlo come proprio, usare i nomi "THE CODE VERIFIER" e "TCV" o il logo per la propria versione.
- **Contribuire**: idee, segnalazioni e proposte di modifica sono benvenute come issue o pull request su questo repository.

Le versioni fino alla 0.9.4 erano sotto licenza MIT, quelle fino alla 1.2.1 sotto PolyForm Strict 1.0.0. I componenti di altri autori (il carattere Inter della finestra, gli strumenti di analisi che TCV scarica) restano sotto le loro licenze.
