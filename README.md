# THE CODE VERIFIER

Italiano: [README.it.md](README.it.md)

<a href="https://slint.dev"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/slint-ui/slint/master/logo/MadeWithSlint-logo-dark.svg"><img alt="Made with Slint" src="https://raw.githubusercontent.com/slint-ui/slint/master/logo/MadeWithSlint-logo-light.svg" height="50"></picture></a>

A static analysis orchestrator. It runs several scanners, then **filters out the noise using the project's context** and produces a report with a score weighted by severity.

To drive it from an AI (scans, findings, verdicts, settings without opening reports): see [AGENTS.md](AGENTS.md), start with `tcv status`. For questions over thousands of findings there is `tcv py`: a script with read-only SQL, and only the answer enters the conversation. Since 1.1.6 commands, parameters and fields have English names (`findings.list severity=high`, `settings.change fail_on=high`); the earlier Italian ones (`risultati.list gravita=high`, `settings.cambia soglia=high`) are still accepted.

It was born from a real problem: a report with 7,671 warnings and a security grade of 3/100, in which almost nothing was a real problem. The causes:

| Problem with "raw" reports | What THE CODE VERIFIER does |
|---|---|
| Rules for libraries the project does not use (e.g. SQLAlchemy on a `sqlite3` project) | Reads the project's imports and suppresses out-of-context rules, explaining why |
| `assert` flagged in test files | Recognizes tests and treats them as such |
| MD5/SHA1 always "high" | Lowers them to "low" with a note to check; suppresses them with `usedforsecurity=False` |
| The same problem reported by several tools | Merges duplicates (same position + same CWE) |
| A tool that fails to run produces "errors" | A tool failure is reported as **incomplete coverage**, never as a defect (e.g. `clippy` on a Windows-only crate opened on a Mac) |
| Grade based on the number of warnings | Grade weighted by severity; style does not touch the security score |
| Line-by-line analysis, without knowing where the data comes from | Follows external data across Python functions, classes and files (`flow`, built in) and JavaScript/TypeScript (`flow-js`, with Node.js) and shows the path; with Opengrep also within a JavaScript/TypeScript file (bundled rules), with Psalm in PHP |
| Hundreds of lines in the same order | Sorts by urgency: severity, then secrets, dependencies with a fix available, problems confirmed in review, new ones |
| Analyzing a downloaded project can run its code (build scripts, configurations, tests) | `--untrusted` skips the tools that run project code and ignores `[tests]` in `.tcv.toml` |

No finding is hidden: suppressed ones stay in the report with the reason.

## Tools

| Name | Role | Installation |
|---|---|---|
| `opengrep` | Multi-language SAST with taint across functions (`--taint-intrafile`) + bundled rules. Falls back to `semgrep` CE if missing, but `tcv setup` still downloads opengrep | [github.com/opengrep/opengrep/releases](https://github.com/opengrep/opengrep/releases) |
| `pysa` | Python taint analysis across functions and files (experimental: not verified, needs manual configuration) | `pip install pyre-check` (Windows: WSL only) |
| `bandit` | Python SAST | `pip install bandit` |
| `ruff` | Only probable Python defects (not style): besides the base rules, about fifty picked family by family on real projects (`__eq__` without `__hash__`, identical `if`/`else` branches, `open()` without `encoding`, `sys.exit` forgotten in an `if`, self-assignments, datetimes without a time zone...), each with an explanation | `pip install ruff` |
| `mypy` | Type checking across the whole project: errors between different files, `None` values used as numbers | `pip install mypy` |
| `pyright` | Microsoft's type checker, an alternative to mypy that sees other errors (possibly unassigned variables, calls with wrong arguments); on a large project 6 seconds with 8 threads, as fast as mypy without cache. Runs if the project configures it (`pyrightconfig.json`, `[tool.pyright]`) or if asked (`--only pyright`, `[types] pyright = true`); without a project configuration its warnings drop one level, as for mypy. With mypy on, the same error on the same line stays a single one and the error type weighs once | `tcv setup --only pyright` (npm in a TCV folder, no scripts) |
| `vulture` | Unreachable code and functions never used | `pip install vulture` |
| `clippy` | Rust linter, platform-aware; plus the spots that crash the program (`unwrap()`, `expect()`, `panic!`, `todo!`, `unimplemented!`), without the harmless cases (`build.rs`, `.lock().unwrap()`, `.parse()` of a constant, `tauri::Builder`, `Regex::new` of a fixed string) and without the generated code in the build folder | [rustup.rs](https://rustup.rs) + `rustup component add clippy` |
| `eslint` | JavaScript/TypeScript: with the project's ESLint configuration; if the project has none (or is not trusted), with TCV's defect rules (`src/tcv/rules/eslint-difetti.mjs`: duplicate keys, wrong `typeof`, compared `NaN`, `finally` that swallows errors, unreachable code... no style), also on TypeScript files with typescript-eslint installed by TCV (plus six typescript-eslint rules that find defects; an interface and a class with the same name are one entry, and a style note when the constructor copies the fields with `Object.assign(this, ...)`); with eslint-plugin-no-unsanitized, also installed by `tcv setup`, HTML built from non-fixed data in `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write` | `tcv setup --only eslint` (npm in a TCV folder, no scripts) |
| `tsc` | TypeScript: the compiler's type check with the project's `tsconfig.json`. Needs the dependencies installed (`node_modules`); if missing it does not run, or with `[typescript] dipendenze = "installa"` (or `TCV_TS_DIPENDENZE=installa`) TCV installs them with the lockfile's package manager without running scripts or `.pnpmfile.cjs` (never for an untrusted project). Missing-module errors excluded | `tcv setup --only tsc` (or the project's own, never with `--untrusted`) |
| `jscpd` | Copied blocks of code in over 150 languages (at least 100 tokens): a fix made in one place must also be made in the other. Low from 40 lines, info below. Only in code files: csv, txt, Markdown and the other texts and data do not count | `tcv setup --only jscpd` |
| `squawk` | PostgreSQL SQL migrations (`migrations`, `supabase/migrations`... folders) that lock the database: indexes without `CONCURRENTLY`, constraints and foreign keys without `NOT VALID`, type changes, `NOT NULL` columns without a default. No lock if the table is created in the same file; SQLite and MySQL migrations are skipped | `tcv setup --only squawk` (downloaded from GitHub with the SHA-256 digest) |
| `lychee` | Broken links in Markdown files: moved or deleted files and anchors to headings that no longer exist. Offline by default, local links only; with `[links] online = true` also internet addresses (never with `--untrusted`) | `tcv setup --only lychee` (downloaded from GitHub with the SHA-256 digest) |
| `actionlint` | GitHub Actions workflows checked as GitHub reads them: syntax, `${{ }}` expressions, jobs and dependencies, events, runner labels, credentials, and with shellcheck the `run:` scripts (zizmor looks at security, actionlint at correctness) | `tcv setup --only actionlint` |
| `redos` | Built in: regular expressions with exponential time (a repetition inside another one that can fill it, like `(a+)+` or `(\w+\s?)*`), in Python and JavaScript/TypeScript, analyzed without running them. Medium in files that receive data from the network, low elsewhere | built in |
| `configurazioni` | Built in: `package.json`, `tsconfig.json` (with comments), `composer.json` and other JSON configuration files that cannot be read; in `package.json` fields of the wrong type and dependencies that are both normal and dev | built in |
| `electron` | Built in: Electron apps, `nodeIntegration`, `contextIsolation`, `webSecurity`, mixed content, remote module, sandbox, `shell.openExternal` with unchecked addresses, ignored certificates, preloads that expose all of `ipcRenderer` or any channel, `loadURL` over remote http. More severe if the window loads an external site. For the whole app: navigation and new windows without checks (`will-navigate`, `setWindowOpenHandler`), page permissions never filtered, unchecked `<webview>`, pages without a Content-Security-Policy, fuses left as they are (`runAsNode`, `NODE_OPTIONS`, `--inspect`, asar integrity). Per file: `executeJavaScript` with composed text, protocols registered as privileged or as default handler, dangerous Chromium switches (`--remote-debugging-port`, `--disable-web-security`...), experimental features, security warnings turned off. Automatic updates that accept older versions, that do not check the signature or that download over http. `ipcMain` channels that write files or launch programs without looking at which page is calling: one entry per project, only if the windows can end up on another site | built in |
| `powershell` | Built in: PowerShell scripts that download and run code, turn off Windows Defender, the firewall or UAC, add Defender exclusions, accept any certificate (also `-SkipCertificateCheck`), force old TLS protocols, contain plain-text passwords | built in |
| `psscriptanalyzer` | PowerShell: Microsoft's defect and security rules, without the style ones (`$global:` variables stay as a style note); empty catches written on the same line as the try (`try { ... } catch { }`) are information, multi-line ones one entry per file with the list of lines; downloaded from the PowerShell Gallery with the published SHA-512 digest | `tcv setup --only psscriptanalyzer` |
| `csharp` | Built in: C# without compiling, dangerous deserialization (BinaryFormatter, TypeNameHandling), certificates accepted anyway, hand-built SQL, non-system DLLs loaded by name (DLL hijacking, P/Invoke and LoadLibrary), `async void`, `.Result`/`.Wait()`, empty catches (on the same line as the try information, on several lines one entry per file with the list of lines), MD5/SHA1 | built in |
| `cppcheck` | C/C++ | Windows: `winget install Cppcheck.Cppcheck` - macOS: `brew install cppcheck` |
| `flawfinder` | C/C++: risky library functions (`strcpy`, `sprintf`, `system`), likely false positives excluded | `pip install flawfinder` |
| `pmd` | Java: likely errors, concurrency, security (without the style rules) | macOS: `brew install pmd` - elsewhere: [pmd.github.io](https://pmd.github.io) (needs Java) |
| `spotbugs` | Compiled Java (`target/classes`, `build/classes`); with Find Security Bugs also vulnerabilities | macOS: `brew install spotbugs` - elsewhere: [spotbugs.github.io](https://spotbugs.github.io) |
| `phpstan` | PHP: type errors, calls to methods and classes that do not exist | `composer global require phpstan/phpstan` |
| `psalm` | PHP: types and the path of external data to dangerous spots (needs `psalm.xml`) | `composer global require vimeo/psalm` |
| `rubocop` | Ruby: only the Lint and Security departments | `gem install rubocop` |
| `brakeman` | Ruby on Rails: SQL injection, XSS, redirects (non-OSI license: check it for commercial use) | `gem install brakeman` |
| `swiftlint` | Swift: likely crashes (`as!`, `try!`, `!`), strong delegates (reference cycles), duplicate conditions and keys; only 23 defect rules, no style | `tcv setup --only swiftlint` (on Windows the official zip: without the Swift toolchain TCV runs it with `--disable-sourcekit`, and the 23 rules do not need it) |
| `detekt` | Kotlin: probable defects, exceptions, coroutines (the style, naming and complexity sets do not run) | `tcv setup --only detekt` (needs Java; downloads 2.x because 1.23 has no published digest) |
| `dotnet` | C#/.NET: builds with the security and reliability analyzers (without style); build files go outside the project | [.NET SDK](https://dotnet.microsoft.com/download) 8 or later |
| `golangci-lint` | Go, including gosec | Windows: `winget install GolangCI.golangci-lint` - macOS: `brew install golangci-lint` |
| `shellcheck` | sh/bash scripts; lines ending with CR (SC1017) are one entry per file, low if git has the file with LF line endings and the CRs were added by git on checkout (`core.autocrlf`) | Windows: `winget install koalaman.shellcheck` - macOS: `brew install shellcheck` |
| `gitleaks` | Secrets in Git history (in a repository it reads the commits: files never saved in a commit are checked by `secrets`), in the files of a folder without Git and, with `--staged` and in the hook, in what is in the staging area (the secret is never copied into the report). For those in history it says how exposed they are: which branches they are in, whether the commit is already on the remote, whether the secret is still in the file, the first and last date; with `[gitleaks] online = true` and an authenticated `gh` it asks GitHub whether the repository is public (only the owner/repo name). Severity and advice change accordingly: local only (medium, high if still in the code) «rewrite history before pushing»; already on the remote (high) «revoke the key»; public (critical) «revoke the key now» | Windows: `winget install Gitleaks.Gitleaks` - macOS: `brew install gitleaks` |
| `trufflehog` | **Only on request** (`--verifica-segreti` or `[trufflehog] enabled = true`): [trufflehog](https://github.com/trufflesecurity/trufflehog) looks for secrets in files and Git history and **asks the service** (GitHub, AWS, Slack, Stripe...) whether they still work. Only the working ones remain: critical, «must be revoked now», with a guide to revoke them; the value never enters the report. It sends the secrets it finds to the services they belong to: that is why it is off by default and never runs with `--untrusted` | `tcv setup --only trufflehog` |
| `trivy` | Known vulnerabilities in dependencies; also infrastructure when checkov is not installed | macOS: `brew install trivy` - Windows: `winget install AquaSecurity.Trivy` |
| `trivy-immagini` | **Only on request** (`--immagini my-app:latest` or `[trivy] immagini = [...]`): `trivy image` on already built Docker images, for vulnerabilities in the packages inside the image (operating system and libraries). Needs Docker: if it is missing or not running it says so and the scan goes on | like `trivy`, plus Docker |
| `osv-scanner` | Known vulnerabilities (OSV database) | Windows: `winget install Google.OSVScanner` - macOS: `brew install osv-scanner` |
| `pip-audit` | Known vulnerabilities in Python packages | `pip install pip-audit` |
| `checkov` | Infrastructure as code (Terraform, Kubernetes, Docker, CI) | `pip install checkov` |
| `hadolint` | Dockerfiles | Windows: `winget install hadolint.hadolint` - macOS: `brew install hadolint` |
| `secrets` | Built in: passwords, keys and tokens written in files, without Git history. The secret is never copied into the report; in files ignored by Git the severity drops to "info" | built in |
| `flow` | Built in: follows external data across Python functions, classes and files to dangerous operations, including HTML pages built from the data (`HTMLResponse`, `Markup`, `mark_safe`, Flask and Django responses) | built in |
| `flow-js` | JavaScript/TypeScript: follows external data across functions, callbacks and files (CommonJS and ESM, `tsconfig.json` aliases) to dangerous operations, with Express, Koa, Fastify, Next.js, Electron and Vencord plugins (see below); also prototype pollution (`obj[a][b] = value` with keys coming from outside). Reads files with @babel/parser, the analysis is TCV's own | `tcv setup --only flow-js` (npm in a TCV folder, no scripts; needs Node.js) |
| `guida` | Built in: does the program follow the command system? It recognizes the version: **v8, THE COMMAND** (fixed names and messages in English: `status`, `events`, `unknown command; see "commands"`) or **v7**, the Italian GUIDA. It checks `AGENTS.md`, the `<name>.cmd`/`<name>.sh` launchers, `.gitattributes`, and then runs the terminal command on temporary data: `commands`, `describe`, `status`, `events`, `inspect`, the error messages and `--json`. With `conformance.json` in the project and the `TCV_COMMAND_CHECK` variable (the path of THE COMMAND's `conformance/check.py`) it uses the official check. It recognizes programs with an always-on engine (2.20). It runs the program, so not with `--untrusted` | built in |
| `supabase` | Built in: tables without RLS, policies that are always true (also changed with `ALTER POLICY`) or that only look at login, SECURITY DEFINER functions, views, public buckets, service_role keys in browser code and in the Next and Vite configuration (see below) | built in |
| `tauri` | Built in: [Tauri](https://tauri.app) 1 and 2 apps: overly broad permissions (`allowlist` with `all`, home folder files, shell commands with free arguments, `http` to any site), remote pages that call the app's commands, missing CSP, `withGlobalTauri`, devtools in the shipped version; in the Rust code, `#[tauri::command]` arguments that reach a program (`Command::new`) or a file without checks (see below) | built in |
| `discord` | Built in: Discord client mod plugins (Vencord, Equicord, BetterDiscord, Replugged): the user's token sent outside Discord, searching for the token in the client's files, data-collection services, code downloaded and executed (see below) | built in |
| `web` | Built in: open CORS (especially with credentials), unprotected cookies and sessions, JWT without verification or with `none`, open redirects in JavaScript, routes that change data without the user check the others use, decimal numbers from the request that accept `nan` and `inf`, passwords and hashes returned in responses, permission checks that say yes on error, environment shown, logins without a limit on attempts (Express, Flask, FastAPI, Django; see below) | built in |
| `crittografia` | Built in: keys and IVs written in the code, ECB, passwords with fast hashes or without salt, `random`/`Math.random` for tokens and secrets, signatures and tokens compared with `==` instead of in constant time (Python, JavaScript, TypeScript); in JavaScript also outdated ciphers (DES, 3DES, RC4), RSA keys under 2048 bits, GCM decryption that accepts short tags, certificate checking turned off (`rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`) and old TLS protocols. Secrets and passwords with a fallback value in the code (`process.env.JWT_SECRET \|\| "..."`), recovery, invite and session codes made from the time, a counter or predictable numbers | built in |
| `log` | Built in: passwords, tokens, keys and card numbers written to logs (logging, logger, console, winston, pino), whole request headers in logs; only values passed as they are, test files are skipped (Python, JavaScript, TypeScript) | built in |
| `supplychain` | Built in: unpinned versions, missing lockfiles (npm, Cargo, Composer, Bundler, Go, Pipfile, Poetry), tampered lockfiles (packages from outside the registry, missing integrity hashes), unofficial Python indexes (`--extra-index-url`), package managers without a waiting time for new versions, CI actions and Docker or compose images not pinned | built in |
| `workflow` | Built in: GitHub Actions workflows with steps that download and run a script (`curl ... \| bash`, `iwr ... \| iex`), secrets in the `env` of the whole workflow | built in |
| `compose` | Built in: Docker Compose files with privileged containers, mounted Docker socket, host network or processes, dangerous kernel capabilities, seccomp or AppArmor turned off, database ports open on all interfaces, plain-text passwords in `environment` | built in |
| `agenti` | Built in: Claude Code settings, hooks, MCP servers, AI instruction files and VS Code settings in the repository: permissions that skip confirmations or approve everything, changed API address, hooks and MCP servers that download and run code, MCP servers without a pinned version or over http, plain-text keys, hidden instructions aimed at the agent, interpreters and VS Code tasks taken from the repository or started on opening | built in |
| `testo` | Built in: in every text file, characters that reverse text direction (Trojan Source), invisible characters, tag characters and variation selectors (text hidden for the AI), leftover git conflicts (`<<<<<<<`) | built in |
| `complexity` | Built in: cyclomatic complexity of Python functions | built in |
| `semplifica` | Built in: code that can be rewritten much shorter, with the before, the after, the lines saved and what to check: Python, JavaScript/TypeScript, PowerShell and, from clippy's suggestions, Rust; also functions written twice in the project. They are not errors and do not change the score (see "Code to simplify") | built in (JavaScript/TypeScript: Node.js and `tcv setup --only flow-js`; Rust: clippy) |
| `copertura` | Built in: Python files with complex functions (10 and up) that no test runs, from coverage reports already in the project (`coverage.xml`, `lcov.info`, `coverage.json`); without reports, those in files no test mentions. Script `main`s excluded. Informational (low if the never-run function is very complex); with `[tests] enabled = true` the `tests` tool does it | built in |
| `todo` | Built in: `TODO`, `FIXME`, `XXX` and `HACK` comments older than `[todo] days` (180 days), with the date taken from `git blame`; uncommitted lines are new. Informational | built in (needs git) |
| `dependencies` | Built in: copyleft or non-commercial licenses, names similar to famous packages (typosquatting), abandoned or withdrawn packages (online, optional) | built in |
| `logic` | Built in: Python logic errors (discarded results, `==` between floats, lists modified while iterating) | built in |
| `mql` | Built in: MetaTrader 4 and 5 Expert Advisors (`.mq4`, `.mq5`, `.mqh`), which no public tool analyzes: orders whose outcome is not checked (`OrderSend`, `OrderClose`, `trade.Buy`, `PositionClose`, `PositionModify`...), positions opened with stop loss 0, orders without a magic number, `Sleep()` inside `OnTick`, `==` between prices, DLL `#import`s (changes, `OrderModify` and `PositionModify`, low: if rejected the order stays as it was); and for the whole EA: no check of margin, minimum stop level or trading allowed, slippage over 100 points, orders inside a `while` with no exit. Also reads MetaEditor's UTF-16 files; comments and quoted strings do not count | built in |
| `server-aperti` | Built in: servers listening on the whole network (`0.0.0.0`, `::`, Node's `listen(port)` without an address, `--host 0.0.0.0` in scripts): medium without a token or password in the file, low with an access check or in a project with containers. Servers and WebSockets on 127.0.0.1 that write files or launch programs without checking `Origin`, `Host` or a token: a web page open in the browser can reach them too (medium) | built in |
| `rust` | Built in: Rust projects: crates taken from a git repository instead of crates.io, crates in several versions in the same Cargo.lock, `unsafe` blocks counted per file (the spots to reread first), certificate checking turned off (`danger_accept_invalid_certs`, rustls verifiers that accept everything) | built in |
| `trading` | Built in: Python trading bots (MetaTrader5, ccxt, Alpaca, Binance, IB, OANDA): orders whose outcome is not checked, `order_send` without a `retcode` check, broker credentials written in the code | built in |
| `binari` | Built in: the compiled programs in the project (`.exe`, `.dll`, `.so`, `.node`, `.dylib`... and extensionless files recognized by their first bytes, like macOS and Linux programs), read from their headers without running them and without dependencies, for Windows (PE), Linux (ELF) and macOS (32- and 64-bit and universal Mach-O): protections turned off (ASLR, DEP/NX; CFG, PIE, RELRO, executable stack; CFG not for .NET assemblies with intermediate code only, where it does not apply), programs without a digital signature (on macOS also the ad-hoc signature, which does not say who made it), libraries searched in folders anyone can write to (`LC_RPATH` and `LC_LOAD_DYLIB` in `/tmp` or relative), system functions that together allow writing into other processes, reading the keys of the whole system or downloading and running programs, packed or obfuscated files (UPX, Themida, VMProtect), tokens and keys inside the file, programs stored in git instead of built in CI | built in |
| `archivi` | Built in: the archives in the repository (`.zip`, `.jar`, `.war`, `.tar.gz`, `.tgz`, `.whl`..., and those inside, up to two levels) opened in memory, never extracted, with size and file-count limits: names that when extracted would end up outside the folder (`../`, absolute paths, links that point outside: *zip slip*), compiled programs inside, secrets in the text files inside (the `secrets` rules, the value never in the report), files like `.env` or private keys. For mobile apps: in the **`.apk`** it reads the binary Android manifest (debug app, data backup allowed, cleartext traffic, components exported without permission) and the native libraries; in the **`.ipa`** it reads `Info.plist` (App Transport Security off or with exceptions) and the Mach-O programs inside | built in |
| `capa` | Compiled programs: Mandiant's [capa](https://github.com/mandiant/capa) reads the machine code (PE, ELF, .NET) and recognizes what it can do: injection into other processes, code loaded in memory, keylogging, autostart, anti-analysis, deleting backups. One entry per kind and per file, with the rules that prove it and the ATT&CK techniques. It is slow on big files: above `[capa] max_mb` (10 MB) the file is skipped and this is reported | `tcv setup --only capa` |
| `kube-linter` | Kubernetes manifests and Helm charts ([kube-linter](https://github.com/stackrox/kube-linter)): privileged containers or with privileges that can escalate, shared host network and processes, writable file system, root user, `latest` images, resources without limits. Runs only if the project has Kubernetes manifests or Helm charts | `tcv setup --only kube-linter` |
| `zizmor` | GitHub Actions workflows ([zizmor](https://docs.zizmor.sh)): text chosen by others inside commands (`${{ github.event.issue.title }}` in a `run:`), dangerous triggers (`pull_request_target`, `workflow_run`), permissions broader than needed, the token left in the folder by `actions/checkout`, poisonable caches. With `GH_TOKEN` also the online checks (actions with known vulnerabilities, commits foreign to the action's repository) | `tcv setup --only zizmor` |
| `tests` | Runs the project's tests with coverage (optional) | `pip install pytest coverage` in the project |
| `mutazioni` | Mutation testing, only on request (`--only mutazioni` or `[mutation] enabled = true`): changes the code in small steps and checks whether the tests notice; surviving mutations are lines that could be wrong without any test failing. mutmut for Python, Stryker for JavaScript/TypeScript, on a copy of the project. Slow (`[mutation] timeout`, one hour) | `pip install mutmut` in the project, or `npm i -D @stryker-mutator/core` |

The tools that run project code (clippy, phpstan, psalm, rubocop, dotnet, tests, mutazioni) are marked in `tcv tools` and skipped with `--untrusted`; with `--untrusted` eslint ignores the project's configuration (which is code) and uses TCV's defect rules, never the ESLint in the project's `node_modules`. A Python package can add its own tools with the `tcv.tools` entry point (plugins: install only trusted ones).

`tcv tools` shows what is installed and how to install the rest. `tcv setup` installs them by itself (see below). Tools not relevant to the project (e.g. cppcheck without C files) are skipped. The same vulnerabilities found by trivy, osv-scanner and pip-audit are merged into a single entry (same package + same CVE/GHSA).

### Data path (`flow`)

It needs no external programs. A piece of data enters in one file, goes through functions and classes in other files and ends up in a command: each line on its own looks harmless, the whole path does not. The report shows it step by step.

The severity depends on who controls the data:

| Where it ends up | Web requests, chat messages | Network responses | User, arguments, environment |
|---|---|---|---|
| System command, `eval`, unsafe pickle or YAML, text of a template (Jinja, Mako, Django, Tornado, Bottle) | critical | high | medium |
| Text of an SQL query | high | high | medium |
| Path of a file | high | medium | not reported |
| Address to contact | medium | - | - |
| Redirect target (`redirect`, `HttpResponseRedirect`, `RedirectResponse`) | medium | - | - |
| HTML page (`HTMLResponse`, `Markup`, `mark_safe`, `HttpResponse` and `make_response` without a different type, HTML text returned by a Flask route) | medium | - | - |
| Regular expression (`re.compile(q)`, `re.search(q, text)`) | medium | - | - |

A web request to a server that listens **only on this computer** weighs one level less, with a note saying where it is started: every start that serves that file must listen on `127.0.0.1`, `localhost` or `::1`. TCV reads `uvicorn.run` and `uvicorn.Config` (without `host` it is 127.0.0.1), `app.run` of Flask, Quart and Sanic, the command lines `uvicorn module:app`, `gunicorn` and `hypercorn` (in scripts, `Dockerfile`, `Procfile`, `launch.json`, argument lists in Python), and `[contesto] esposto = "locale"` in `.tcv.toml`. If a start listens on `0.0.0.0`, if the host cannot be read (a variable) or if no start is found, the severity stays as in the table; `esposto = "internet"` always leaves it. Starts in tests do not count.

It recognizes the checks already in place: conversions to numbers, `shlex.quote`, `os.path.basename`, `?` parameters, comparison with a list of allowed values, `isalnum`, `fullmatch`, `is_relative_to`, `os.path.commonpath([base, p]) == base`; for redirects `startswith("/")` together with rejecting `//` (on its own it is not enough: `//other-site` starts with `/`), a prefix that pins the page (`startswith("/orders/")`), `url_for`, `reverse` and functions like `url_has_allowed_host_and_scheme` or `is_safe_url`.

It also recognizes character-by-character cleaning (`c if c.isalnum() or c in "_-" else "_"`, `re.sub(r"[^\w-]", "_", name)`) and looks at which symbols remain: a name with `-` is harmless as a file, not inside an SQL query, where `--` opens a comment. If `/`, `\` or `:` remain, the path is still reported.

A check that is there but is not enough does not stop the path: the finding says which one it is, on which line, why it is not enough and how the right one is written. For example `replace("../", "")` (with `....//` it gives `../` again), `startswith(BASE)` without the final slash, `"example.com" in address`, a regular expression without `^` and `$`, a list of forbidden characters before a command.

The path can also be read in words, without AI: it is the first note of the finding (and `tcv.percorsi.spiega(trace, regola)` from Python), for example «L'input arriva da una richiesta web (request.args) in src/app.py alla riga 10, passa a carica() alla riga 12 e finisce nel testo di una query SQL in src/db.py alla riga 41.»; in English: «The input comes from a web request (request.args) in src/app.py at line 10, goes to carica() at line 12 and ends up in the text of an SQL query in src/db.py at line 41.» It also works with Opengrep paths.

It recognizes the frameworks that keep the data out of the SQL text or check its shape:

| Framework | Not reported | Reported |
|---|---|---|
| Django | the ORM (`Model.objects.filter/get/...`, `get_object_or_404`), `raw(sql, [params])`, `extra(where=[...], params=[...])` | the text of `raw()`, of `extra()` (`select`, `where`, `tables`, `order_by`) and of `RawSQL` composed with the data |
| SQLAlchemy | `select()`/`insert()`/`update()`/`delete()` and the ORM (`session.query(Model)`), `text("... :name")` with the parameters passed separately or with `.bindparams()` | `text()` and `literal_column()` composed with the data (f-string, `+`, `%`) |
| Pydantic | `int`, `float`, `bool`, `UUID`, date, `Literal`, `Enum`, `conint`, `constr(pattern=...)`, `Annotated[str, Field(pattern=...)]` fields, also in nested models and after `Model.model_validate(data)`; fields checked by a `@field_validator` that rejects the rest | free `str` fields, `Optional[str]`, `EmailStr` (the part before the @ accepts `/ ' \| $`), `model_construct()` which checks nothing |
| FastAPI | parameters with a type as above, `Query(pattern=...)`, `Depends(...)` (filled in by the program) | `Query()`, `Body()`, `Header()`, `Form()` with free text: they are request data |

For a regular expression what counts is what it lets through when it covers the whole text (`^[a-z0-9_-]+$`): `.`, `\S`, `[^...]` or an alternation outside the parentheses make it useless as a check.

Limits: Python only (for JavaScript/TypeScript there is `flow-js`, below); it does not follow calls decided at run time (`getattr`, callbacks) nor elements modified through a second name. A finding is a possible path, to be confirmed in review.

### Data path in JavaScript/TypeScript (`flow-js`)

The same job as `flow` for JavaScript and TypeScript: each function has a summary (what it returns, where its parameters end up, what it checks) recomputed until it no longer changes, and the path crosses functions, callbacks, classes and files (`require`, `import`, `export`, `tsconfig.json` aliases, `.js` pointing to a `.ts`). The report shows the path in the same format as `flow`.

Where the data comes in:

- web requests: Express, Koa, Fastify, `http.createServer`, WebSocket, Next.js routes (`app/**/route.ts`, `pages/api`, `getServerSideProps`);
- Electron: messages from the window (`ipcMain.handle`, `ipcMain.on`, `webContents` `ipc-message`, the functions exposed by the preload with `contextBridge`, exported functions with an `IpcMainInvokeEvent` parameter), the addresses of `will-navigate` and `setWindowOpenHandler`;
- the page: `location`, `document.URL`, `window.name`, `postMessage` messages, the router;
- network responses (`fetch`, axios, `http.get`) and, as local data, `process.argv` and `process.env`;
- Vencord plugins: the messages and users coming from Discord (`FluxDispatcher` events, `flux` and `render*` of `definePlugin`, `addMessageAccessory`, `addMessagePopoverButton`, message menus): whoever writes on Discord controls them, so they count as high towards files, HTML and SQL and critical towards commands and code.

The severity depends on who controls the data:

| Where it ends up | Web requests | Page, messages between windows | Electron window (IPC) | Network responses | Arguments, environment |
|---|---|---|---|---|---|
| System command (`exec`, `spawn` with the shell), code (`eval`, `new Function`, `vm`), text of a template (EJS, Handlebars, Pug, Nunjucks), rebuilt objects (`node-serialize`) | critical | high | high | high | medium |
| `require`/`import` of a name coming from outside | critical | high | high | high | - |
| Text of an SQL query (`query()`, Prisma's `$queryRawUnsafe`) | high | high | high | high | medium |
| MongoDB filter that can be an object (`{"$ne": null}`) | high | - | - | - | - |
| Path of a file (`fs`, `path.join`, `res.sendFile`) | high | medium | medium | medium | - |
| HTML of the page (`innerHTML`, `dangerouslySetInnerHTML`, `res.send` of HTML) | high | high | - | medium | - |
| External program (`shell.openExternal`, `loadURL`, `open`) | high | high | high | medium | - |
| Redirect | medium | medium | - | - | - |
| Prototype pollution (`obj[a][b] = value`, keys from outside, without a `__proto__` check) | high | medium | medium | medium | - |
| Address contacted by the server | medium | - | - | - | - |
| Regular expression (`new RegExp(q)`) | medium | - | - | - | - |

Not reported: `execFile` and `spawn` without a shell, queries with separate parameters (`?`, `$1`) and Prisma's `$queryRaw`/`$executeRaw` written as templates, conversions to numbers, `path.basename`, comparisons with fixed values or lists (`includes`, `has`, `switch`), regular expressions covering the whole text, `startsWith` with a fixed prefix, checks of `new URL(x).protocol`/`hostname`, Electron dialogs (`showOpenDialog`), and project functions that return `true` only for good values (`if (!isSafePath(p)) return`). A check that is there but is not enough is named in the finding, as in `flow`. TypeScript types, `as` and `!` check nothing at run time: the path goes through them.

It installs like eslint: `tcv setup --only flow-js` puts @babel/parser (pinned version, without running scripts) in a TCV folder. Without Node.js or without the parser the tool is skipped with the reason.

Tests on real projects (TCV 0.8.x, flow-js, parsing + analysis): THE-CORD 613 files in 4 s, 7 findings (6 in `rivela/native.ts`, a single cause: the folder chosen by the page is not restricted; 1 in the updater, file name taken from the GitHub release); another project (Windows) 274 files in 8 s, no findings, and on a copy with 4 dangerous IPC handlers added it finds them all; a large project's old `ui/` and `desktop/` 37 files in 2 s, no findings.

Limits: it does not follow handlers registered with computed names (`require(variable)` in a table, like another project's `electron/ipc/*.cjs`), computed properties and generated code; it reads at most 4000 files, skips minified files and those over 512 KB, and stops after 4 minutes with partial results (stated in the report). A finding is a possible path, to be confirmed in review.

### Supabase (`supabase`)

It runs only if the project uses Supabase (a `supabase/` folder or the library among the dependencies). The rules work on the files, with no network and no keys:

| Rule | What it finds | Where |
|---|---|---|
| SB-DB-001 | table in the `public` schema without RLS (or with RLS disabled later) | SQL migrations, in order |
| SB-DB-003 | always-true policy (`using (true)`, also set with `ALTER POLICY`) for anon or for every registered user; write policy that only looks at login (`auth.role() = 'authenticated'`, `auth.uid() is not null`) | |
| SB-DB-004 | policy that trusts `user_metadata`, which the user can change | |
| SB-DB-005, 006 | SECURITY DEFINER function callable from the APIs or without a fixed `search_path` | |
| SB-DB-007, 010 | view that bypasses RLS (missing `security_invoker`) or that exposes `auth.users` | |
| SB-STO-001, 003, 004 | public bucket; storage policy that allows writing without login or applies to all buckets | |
| SB-AUTH-004, 005, 006, SB-EDGE-001 | redirect addresses with `*`, tokens that last too long, rotation disabled, Edge Function without JWT | `supabase/config.toml` |
| SB-KEY-001, 002, 003 | service_role or secret key: **critical** in code that reaches the browser; `NEXT_PUBLIC_..._SERVICE_ROLE` variable | all the code |
| SB-KEY-004 | `SUPABASE_SERVICE_ROLE_KEY` (or another name of the service_role key) and `auth.admin` used in browser code: files with `"use client"`, or a browser-only app (Vite, React, Vue without Next, Nuxt, SvelteKit...) outside the server folders | JavaScript and TypeScript code |
| SB-KEY-005 | the service_role key put into the bundle by `next.config` (`env`) or `vite.config` (`define`, `envPrefix` with `SUPABASE_` or empty) | bundler configuration |

The finding describes what the project *writes*: changes made from the Supabase dashboard are not in the files.

### Tauri (`tauri`)

It reads `tauri.conf.json` (also JSON5 and `Tauri.toml`), Tauri 2 capabilities (`capabilities/*.json`, not the generated ones in `gen/`) and the `Cargo.toml` next to it. It looks for what gives the page more power than needed: a page with a flaw (an injected script, a compromised library) can do everything the permissions allow.

| Rule | What it finds |
|---|---|
| `tauri-allowlist-tutto` | Tauri 1, `allowlist` with `"all": true` |
| `tauri-fs-scope`, `tauri-asset-scope` | files reachable everywhere (`**`, `$HOME/**`, `fs:allow-home-*`): **high** if the page can also write |
| `tauri-shell`, `tauri-shell-open` | shell commands with free arguments (**high** if it is an interpreter: `sh`, `cmd`, `powershell`, `python`...), `shell.open` that opens anything |
| `tauri-http-scope` | `http` requests to any site |
| `tauri-remoto` | remote pages that call the app's commands (`dangerousRemoteDomainIpcAccess`, `remote.urls` in capabilities) |
| `tauri-csp`, `tauri-csp-modifica` | missing or `null` CSP, `dangerousDisableAssetCspModification`; if the windows load only external sites the missing CSP is only a note |
| `tauri-global-tauri`, `tauri-devtools` | `withGlobalTauri` (the APIs in `window.__TAURI__` for every script) and the `devtools` feature enabled in the shipped version |
| `tauri-comando-processo`, `tauri-comando-file` | a text argument of a `#[tauri::command]` (chosen by the page) reaches `Command::new` or its arguments (**high** for the program to launch) or an `std::fs` path without comparison with fixed values, `canonicalize` + `starts_with` or rejection of `..` |

### Discord plugins (`discord`)

It runs with client mods (Vencord, Equicord, BetterDiscord, Replugged and derived projects: `userplugins` folders, `*.plugin.js` files, `definePlugin` with Vencord imports). It does not report every `fetch`: a plugin that talks to another service is normal. It reports what an honest plugin does not do:

| Rule | What it finds | Severity |
|---|---|---|
| `discord-token-fuori` | the user's token (`getToken()`, `localStorage.token`) or cookies sent to a server that is not Discord's, or to a destination that cannot be seen, or passed to native code | **critical** if the server is written in the code, high otherwise |
| `discord-cerca-token` | searching for the token in the client's files (`Local Storage\leveldb`, the shape of tokens): it is what account-stealing programs do | high |
| `discord-token` | the plugin reads the token: low, high if the same file contacts external servers | |
| `discord-raccolta` | addresses of services used to collect stolen data (Discord webhooks, webhook.site, requestbin, Telegram bots...) | medium |
| `discord-codice-remoto`, `discord-script-remoto` | code downloaded and executed (`eval`, `new Function`, `import("https://...")`, `.then(eval)`), `<script>` loaded from external sites | high, medium |

### Web security (`web`)

Python (Flask, FastAPI/Starlette, Django) and JavaScript/TypeScript (Express, Koa, Next):

- **CORS**: any origin together with credentials (**high**: Flask-CORS, Starlette and django-cors-headers echo back the caller's origin; `origin: true` in `cors()`); open CORS without credentials is a low note
- **Cookies and sessions**: session or login cookies without `HttpOnly` or `Secure`, `SESSION_COOKIE_HTTPONLY = False`, `SameSite=None`, sessions with pickle, `express-session` secret written in the code; Django in production (`DEBUG = False`) without `SESSION_COOKIE_SECURE`
- **JWT**: signature not verified (`verify_signature: False`, jsonwebtoken's `jwt.decode` without ever calling `verify`), `none` algorithm, `jwt.decode` without `algorithms`, key written in the code, `ignoreExpiration`
- **Open redirects** in JavaScript (`res.redirect(req.query.next)`, `location.href` from the address bar); for Python `flow` follows them
- **Decimal numbers** (`numero-nan`): `float` parameters of FastAPI routes, `float()` on request data and Pydantic models received with decimal fields, without rejecting `nan` and `inf` (`allow_inf_nan=False`, `math.isfinite`)
- **Secrets in responses** (`risposta-segreto`): a FastAPI route that returns a model with a password, hash or private key field (also inherited or nested; not with `Field(exclude=True)` or `SecretStr`), a Django REST Framework `ModelSerializer` with `fields = "__all__"` on the user model
- **Routes without checks**: a route that changes data (POST, PUT, PATCH, DELETE) without the user check that other routes of the same app use (`Depends(get_current_user)`, `@login_required`, a middleware like `requireAuth`, `if (!req.user)`). Login, sign-up and webhook routes do not count. A check that applies to the whole app (middleware answering 401/403, `before_request`, router mounted behind a check) also protects the included routers. If an app never checks who is calling, a single informational note for the whole project: fine for a server that listens only on 127.0.0.1
- **Permissions**: a check that answers yes when it breaks (`permesso-in-errore`, medium); an allow list that lets everyone through when empty (`elenco-vuoto`, low)
- **Service pages**: a route that returns the whole environment or the whole configuration (`mostra-ambiente`, high if it does not check who is calling), debug routes left on in production (`rotta-debug`), GraphQL schema readable by anyone through a fixed value (`graphql-aperto`)
- **Login**: no limit on attempts in the whole project (`login-senza-limite`, a single entry), different answers if the user does not exist or if the password is wrong (`login-rivela-utente`), Express session not renewed after login (`sessione-non-rinnovata`): low
- **Lists without a maximum** (`limite-senza-massimo`, low): the request decides how many rows to read

These entries do not appear for code that runs only in development; if the server listens only on 127.0.0.1, debug routes and lists without a maximum become notes.

In tests the severity drops as for the other tools.

### Bundled rules

`src/tcv/rules/python-taint.yml` follows data coming from outside (input, arguments, environment variables, network responses, sockets) to:

- shell commands (CWE-78)
- `eval`/`exec`, `pickle`, unsafe `yaml.load` (CWE-94, CWE-502)
- the text of an SQL query (CWE-89); `?`/`%s` parameters are not reported, and with SQLAlchemy neither are `select()`/`insert()`/... and `bindparams()`; `text()`, `literal_column()` and `Model.objects.raw()` composed with the data are
- file paths (CWE-22)

Plus two simple checks: network requests without a `timeout` and TLS verification disabled. `int()`, `float()`, `shlex.quote()` count as sanitizers. With Opengrep the path is also followed through the functions of the same file.

`src/tcv/rules/javascript-taint.yml` does the same for JavaScript and TypeScript. The sources are HTTP requests (`req.query`, `req.body`, `req.params`, headers and cookies in Express, Koa and similar), the browser's address bar (`location.search`, `location.hash`, `document.URL`), the command line and the environment. The path goes to:

- shell commands with `child_process` (CWE-78); `execFile` and `spawn` with an argument list are not reported
- `eval`, `new Function`, `vm` and `setTimeout` with a string (CWE-94)
- the text of an SQL query (CWE-89); parameters (`?`, `$1`) are not reported
- file paths in `fs` and `res.sendFile` (CWE-22)
- page HTML: `innerHTML`, `document.write`, `insertAdjacentHTML` (CWE-79); `textContent` and `DOMPurify.sanitize` are not
- redirects (CWE-601) and addresses contacted by the server (SSRF, CWE-918)

`parseInt`, `Number` and similar count as sanitizers. With Opengrep the data is followed across the functions of the same file and the report shows the path step by step; with Semgrep CE only within a function.

`src/tcv/rules/web-sicurezza.yml` repeats with Opengrep the `web` and `crittografia` checks that are better read as a tree (objects over several lines, keys in another order): CORS with any origin and credentials (Express, Starlette, Flask-CORS), JWT with `none`, JWT key written in the code, `jwt.decode` without verification in Python, ECB (Node, CryptoJS, PyCryptodome). They have the same CWEs as the built-in tools, so on the same line they become a single entry.

## Installation

You need Python 3.11 or later ([python.org](https://www.python.org/downloads/); on Windows tick "Add Python to PATH").

1. Download the repository (GitHub Desktop: *Clone repository*, or *Code > Download ZIP*).
2. Open a terminal in the repository folder (Windows: right-click in the folder > *Open in Terminal*; macOS: Terminal, then `cd ` and drag the folder in).
3. Run (Windows):

```
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[scanners]"
```

On macOS and Linux: `python3 -m venv .venv` and then `.venv/bin/python -m pip install -e ".[scanners]"`.

The first command creates `.venv`, a Python environment just for TCV inside the repository folder; the second installs
TCV there **editable** (`-e`): the code stays the one in the folder, so after a `git pull` the new version applies
right away, and it also installs bandit, ruff, mypy and vulture. From then on you launch it with `tcv.cmd` (Windows)
or `./tcv.sh` from the repository folder, or with `.venv\Scripts\tcv`. Do not use `pip install .` without `-e`: it
copies TCV into Python, which stays at the old version after a `git pull`, and the Claude Code skill and the window,
which look for the repository's `.venv`, do not see it. When it is installed that way anyway (the GitHub action
does, for example), AGENTS.md, the manual of the commands, travels inside the package: `tcv --help` says at the
bottom where it is.

Without installing anything, from the repository folder: `tcv.cmd` (Windows) and `./tcv.sh` (macOS, Linux) use the Python of the `.venv` next to them if there is one, then the one in `TCV_PYTHON`, then `python`: the same order as the window. If they find no Python 3.11 or later they say so. They never look for Python (or other programs) in the current folder, and they start it with `-P`, so the modules of the folder you launch from do not come into play. The window (`tcv finestra`) does the same with the tcv behind its buttons.

### Or: the Docker image with everything inside

One download, the same tools on every computer and in CI (needs Docker):

```
docker run --rm -v "%cd%:/progetto" ghcr.io/z0cc0/the-code-verifier verifica /progetto --no-installa
docker run --rm -v "$PWD:/progetto" ghcr.io/z0cc0/the-code-verifier scan /progetto
```

The first line is for the Windows Command Prompt, the second for macOS, Linux and PowerShell (`${PWD}`). It contains Python, Java, PHP, Ruby, Node, Go, Rust, .NET and all the tools in `tcv tools`; tools published on GitHub are downloaded by TCV itself, with the digest checked. It is rebuilt and published with every version (`:latest` and `:<version>`). The image is public: no sign-in is needed to pull it.

### Installing the tools: `tcv setup`

```
tcv setup                  # the missing ones the followed projects need: MB of each, total, one question
tcv setup <folder>         # the ones a folder needs (without followed projects: the current folder)
tcv setup --all            # all the ones missing on this computer
tcv setup --only gitleaks,trivy
tcv setup --dry-run        # only shows the commands
tcv setup --yes            # without the question
tcv setup --aggiorna       # new versions (downloaded by TCV, pip and npm) and missing digests, without downloading again
tcv dottore                # folders, missing tools, digests, new versions (--rete: asks for them)
```

"Need" means the check would use them, according to each project's files and `.tcv.toml`: no SpotBugs without Java.
A project on the network or no longer found counts for the missing tools of its last check. The MB are those of the
December 2026 releases (an estimate for pip and npm): a new version may weigh a bit more or less. A tool that came
with a new TCV version (lychee, SwiftLint on Windows) does not install itself: `tcv projects.list` (fields
`installable` and `install`), `tcv progetti verifica` and the dashboard say which ones are missing and the command,
`tcv setup --progetti`. Install hints (`tcv tools`, reports) start with `tcv setup --only <name>` when TCV installs
the tool by itself; winget, brew and websites come after.

TCV remembers the digest of every executable it downloads: `tcv dottore` says whether it has changed in the meantime (and
`tcv setup --aggiorna` downloads it again). For those downloaded before TCV kept the digest, `tcv setup --aggiorna`
records it without downloading again: an executable published as is (osv-scanner, hadolint) is compared with the
release digest, already in the manifest; one extracted from an archive (zip, tar.gz, msi) is recorded as it is,
because the release only has the archive's digest (to compare it: `tcv tools.download tools=<name>`, which
downloads it again). New versions of the tools installed with pip and npm (checkov, eslint, tsc, jscpd, pyright,
flow-js, and bandit, ruff, mypy in TCV's environment) are asked from PyPI and the npm registry at most once a day;
without a network the last answer holds. For a package TCV pins to a range (`typescript@~6.0.0`) the latest version
inside the range counts. The versions in the report are the number (`1.9.4`, not `bandit.EXE 1.9.4`).
All TCV folders (tools, projects, cache) live in the **TCV
folder**: `%USERPROFILE%\.the-code-verifier` on Windows, `~/Library/Application Support/THE-CODE-VERIFIER` on macOS,
`~/.local/share/the-code-verifier` on Linux; `TCV_HOME` moves them together wherever you want. On Windows it is in the
profile and not in AppData on purpose: a program launched from the Claude app (or another Microsoft Store app) writes
new AppData folders into a private copy of the app, which the Start menu, the terminal and the window do not see and
which disappears when the app is uninstalled. Up to 1.1.2 it was `%LOCALAPPDATA%\THE-CODE-VERIFIER`: at the first
start TCV moves everything from there, and from the apps' private copies, into the new folder (once; it leaves
`SPOSTATA.txt` in the old one and says so). A piece in use stays where it is and TCV tries again at the next start;
`tcv dottore` says where the data is and whether something was left in an old folder. The paths TCV saves in its
folder (`strumenti.json`, `progetti.json`) are relative: moving it loses nothing.

The tools that publish an executable on GitHub (gitleaks, trivy, osv-scanner, hadolint, opengrep, shellcheck, golangci-lint (if Go is there), capa, zizmor, kube-linter, trufflehog, actionlint, squawk, lychee, cppcheck on Windows (TCV extracts the files from the official installer with `msiexec /a`, without installing it), swiftlint, if Java is there also pmd, spotbugs and detekt, and only on Linux and macOS, if PHP is there, phpstan and psalm: on Windows they are installed with composer) are **downloaded by THE CODE VERIFIER itself**, without package managers or administrator rights; PSScriptAnalyzer comes from the PowerShell Gallery, with its SHA-512 digest checked:

- only from each tool's official repository, written in TCV's code;
- only files for which GitHub publishes the SHA-256 digest, checked again after the download: a different file is thrown away;
- into the folder `%USERPROFILE%\.the-code-verifier\strumenti` (Windows), `~/Library/Application Support/THE-CODE-VERIFIER/strumenti` (macOS) or `~/.local/share/the-code-verifier/strumenti` (Linux), or into `TCV_TOOLS_DIR`. TCV finds them by itself, without touching the PATH. With `TCV_TOOLS_READONLY_DIR` TCV also looks in another tools folder, which it only reads: installs, updates and the manifest stay in the usual one (this is how TCV's tests use the real tools without being able to touch them).

For the others it uses `pip` (Python tools), `winget` on Windows and `brew` on macOS; those without an available package are listed with the link for manual installation.

## What it weighs

Version 1.2.2, on Windows 11 with a Ryzen 9 9950X3D (32 threads).

| | Memory | Processor | Graphics card | Disk |
|---|---|---|---|---|
| Window, at rest | 12 MB | 0% | 0% | 20 MB |
| Window, in use | 13 MB | 0.1% | 0% | |
| Engine, during a full check | 2.9 GB at most | 6% for about 2 minutes | not used | 6 MB |
| Analysis tools (`tcv setup`) | | | | 1.2 GB |
| Python packages, with the optional ones | | | | 0.65 GB |

- **The full check** is of a real project (TCV itself at 1.2.0, without the window), with an empty cache and the tools already installed. Memory and processor include every tool TCV starts. The engine is not running when there is no check.
- **To measure again**: `python scripts/footprint.py engine` and `python scripts/footprint.py window <pid>`.

## Using it with Claude Code

After downloading the repository (even onto the Desktop), once: double-click `installa-per-claude.cmd` (Windows) or `./tcv.sh claude installa` (macOS, Linux). It installs the `the-code-verifier` skill among the user's Claude Code skills, noting where TCV lives on this computer. From then on, in any session, just ask:

- «verify the project C:\projects\bot» → `tcv verifica`, then the summary and the problems to look at;
- «verify and fix this project» → verification, safe automatic fixes (`tcv fix`), review of the findings by Claude itself (no API and no cost: the verdicts go into `.tcv-reviews.json`), fixing in the code the confirmed problems, and a new verification;
- «check all my projects» → `tcv progetti verifica` and the dashboard;
- «does it follow the command system?» → the `guida` tool.

If you move the TCV folder, run `installa-per-claude.cmd` again from the new one. After TCV is updated the installed skill stays the old one: `tcv dottore` and `tcv verifica` warn when it is from another version (or points to a folder that no longer exists) and write the command that updates it (`tcv claude installa`, or `installa-per-claude.cmd` again). `tcv claude mostra` prints the skill, `tcv claude togli` removes it. To have TCV check every file while Claude edits it there is also the Claude Code hook (`tcv claude hook install`, see [Claude Code hooks](#claude-code-hooks-the-check-while-claude-works)): only if you want it.

## Ready-made prompts for Claude Code: `tcv prompt.build`

To hand the work to Claude Code (or to another chat) without writing the prompt by hand:

```
tcv prompt.list                                         # the requests, in four groups, with their fields
tcv prompt.build activity=fix                           # fix the problems of the project in --data
tcv prompt.build activity=fix project=my-app scope=security count=5 mode=proceed after=commit
tcv prompt.build activity=fix_one findings=9e6e6d85     # one specific problem
tcv prompt.build activity=question question="what should I fix before the release?"
```

The requests are in four groups:

- **Understand**: `results` (explain the results), `review` (is it a false alarm? the verdicts to give, saved with `verdicts.add`), `start` (where do I start), `explain` (one problem in plain words), `question` (a free question);
- **Check**: `recheck` (check again and compare), `security` (a security check), `release` (ready for a release or not, with the gate threshold);
- **Fix**: `fix` (fix the problems), `deps` (update the libraries, one per package), `simplify` (shorten the code: the rewrites TCV found, the twin functions and the ones that are too tangled), `fix_one` (fix this problem);
- **Improve**: `tests` (tests for the risky code), `ci_setup` (workflow, Dependabot, hook), `handover` (a report to pass on).

Each request uses only some fields, each with a default (`prompt.list` lists them with their options and help): **scope** (`scope=`: `all`, `security`, `bugs`, `deps`, `complexity`, the four numbers of `summary.read`), **how many** (`count=`: `5`, `10`, `all`), **how** (`mode=`: `ask_first` explain first and wait for the OK, `proceed` go ahead alone, `list_only` only a list, without touching the code), **at the end** (`after=`: `recheck` run the TCV check again and compare, `commit` a commit without Claude signatures and without push, `nothing`) and **notes** (`notes=`, a few words; secrets are masked). The prompt starts with the request and the choices made, then says where the project and the reports are, the exact tcv commands to run (with the path of `tcv.cmd` on this computer), the problems in compact form, the rules (no unrelated code, tests, no commits unless asked) and when the work is done. For secrets it gives only file, line and rule, never the value or the code around it. It is in the language in use and writes no files: with `--json` you also get the ids of the included problems, the choices and the length. The old names (`max_findings=`, `severity=`) still work. The window has the same thing in its Prompt screen.

## Language

Messages, help, reports, the window and the rule pages are in English (the default) or Italian. The language is chosen in this order (the first one present wins):

1. the `--lang it` or `--lang en` option, on any command (`tcv --lang en scan .`, `tcv --lang en status`);
2. the `TCV_LANG` environment variable (`it` or `en`);
3. the `lingua` key in the project's `.tcv.toml`:

```toml
[generale]
lingua = "en"
```

4. the person's own preference, valid for all projects, changed from the window (Settings) or with the command:

```
tcv exec preferences.change language=it     # Italian, for all the projects of this user
tcv exec preferences.change language=auto   # follow the system language
tcv exec preferences.change expert=true     # the expert view of the window (off by default)
tcv exec preferences.read                   # chosen language, language in use and where it comes from, expert view
```

   The preference lives in `preferences.json` in the TCV folder (`%USERPROFILE%\.the-code-verifier`, or `TCV_HOME`), never in a project;
5. otherwise English. With the preference `auto` TCV follows the system: Italian if the language of the Windows interface (or `LANG` on Linux and macOS) starts with `it`, English otherwise. Who already used TCV before 1.2.2 without choosing a language stays on `auto` and finds it as it was.

Only text meant for people changes: command names, options, JSON keys and rule ids stay the same in both languages. The messages of TCV's own checks (and the steps of the data path), the coverage gaps, the warnings, the limits, the score formula and the tool details are saved in both languages, so a report already written can be read in the other language without scanning again; the messages of external tools (bandit, ruff, semgrep...) stay as the tool writes them, usually in English. The files TCV writes into a project (`tcv.yml`, `dependabot.yml`, the `.tcv.toml` of `tcv init`, the lines added by `tcv fix`) have their comments in the language in use.

## Usage

The simplest way: one command that does everything.

```
tcv verifica C:\path\to\project       # missing tools, scan, comparison, problems to look at
tcv verifica . --yes                   # installs the useful missing tools without asking
tcv verifica . --claude                # also has Claude judge the findings to review (costs money)
```

`tcv verifica` checks which tools this project would need and are missing, and offers to install them (downloaded by TCV when possible). Then it analyzes the project, compares with the previous verification (new and resolved), writes `tcv-report/` (HTML, Markdown, `review.md`, `report.pdf` and `report.txt`) and prints the problems to look at first. With `--claude` it adds the automatic review and rewrites the report with the verdicts. It exits with 1 if the `[gate] fail_on` threshold in `.tcv.toml` is exceeded.

**In Windows PowerShell 5.1** (Windows' own `powershell.exe`) two things that TCV fixes by itself:

- a quoted path ending with `\`, as Tab completion writes it (`tcv scan "C:\my projects\bot\" --only secrets`), becomes for PowerShell 5.1 `C:\my projects\bot" --only secrets`, a single argument that swallows the options: TCV splits it again as it was written;
- captured output (`$x = tcv ...`, `tcv ... > file.txt`, `tcv ... | Select-String ...`) is read by PowerShell with the console code page (usually 850), not as UTF-8: TCV notices and writes in that code page, so accented letters arrive intact (characters the code page lacks become `?`). The command system (`tcv exec ... --json`, `tcv run`, `tcv commands`...) instead always writes UTF-8, as THE COMMAND requires: to capture it from PowerShell 5.1, once per session (or in the profile):

```
[Console]::OutputEncoding = [Text.Encoding]::UTF8
```

With this line the other TCV outputs stay UTF-8 too, with no character lost. The Command Prompt (`cmd /c tcv ... > file.txt` writes UTF-8), output shown on screen, the window and the VS Code extension do not need it.

### In the GitHub CI of your projects: `tcv ci installa`

```
tcv ci installa C:\projects\bot                 # writes .github/workflows/tcv.yml
tcv ci installa . --fail-on critical             # the job fails on a critical problem
tcv ci leggi .                                   # is it there? which version?
tcv ci dependabot .                              # writes .github/dependabot.yml
```

Options of `tcv ci installa`:

- `--runner self-hosted` (or labels: `--runner self-hosted,windows`): the job runs on a PC registered as a runner of the repository instead of on GitHub's servers, and uses no minutes. It must be registered once from the repository (Settings > Actions > Runners > New self-hosted runner) and stays on as a service; use it only in private repositories, because whoever opens a pull request in a public repository could run code on that PC. The runner needs Python, Git and a bash shell (on Windows, Git's).
- `--riutilizzabile`: `tcv.yml` becomes short and calls TCV's reusable workflow (`.github/workflows/tcv-riutilizzabile.yml`), pinned to the version's SHA: to update all the steps in a project you only change that line.

In pull requests the comment lists only the **new problems**: the action also analyzes the base on the same files and compares (`only-new-in-pr: false` to get everything as before). The same by hand: `tcv scan <base> --files @list.txt` and then `tcv scan . --baseline <base>/report.json --format pr` writes `report-pr.md`.

`tcv ci dependabot` writes the Dependabot configuration for the ecosystems it finds (npm, pip, Cargo, Go, Docker, NuGet, Maven, Gradle, Composer, Bundler and workflow actions, each in its folder): every week a pull request with the new versions, minor updates and fixes grouped together. It only replaces a file written by TCV.

Then the file goes into the repository with a commit. On every push and pull request TCV checks the changed files, every Monday the whole project (for vulnerabilities published in the meantime), and by hand whenever you like. The summary goes to the job page and to a pull request comment, the full report to the `tcv-report` artifact, the findings to the **Security** tab if the repository has it (public, or private with GitHub Code Security: if it is missing, that step does not stop the job). Before the scan the action downloads gitleaks, trivy, osv-scanner, opengrep, shellcheck and hadolint by itself, with the digest checked. The action is pinned to the commit SHA of the TCV version.

The action is public: any repository can use it. In a private repository each run uses GitHub Actions minutes of the plan (about 3-6 minutes; push checks only look at the changed files): when the minutes or the spending limit run out, the job does not start and shows as failed after a few seconds.

### All projects in one place: `tcv progetti`

```
tcv progetti aggiungi C:\projects\bot          # a folder
tcv progetti aggiungi github:owner/name         # a GitHub repository (cloned by TCV)
tcv progetti aggiungi C:\projects\bot --nome BOT   # with a chosen name (default: the folder's or the repository's)
tcv progetti verifica --apri                    # verifies all of them and opens the dashboard
tcv progetti verifica my-app                    # only one
tcv progetti verifica --tutto                   # unchanged ones too
tcv progetti elenco                             # riskiest first
```

The list belongs to TCV, not to a project: it lives in `%USERPROFILE%\.the-code-verifier\progetti` (or `TCV_PROGETTI_DIR`). A GitHub repository is cloned there with the computer's git and updated before every verification. For each project `tcv progetti verifica` does what `tcv verifica` does (comparison with the previous time, report in `tcv-report/`, history), then writes `cruscotto.html`: one project per row, riskiest first, with scores, severe problems, new ones, ones to review, the result of the guide check, the trend of the last verifications and the link to the report. Below, a card per project (the three riskiest open): how security has changed since the last verification, how many new and resolved problems, **the three to look at first** (only those that count in the score, in priority order) and **the commands to fix them** (`tcv fix` if there are safe fixes, `tcv setup` for missing tools, reviewing the findings). For GitHub projects the commands point to your own copy: TCV's is reset at every verification. `--untrusted` when adding projects you do not trust. For a **folder** TCV writes nothing into the project: report and history stay in its own folder (`--report-dentro` for the opposite). Network folders work too, like the Mac's (`\\\\192.0.2.10\\...`): TCV makes a temporary local copy and analyzes that. A GitHub repository is cloned starting from one of your clones of the same repository, if there is one (`TCV_CLONI_LOCALI`, otherwise the usual folders). An unchanged project (same commit without changes, same TCV version, verified less than 20 hours ago) is not verified again: the dashboard stays as before and the command says so (`unchanged=...`).

**The dashboard** (`cruscotto.html`, a single file, with no external libraries or addresses): at the top the overall numbers and **what changed since yesterday** (security problems that appeared and were resolved, scores up or down, compared with the state saved on the last day before today); then the **trend of all projects** in a chart (one line per project and the average, with values on hover and the table of numbers), the **families** with the overall score, the projects table with **search, filters** (family, only with severe problems, only with news since yesterday, only with failed verifications) and **sorting** by clicking the columns, and for each project the chart of security and probable defects over time. Light or dark like the system.

**Families**: projects whose names start the same way stay together (shop, shop-web, shop-app -> shop; a start made only of articles, like THE in THE-SHOP and THE-BLOG, does not count). The overall security is the average of the verified projects, with the weakest next to it. To choose it by hand: `tcv progetti cambia my-app --famiglia apps` (`-` none, `auto` from the name again); `tcv progetti famiglie` lists them.

```
tcv progetti notte                       # the nightly round, by hand
tcv progetti pianifica --ora 03:00       # creates the Windows task that runs it every night
tcv progetti pianifica --prova           # shows the schtasks command it would run, without changing anything
tcv progetti pianifica --togli           # removes the task
tcv progetti settimanale                 # writes the weekly report now
tcv progetti rapporti                    # the reports ready to forward to the projects' chats
tcv progetti cambia my-app --chat "My App"
tcv progetti cambia my-app --nome App      # the name to show
tcv notifiche telegram --chat 123456789  # asks for the bot token without showing it
tcv notifiche telegram --chat 123456789 --token <token>   # without asking (the token stays in the terminal history)
tcv notifiche prova | spegni | accendi | togli
```

**The nightly round** (`tcv progetti notte`) verifies the projects one at a time and saves each one's report and history right away, with the state of the round in `progetti\giro.json`: if the computer shuts down halfway, the next round (within 36 hours) restarts from the project it had reached; a round finished less than 20 hours ago is not repeated (`--tutto` to repeat it). The task created by `tcv progetti pianifica` (with `schtasks` and an XML file, without administrator rights and without a window) runs it every night at the chosen time, **as soon as possible if the computer was off at that time**, and 10 minutes after logging in: so an interrupted round restarts by itself. The output goes to `progetti\notte.log`. The TCV folder is in the profile, outside AppData: the task and the Claude app see the same one. A task created before 1.1.3 still points to the old folder: recreate it with `tcv progetti pianifica`.

After every verification of the projects (nightly or by hand) TCV saves the state of the day (`progetti\storico\YYYY-MM-DD.json`, kept 400 days), rewrites the dashboard and:

- **reports for the projects' chats**: for each project with news (new or resolved problems, changed scores) it writes `progetti\rapporti\<project>.md`, with only what concerns that project, ready to forward to its chat (for example “My App”: `--chat` of `tcv progetti cambia`, otherwise the project name). `tcv progetti rapporti` lists them, most recent first.
- **weekly report**: at the start of each week `progetti\settimanali\YYYY-Www.md` and `.html`, with what changed in seven days, family by family and project by project.
- **Telegram notification**, only if configured: a message when a **new critical or high** security problem appears (the first time it records the existing ones, without sending anything). The bot token and chat live in `notifiche.json` in the TCV folder (`%USERPROFILE%\.the-code-verifier`), never in the projects, reports or logs, and the token is never shown. If Telegram does not answer, the message is retried at the next verification. It is the only thing in the round that contacts an external service, and only if you configure it.

### The window: `tcv finestra`

A simple window for those who prefer buttons to the terminal (black, red `#ff1f1f`, thin lines). Three screens in the bar on the left, each with a line under its title that says what it is for, and the settings behind the gear:

- **Check**: you choose the project from the menu (the last item, «Add a folder…», adds one with `projects.add`) and press **CHECK**; while it works it says what it is doing and for how long, with **STOP**. Then, and also when the window opens, a card says how it went in one sentence («To fix: 3 serious problems»; «No serious problem, but 7 to look at»; «Cannot be rated: 3 Go files not checked»; «All good» only if there are no serious problems, all the code was looked at, the security score is green and the code score is not red), with score, when, and the saved reports; **four numbers** (Security, Bugs, Old libraries, Hard code), each with how many are serious; **the three worst problems** in plain words with file and line (the same problem in several places counts once, with «+ N more»); under the numbers, if some code can be made shorter, one line («12 spots can be simplified: 85 fewer lines») that opens that group in Problems: it is not a fifth number, because it is not an error; the buttons **FIX THEM WITH CLAUDE** (the Prompt with «Fix the problems» already built), **OPEN THE PDF REPORT** (and TXT, HTML page, folder), **SEE ALL** and **AUTOMATIC FIXES**: the changes TCV can make by itself (the tools' ones too, so they can be more than the counted problems), shown line by line (before and after) and applied after a confirmation, with BACK to return (those that only make the code shorter are chosen one by one: ALL does not take them). Everything comes from `summary.read`;
- **Problems**: the problems of the chosen project, most urgent first, with the buttons All, Serious, Security, Bugs, Libraries, Hard code (the same numbers as Check, `findings.list counted=true bucket=...`); each row has the severity dot, the problem in plain words and the file with the line. Opened, the explanation of `findings.explain` (what it is, why it is a problem, how to fix it, the wrong and the correct example), the surrounding code and **ASK CLAUDE: EXPLAIN IT / FIX IT / IS IT A FALSE ALARM?**, which open the Prompt with that request and that problem, already built. The last button, **Can be simplified**, shows the pieces that do the same thing in fewer lines, biggest saving first: instead of the severity there is how many lines go away («−8 LINES») and, once opened, how far you can trust it (does the same thing, to be checked, an idea), the code **AS IT IS** and **WHAT IT BECOMES**, what to watch out for and the other places with the same steps. **SIMPLIFY IT** opens the Prompt with that request; **I DON'T NEED IT** removes the spot from the list (a verdict with the reason already written) and puts it under **SET ASIDE**, where you can put it back;
- **Prompt**: the message for Claude Code, guided step by step. You choose **what you want to do** (Understand, Check, Fix, Improve) and the request, then touch the button fields (scope, how many, how, at the end) and, if needed, a note; the default choices are already on, and at every click tcv rewrites the message (`prompt.build`) on the right. **COPY** puts it on the clipboard and turns into «✓ COPIED»; next to it, how many problems went in and how many characters. The requests, the fields and the options all come from `prompt.list`;
- **Settings** (the gear): the **language** (automatic, italiano, English: `preferences.change`; the window switches at once, and the commands and reports follow the same choice) and the **expert view**.

The **expert view** (off at first, saved in `preferences.json` as `expert`) removes nothing, it shows more: in Check **CHECK ALL** (with «redo the unchanged ones too» and the summary of all projects), «what to do now» (at most three steps with their button) and the table of followed projects with security (and how much it changed), defects, serious, active, new, to review, the last check and the trend; in Problems active, suppressed or all, severity, to review, new, the rule and the tool, the data path and the verdict (confirmed, false positive, uncertain, with the reason); in Settings the essential choices of the project's `.tcv.toml` (threshold, only new, cache, online dependencies, tests, maximum time, excluded folders), the Git hook and the list of followed projects.

Reports open with the Windows program for that kind of file. If a project was checked by a version that did not write the PDF or the TXT yet, the menu says «create» and the window has `report.write` write them before opening them (the summary, `projects.dashboard`). With `TCV_LANG` (or `tcv --lang`) the language stays the one given at opening, and Settings says so.

The window has no logic of its own: each button runs a registry command (`tcv exec <command> --json`, reads with `tcv run - --json`) and shows what comes back, so it does exactly what the terminal does; the table of buttons is in `finestra/src/bottoni.rs`. Once a second it checks whether the state files have changed (for example by a command given from the terminal) and reloads by itself.

It is a program in Rust and [Slint](https://slint.dev) in the `finestra/` folder. It is built once (you need [Rust](https://rustup.rs); the first time cargo downloads the libraries from crates.io, a few minutes):

```
cargo build --release --manifest-path finestra\Cargo.toml
tcv finestra                     # opens the window
tcv finestra --menu-start        # puts «THE CODE VERIFIER» in the Start menu (Windows), with its icon
```

`tcv finestra` without the window built prints the command that builds it. The Start menu shortcut opens the window with the same Python as whoever created it: it must be recreated if you change Python environment or move the repository.

### Automatic fixes: `tcv fix`

```
tcv fix . --dry-run                    # shows the changes, touches nothing
tcv fix .                              # shows the changes and asks for confirmation
tcv fix . --yes --only unpinned-action # only GitHub actions, without asking
```

It fixes by itself what has a single safe solution:

- GitHub actions (`uses: actions/checkout@v5`, in workflows and in `action.yml` files) -> the SHA of the commit the tag points to today, with the tag in a comment: same code, but it no longer changes by itself;
- Python requirements without a version (`flask`) -> the version installed in the project's virtual environment (no made-up version: without an environment the requirement stays as it is);
- Docker Hub images without a tag or with `latest` (`FROM python`, `image: postgres`) -> today's digest;
- Expert Advisor orders alone on a line (`trade.Buy(...);`, `OrderSend(...);`) (`--only mql-esito-ignorato`) -> `if(!trade.Buy(...)) Print(...)` with the broker's error code; calls over several lines must be fixed by hand;
- installs without a version in workflows (`npm install -g eslint`, `pip install ruff`) (`--only installazione-senza-versione`) -> today's latest version (`eslint@10.17.0`, `ruff==0.12.3`): every run installs the same one, not the one published tomorrow (possibly compromised); `-r requirements.txt`, paths, `${{ }}` expressions and quoted arguments stay as they are;
- `${{ github.event.issue.title }}` and similar inside `run:` (`--only template-injection`) -> the value goes into an `env:` variable of the step and the script reads it as a variable (`"${ISSUE_TITLE}"`, in PowerShell `${env:ISSUE_TITLE}`): a title like `"; curl ... | sh` no longer becomes a command. Expressions in single quotes and jobs with `runs-on` from a matrix are listed;
- workflows without `permissions:` (`--only permessi-workflow`) -> the permissions needed for what the workflow does (`contents: read`, plus `contents: write` for releases, `pull-requests: write` for comments, `id-token: write` for publishing with OIDC...); if the workflow uses the token in ways TCV cannot read (`github-script`, `gh api`) it is listed;
- Python (`--only timeout-mancante,yaml-load,shell-fisso,usedforsecurity`): `timeout=30` on `requests` calls that lack it, `yaml.load(x)` -> `yaml.safe_load(x)`, `subprocess.run("git status", shell=True)` -> `subprocess.run(["git", "status"])` (only fixed commands without special characters that are not cmd.exe commands), `usedforsecurity=False` on `md5`/`sha1` used for caches, names and keys (those that might serve security are listed). Every fixed file must still parse, otherwise nothing changes;
- Python and JavaScript code, only where a TCV rule reports the case (`--only` with the name of the fix). Safe: forgotten `breakpoint()` and `pdb.set_trace()` are removed, along with the import left unused (`debugger-dimenticato`); `x: list = []` in a dataclass becomes `field(default_factory=list)` (`dataclass-mutabile`). The others are proposals (see below):
  - comparisons of signatures and tokens -> `hmac.compare_digest` or `crypto.timingSafeEqual` (`confronto-non-costante`);
  - tar `extractall(d)` -> `filter="data"`, with a warning if the project asks for a Python without that parameter (`tar-senza-filtro`);
  - `random` for secrets -> `secrets` (`random-per-segreti`); `tempfile.mktemp()` -> `NamedTemporaryFile(delete=False).name` (`mktemp`);
  - `jinja2.Environment` without autoescape (`jinja2-autoescape`); session cookies without `secure`/`httponly`/`samesite` (`cookie-insicuro`); `jwt.decode` without signature verification, when the key and algorithms are there (`jwt-senza-firma`); `send_file(f"dir/{name}")` with a name from outside -> `send_from_directory` (`send-file-percorso`);
  - `with threading.Lock():` -> a lock created only once (`lock-inutile`); `x == np.nan` -> `np.isnan(x)` (`confronto-nan`); `float()` and Pydantic `float` fields with outside data -> nan and inf rejected (`numero-nan`);
  - concatenated SQL queries -> placeholders and parameters: sqlite3, psycopg/MySQL, SQLAlchemy `text` (`sql-concatenato`).

  `verify=False` (`certificato-non-controllato`) and the cases TCV does not recognize (for example a table name in the query) stay as notes, to be fixed by hand;
- **the tools' own fixes**, those that ruff, zizmor, ESLint, shellcheck, PSScriptAnalyzer, Opengrep and clippy can make by themselves (`--only ruff`, `--only zizmor`...). Each tool fixes in a temporary copy, never in the real folder; TCV makes one fix per changed piece, with the rule that asked for it (`ruff/F632`), and keeps it only if, when the copy is checked again, the problem disappears and no others appear:
  - ruff: the safe fixes of the defect rules TCV has it check (unused imports, `x is "a"`, f-strings without placeholders...); those ruff calls unsafe (`def f(a=[])` -> `a=None`) are proposals. Fixes that only silence (`zip(..., strict=False)`, `encoding="locale"`, the renamed variable) are not offered, nor is removing an unused variable (often it is a defect: it was meant to be used);
  - zizmor: the safe ones (`--fix=safe`: `github.actor`, which can be spoofed, obfuscated `uses:` paths), the others as proposals; not template-injection and artipacked, which TCV already fixes (`template-injection`, `checkout-token`);
  - ESLint: with the project's configuration (only if trusted) the automatic fixes of the rules that find problems, not style; with TCV's rules the suggestions, as proposals (`x === NaN` -> `Number.isNaN(x)`);
  - shellcheck (the `-f diff` diff) and PSScriptAnalyzer (`-Fix`, only in the files where the last scan heard from it, or all with `--only psscriptanalyzer`): proposals;
  - Opengrep: the `fix` field of the rules that have one, as a proposal; only when asked (`--only opengrep`), because it redoes the whole scan;
  - clippy: `cargo clippy --fix`, only when asked (`--only clippy`) and never with `--untrusted`, because it builds the project. The compiler checks again: if a fix does not compile cargo removes them all, and TCV retries without that rule (at most three times).

  Lines with `tcv: ignore` are not touched;
- files with secrets kept in git, only on request (`--only file-sensibili`): `.env`, private keys, keystores, `credentials.json`... go into `.gitignore` and leave the index with `git rm --cached` (they stay on disk). They remain in the history: real keys must be changed;
- `actions/checkout` without `persist-credentials: false` (`--only checkout-token`) -> adds it, so the GitHub token does not stay in the folder for the following steps; not in jobs that use git with the credentials (`git push`, `git commit`, actions that publish), which are listed;
- **vulnerable dependencies** (`--only vulnerable-dependency`), asked of osv-scanner, trivy and pip-audit, when there is a fixed version in the same line (same major version; for 0.x the same minor):
  - `requirements*.txt` with `name==version` -> the fixed version;
  - pnpm -> an `overrides` entry in `pnpm-workspace.yaml` (or in `package.json`) that touches only the affected versions (`"ws@>=8.0.0 <8.23.0": "^8.23.0"`), then `pnpm install --lockfile-only --ignore-scripts`;
  - npm -> the same in the `overrides` of `package.json`, then `npm install --package-lock-only --ignore-scripts`;
  - Cargo -> `cargo update -p name@version --precise <fixed>`.

  For a major version jump TCV also says where the package comes from: «jszip 2.7.0 comes from zip-local (zip-local > jszip): fix it by updating zip-local» (read from pnpm-lock.yaml, package-lock.json or Cargo.lock). The same chain appears in the notes of every dependency warning. For npm and pnpm TCV also asks the registry which version of the direct dependency already uses a fixed version («wait-on 9.0.0 uses axios ^1.12.1, which includes 1.21.0»), or says that none does and the library must be replaced.

  If `pnpm-workspace.yaml` has `minimumReleaseAge`, a recently released fixed version would be held back by the wait: TCV puts it in `minimumReleaseAgeExclude` (only that exact version, `"ws@8.23.0"`), so the security fix goes through right away. With `min-release-age` in `.npmrc` TCV warns that the package may need to go in `min-release-age-exclude`.

  The commands only update the lockfile and do not run the packages' scripts; `tcv fix --yes` runs them if the program is there, otherwise it says to run them. A major version jump (jszip 2 -> 3) is not done automatically: it can change the API, so it is listed. RUSTSEC «no longer maintained» advisories are not vulnerabilities and drop to low.

- **waiting time for new versions** (`--only dipendenze-senza-attesa`): a line that makes installs wait 7 days for a just-released version: `minimumReleaseAge: 10080` (minutes) in `pnpm-workspace.yaml`, `min-release-age=7` in `.npmrc`, `exclude-newer = "7 days"` in `[tool.uv]` of `pyproject.toml` (or in `uv.toml`), `minimumReleaseAge = 604800` (seconds) in `[install]` of `bunfig.toml`, `cooldown: default-days: 7` in every entry of `.github/dependabot.yml`. The `dependabot.yml` written by `tcv ci dependabot` also has the cooldown (security updates still arrive right away).

**Proposals** change what the program does in some case: `tcv fix` shows them separately, each with its diff and its id, and does not apply them (not even with `--yes`); they are applied one by one with `tcv exec fixes.apply fixes=<id>`. In the registry they have `sicura=false`, and `fixes.apply` with `tutte` skips and lists them (`da_scegliere`).

With `--pr` the fixes go into a new branch (`tcv/correzioni-<date>`), with a commit, the push and the pull request (with `gh`; without it, TCV writes the address to open it); then it goes back to the previous branch. It needs a folder without unsaved changes. The project's git hooks (pre-commit, commit-msg, pre-push...) run as if you made the commit yourself; with `--untrusted` they do not.

It needs the network (GitHub with `git ls-remote`, Docker Hub, the vulnerability databases). What cannot be fixed is listed and left as it is; a line that changed in the meantime is skipped; files keep their line endings.

All the commands:

```
tcv tools                              # available tools
tcv --version                          # TCV's version
tcv init                               # creates a commented .tcv.toml in the project
tcv init --force                       # rewrites it even if it already exists
tcv scan C:\path\to\project            # analyzes a folder
tcv scan . --only bandit,gitleaks      # only some tools
tcv scan . --skip trivy,checkov        # all but these
tcv scan . --format json,html,sarif,md # report formats
tcv scan . --baseline old/report.json          # marks new / already present / resolved
tcv scan . --baseline old/report.json --fail-on high --only-new   # blocks only new problems
tcv scan C:\downloads\project --untrusted      # untrusted project: does not run its code
tcv scan . --verifica-segreti          # asks the services whether the secrets found still work
tcv scan . --immagini my-app:latest    # also already built Docker images (needs Docker)
tcv dast http://localhost:3000         # tests the live site with ZAP (needs Docker)
tcv fuzz myproject.reader:read --secondi 60   # tests a function with random data (atheris)
tcv scan . --changed                   # only files with uncommitted changes
tcv scan . --changed origin/main       # only what the branch changed (pull request)
tcv scan . --staged                    # only the files of the next commit (used by the Git hook)
tcv scan . --cache                     # reuses the results if no file has changed
tcv scan . --fail-on-tool-error        # exits with 3 if a tool fails to run
tcv scan . --timeout 600 --jobs 2      # at most 600 seconds per tool (default 1800), 2 at a time (default up to 4)
tcv scan . --quiet                     # no progress and no top ten: summary and report only
tcv scan . --verbose                   # the summary also lists the skipped tools
tcv report tcv-report/report.json --format md,sarif   # rewrites the report without scanning again
tcv config .                           # effective configuration and unknown keys in .tcv.toml
tcv --lang en scan .                   # messages and reports in English (see «Language»)
```

With `--changed`, `--staged` or `--files` only the findings in the given files remain (and those whose data path goes through one of them), and tools those files do not concern are skipped: changing only a README does not run bandit or trivy. The tools that allow it get only those files instead of the whole project: bandit, ruff, Opengrep (one `--include` per file, so `.semgrepignore` and `--exclude` still apply), gitleaks (the files as they are now and, with `--changed REF`, the commits from REF on: the full scan checks the whole history), ESLint (with TCV's rules or with an `eslint.config.*`), cppcheck (the whole project if a `.h` header changed), PSScriptAnalyzer, like shellcheck and flawfinder already did; flow follows the data in the given files, in those they import and in those that import them and use the network or a web server. The tools that only make sense on the whole project (mypy, pyright, tsc, vulture, jscpd, pysa, the program guide) are skipped in partial scans, with the reason in the detail, unless asked for by name (`--only mypy`) or listed in `[gate] require`. The others (dependencies, trivy, clippy...) run on the whole project as before, if something among the given files concerns them. On a copy of a large project one file with the hook's tools goes from 20-24 seconds to about 4, and `--changed` with one changed file from 34-40 to 6-9. A partial scan does not enter the history. In the GitHub action: `changed: ${{ github.event.pull_request.base.sha }}` with `actions/checkout` and `fetch-depth: 0`.

Exit codes of `tcv scan`: `0` success, `1` threshold exceeded, `2` wrong usage or configuration, `3` a tool failed (only with `--fail-on-tool-error` or `[gate] fail_on_tool_error = true`).

The terminal shows the ten findings to look at first (`--top N` to change the number). In all reports findings are in order of urgency: severity, then secrets, dependencies with a fixed version available, problems confirmed in review, data path, new, reported by several tools.

The report ends up in `<project>/tcv-report/`:

| File | Use |
|---|---|
| `report.html` | to open in the browser: filters, highlighted code around each finding, data path to follow step by step, comparison, and at the bottom the rule pages of the report (what it means, wrong and correct example) |
| `report.json` | complete data; also serves as `--baseline` for the next scan |
| `report.sarif` | standard format: GitHub code scanning, the VS Code SARIF extension. Each rule carries its page (what it means, why, how to fix it, the examples) in text and Markdown, the link to the pages file and, only for security rules, the `security` tag and `security-severity` (the highest severity among its findings), which GitHub uses to sort and filter alerts |
| `report.md` | summary to paste into a pull request or a note |
| `report-pr.md` | like `report.md`, but with a comparison (`--baseline`) it lists only the new problems: it is the pull request comment (`--format pr`) |
| `review.md` | document for the assisted review (see below) |
| `dashboard.html` | trend of scores and findings across scans, with `--format dashboard` or `tcv dashboard` |
| `sbom.cdx.json` | list of all dependencies with version and license (CycloneDX 1.5), written by `tcv verifica` or with `--format sbom`; licenses of packages not installed come from deps.dev (`[dependencies] licenze_online = false` not to ask) |
| `report.openvex.json` | with `--format vex`: the dependency vulnerabilities that do not affect the project, in OpenVEX format (see «VEX» below) |
| `attestato.html` | verification certificate to print or save as PDF for whoever receives the program: scores, problems by severity, tools with version, SHA-256 digests of report and SBOM; with `tcv attestato` (`--nome` for the program name to show) |

The comparison recognizes the same problem even if the code has moved to another line.

### A finding explained: `tcv spiega` and `tcv regola`

```
tcv spiega 9e6e6d85                     # a finding of the last verification, in plain words
tcv spiega 9e6e6d85 C:\projects\bot     # of another project
tcv regola B608                         # the page of a rule (also S608, ruff/S608, bandit/B608)
tcv regola --strumento zizmor           # the pages of a tool; --cerca pickle to search
```

`tcv spiega` puts together, without AI, what is known about the finding: what happens, the surrounding code (the line marked with `>`), the data path in words («the input comes from here, goes through here, ends up there»), why it is a problem, how to fix it with a wrong and a correct example, the review verdict and the other tools that report it. The id is the report's (the first 8 characters are enough; `tcv findings.list` lists them).

The rule pages are TCV data (`src/tcv/regole/<tool>.pagine.toml`, 752 pages): all of TCV's built-in rules, a generic page for tools added as plugins and the most frequent rules of the external tools (bandit and the ruff S rules that say the same thing, ruff, opengrep, zizmor, actionlint, gitleaks, eslint, mypy, PSScriptAnalyzer, clippy, shellcheck, osv-scanner, trivy, pip-audit...), with a generic page for the rules of a tool that have no page of their own. On the real reports of the followed projects 99% of findings have their page. The HTML report links to them from each finding, `tcv spiega` uses them, `tcv regola` shows them; for an AI: `rules.list`, `rules.read`, `findings.explain`. Each page has its Italian text and, next to it, the English one (`titolo_en`, `significa_en`, `perche_en`, `correggi_en`), shown with `--lang en`; the comments and text lines of the examples are translated too (`src/tcv/regole/esempi.en.toml`, one line per comment, valid in every page).

### Comparing two versions: `tcv confronta`

```
tcv confronta v0.8.3 v0.8.4             # two tags (or commits, or branches) of the project in the current folder
tcv confronta HEAD~10                   # ten commits ago against the latest
tcv confronta C:\old C:\new             # two folders
tcv confronta v1 --only bandit,secrets --path C:\projects\bot --out C:\temp\comparison
```

Each Git version is verified in a temporary clone (`git clone --shared` and then the checkout of the commit), which is deleted at the end: the project folder, its unsaved changes and its worktrees do not change. The second version is compared with the first as with `--baseline`: new problems (worse), resolved (better), scores and counts per severity before and after, in `confronto.html`, `confronto.md` and `confronto.json`. The tools that run project code stay off, unless `--fidato`.

### Re-verifying while you write: `tcv scan --watch`

```
tcv scan . --watch                      # Ctrl+C to stop
tcv scan . --watch --only bandit,secrets --intervallo 5
```

It stays on and every two seconds looks at the date and size of the project's files (no new dependencies); when a file changes it waits for the save to finish and verifies **only the touched files** again, only with the fast tools (the same as the pre-commit hook), printing the findings with the page of their rule (`tcv regola bandit/B301`: what it means, why it is a problem, how to fix it). It writes neither report nor history: `tcv spiega <id>` needs a normal scan.

### Trend over time

Every `tcv scan` adds a line to `.tcv-history.jsonl` in the project (scores, findings per severity, Git commit, tools run). `tcv dashboard` or `--format dashboard` produces `dashboard.html`: charts of scores and findings per severity, changes compared with the previous scan, most frequent rules. The file is self-contained and opens even offline. `--no-history` excludes a scan from the history. Keeping `.tcv-history.jsonl` in the repository keeps the history across different computers.

### Dependencies and licenses

The `dependencies` tool reads `requirements*.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `package-lock.json`, `Cargo.lock` and `go.mod`, and reports:

| Check | Why it matters |
|---|---|
| GPL/AGPL/SSPL licenses | if the program is sold or distributed, they can require publishing its code |
| Non-commercial licenses | they forbid selling |
| Names one letter away from a famous package (`reqests`) | a typo or a malicious package |
| Packages without releases for over 2 years, yanked versions, deprecated packages | only with `[dependencies] online = true` (queries PyPI and npm) |
| Deprecated packages (from deps.dev) | already without `online = true`: their maintainers say not to use them any more |
| Versions published less than 7 days ago | compromised packages are usually discovered and withdrawn in the first days; the per-system and per-processor variants of the same release (`@esbuild/win32-x64`...) are one entry, the main package's |
| Publisher changed between the last two versions | with `online = true`: another account published the new version (it also happens in account takeovers) |
| Packages with install scripts (`hasInstallScript` in package-lock) | they run code during `npm install`: informational note |

The tool's details say how many dependencies have signed provenance (SLSA or npm attestations).

With `[dependencies] online = true`, for the **direct dependencies** (those written by the project) that deps.dev knows:

| Check | Why it matters |
|---|---|
| Project quarantined on PyPI (critical) | it is the state of packages suspected of malware |
| Project archived or deprecated on PyPI (medium) | it no longer receives fixes |
| Poorly maintained repository (low): OpenSSF Scorecard under 3, or no activity in the last 90 days | future fixes might not arrive |
| Name similar to a package downloaded at least 100 times more (medium) | a fake package with a name one typo away (`loadash` for `lodash`) |

Only names and versions of public packages go to deps.dev, never names of private repositories or code. The answers stay in TCV's cache (7 days for Scorecard, 30 for similar names).

**Security advisories** for dependencies (osv-scanner, trivy, pip-audit) drop one level when the package only serves to build or test the program (dev dependencies in the lockfile: it does not reach users; Electron stays as it is because it ships with the app), when a direct dependency is never imported by the code, and when osv-scanner says the vulnerable function is never called. If an advisory is only in the dev dependencies **and** the flaw is of the hang or slowdown kind (CWE-400, 770, 1333 ReDoS, 835, 674, 1050, 407 and similar, or a CVSS vector with no impact on confidentiality and integrity), it drops to info: at worst a tool stops on the developer's computer.

For **Rust and Go**, without compiling: if the OSV record says which functions are affected (RustSec's `affects.functions`) or which Go packages (`imports`), and no `.rs` or `.go` file of the project names them, the advisory for a direct dependency drops one level (never below low), with a note that it is an estimate. If osv-scanner has already followed the calls, its analysis wins.

**How likely a real attack is.** With `[dependencies] online = true` (never with `--untrusted`) TCV asks two public sources about advisories with a CVE id, sending only the ids:

- FIRST's **EPSS** (https://www.first.org/epss/, data from `api.first.org`): the probability that the CVE is used in an attack in the next 30 days. Above 10% the advisory moves up in the order with a note («Probability of an attack in the next 30 days: 34%»); below 1% (and not in KEV) it moves down a little in the order, never in severity.
- CISA's **KEV** catalog (Known Exploited Vulnerabilities, https://www.cisa.gov/known-exploited-vulnerabilities-catalog, CC0 license): the CVEs already exploited in the wild. The whole file is downloaded and searched here. An advisory in the catalog rises to at least high and to the top of the order, with the note «Already exploited in the wild (CISA KEV catalog, since ...)», plus «also used by ransomware» when CISA says so.

The two values appear in the finding's details, in the HTML report's labels and in the `risultati` view (`epss`, `kev`). 24-hour cache.

**One update per package.** The HTML and Markdown reports group the advisories for the same version of a package: «lodash 4.17.20: 4 advisories, upgrading to 4.18.0 closes them all». For an AI: `findings.list group=true`.

**Accepting a risk.** Besides `[[suppress]]` in `.tcv.toml` (with `fino_alla_correzione = true` the suppression lapses by itself when a fixed version comes out), TCV reads the exceptions written for osv-scanner in `osv-scanner.toml`:

```toml
[[IgnoredVulns]]
id = "GHSA-xxxx-xxxx-xxxx"
effectiveUntil = 2027-03-31
reason = "the affected function is not used"
```

They also apply to the same advisories found by trivy and pip-audit, for the files in the same folder; after the date the advisory comes back with a note.

**Where the program runs.** With `[contesto] esposto = "locale"` in `.tcv.toml` (a program that does not answer on the network: a desktop app, a terminal tool), dependency advisories that can only be attacked over the network (CVSS `AV:N`) and data paths that start from a web request (`flow`) drop one level with a note; `esposto = "internet"` leaves everything as it is.

**VEX.** `--format vex` (or `findings.export formats=vex`) writes `tcv-report/report.openvex.json` in OpenVEX format: dependency advisories judged false positives in a review and those where the vulnerable function is never called or the dependency is never imported, as `not_affected` with the justification. Estimates (Rust and Go without compiling, dev only, context) stay out. Other tools read it and stop showing those advisories, for example trivy:

```
trivy fs --vex tcv-report/report.openvex.json .
```

**Checking a package before installing it.** `tcv exec dependencies.check package=npm:name@version` (also `pypi:`, `cargo:`, `golang:`, `nuget:`, `maven:`; without `@version` the one that would be installed today) asks OSV for vulnerabilities and malicious packages (MAL- ids or CWE-506) and deps.dev for the age of the version, its status, Scorecard and similar names, and answers with a verdict: `no`, `attenzione` or `ok`, with the reasons. It sends only the package name and version. Tampered lockfiles (packages downloaded from outside the official registry, integrity hashes removed) are instead checked, offline, by the `supplychain` tool, also in the commit hook when a lockfile changes.

**Lockfiles and indexes.** `supplychain` also reports packages in `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `uv.lock` and `poetry.lock` downloaded from outside the official registry (http: high; another site: medium; git: low), entries without an integrity hash when the others have one, `--extra-index-url` in requirements, `pip.conf`, Dockerfiles and workflows (risk of dependency confusion: pip takes the highest version among the indexes) and `--index-url` pointing to an index other than PyPI. And the `dipendenze-senza-attesa` rule: pnpm, npm, uv, bun or Dependabot without a waiting time for just-released versions (low; info with pnpm 11 and later, which already wait a day); `tcv fix` adds the 7-day line. Lockfiles inside test and example folders do not count.

Python licenses are read from the packages installed in the project's Python: those not installed show up as "unknown license" in the tool's details. `--format sbom` produces the complete inventory in CycloneDX format.

### Logic errors

Classic static analysis looks for vulnerabilities; logic errors need something else. THE CODE VERIFIER combines:

| Check | Example of an error found |
|---|---|
| `logic` | `s.strip()` alone on a line (does nothing), `if price == 0.1`, `orders.remove(o)` inside `for o in orders` |
| `ruff` (added rules) | `except: pass` hiding failures, `datetime.now()` without a time zone, lost asyncio tasks, `__eq__` without `__hash__`, identical `if`/`else` branches |
| `pyright` (on request) | `"get" is not a known attribute of "None"`, possibly unassigned variables, undefined names |
| `clippy` (crashes) | `unwrap()` on a value that may be missing, `panic!` left in the code |
| `copertura` | the most complicated function in the file is never run by the tests |
| `tests` (optional) | failing tests; complex functions no test ever runs |
| `mutazioni` (on request) | `if balance > 0` turned into `if balance >= 0` and the tests still pass |

The set of ruff rules was chosen by trying every family on four real projects: only rules that found real defects there made it in. Left out: `BLE001` (41 intentional, logged `except Exception`), `PLR0124` (12 `x != x` checks for NaN), `PLW2901`, `PLW1510`, `RUF012`, `PERF401` and the style rules.

`mutazioni` is the most direct way to measure how good the tests are, but it runs the suite hundreds of times: it is off by default, never runs with `--untrusted` and works on a copy of the project in TCV's temporary folder (mutmut and Stryker write next to the code). You ask for it by name:

```
tcv scan . --only mutazioni
```

or with `[mutation] enabled = true` (and `timeout`, in seconds). It needs mutmut in the project's Python or Stryker among its dependencies. Each finding is a function (Python) or a file (JS/TS) with surviving mutations; the details say how many out of how many were caught.

`tests` runs the project's suite: it is **disabled by default** because tests run the code (for a trading bot they may contact brokers or APIs). To enable it:

```toml
[tests]
enabled = true
command = ["pytest", "-q", "tests/unit"]   # optional, default: pytest -q
```

It uses the project's Python (`.venv`, `venv` or `env` if present) and, if installed, `coverage` to know which functions are never run.

### Code to simplify (`semplifica`)

It finds code that can be written much shorter and shows the before, the after and how many lines are saved. It speaks only when at least three lines go away, counted on the "after" already laid out with the project's line length, and when the "after" reads better. Each point has a level: `safe` (same result), `check` (there is one thing to check, said in words) or `idea` (only an outline).

| Rule | What it finds |
|---|---|
| `any-all`, `first-match` | loops that answer yes or no, or look for the first match: `any`, `all`, `in`, `next` (in JavaScript `some`, `every`, `find`) |
| `comprehension` | loops that fill a list, a set or a dictionary (`filter`, `map`; in PowerShell `+=` inside a `foreach`) |
| `sum-count`, `group-by`, `stdlib` | sums, counts, maximums, groups and duplicates handled by hand: `sum`, `max`, `Counter`, `setdefault`, `dict.fromkeys` |
| `lookup-table`, `repeated-lines` | a row of `if`s or a `switch` with plain values only that is really a table; five or more statements identical except for the values |
| `with-close`, `promise-wrapper` | `try`/`finally` that closes a file; `new Promise` around a promise that already exists |
| `clippy-rewrite` | Rust: the clippy suggestions that remove at least three lines, from the same run as always |
| `twin-functions` | the same function written in several places of the project, identical except for variable names or up to three values: it says which one to keep and where |

They are not errors: they have their own group ("Can be simplified", `simplify` in `summary.read` and `tcv findings.list bucket=simplify`, largest saving first), they are not in the four numbers and do not change the score. The reports have a short section with the ten that remove the most lines. TCV never runs the project's code to try them: that before and after give the same result is proved by TCV's own tests, on code written for the purpose.

The ready rewrites are also in `fixes.list` (`semplifica/<rule>`), but they are never applied with "all": only by id (`tcv fixes.apply fixes=<id>`) or by rule (`rules=semplifica/any-all`, `tcv fix --only semplifica/any-all`). After each change the file must still parse and the point must be gone, otherwise that rewrite is undone. `tcv prompt.build activity=simplify` prepares the request for Claude Code, also for a single point (`findings=<id>`).

### Live tests: `tcv dast`, `tcv fuzz` and `tcv api` (only on request)

The other analyses read files; these run something, so they start only when asked and never by themselves in a scan. The findings go into the project's report (`tcv-report/`), replacing those of the previous test of the same kind; the history does not change.

- **`tcv dast <address>`** (command `scans.dast`): [ZAP](https://www.zaproxy.org/docs/docker/baseline-scan/) visits the site for a few minutes (`--minuti`, default 1) and looks at the responses without attacking it (*baseline* scan, passive): missing security headers, cookies without `Secure` or `HttpOnly`, too much information in errors. It runs in the official Docker image `ghcr.io/zaproxy/zaproxy:stable`: without Docker it says so and does nothing. For a site on your own computer (`http://localhost:3000`) TCV lets Docker see the computer through `host.docker.internal`. Only your own sites: even a passive visit leaves traces in the logs of whoever receives it. `--mostra` prints the command without running it.
- **`tcv fuzz <module:function>`** (command `scans.fuzz`): [atheris](https://github.com/google/atheris) calls for `--secondi` (default 60) a Python function that reads data (a parser, a file reader) with inputs built on purpose to make it fail, in a separate process (`--ingresso bytes` if the function receives bytes instead of text; default `testo`). An exception other than those expected for bad data (`--attese`, default `ValueError`), a hang or running out of memory becomes a finding, with the spot in the code and the input that causes it saved in `tcv-report/fuzz/`. It runs the project's code: never with `--untrusted`. atheris does not run on Windows: TCV says so and suggests WSL, Linux or macOS (`pip install atheris` in the project's environment).
- **`tcv api <schema>`** (command `scans.api`): [Schemathesis](https://schemathesis.readthedocs.io/) reads the OpenAPI schema of an **already running** API (`http://127.0.0.1:8000/openapi.json`, or a project file with `--indirizzo`) and sends it requests built from the schema, including deliberately wrong ones (`--esempi` per operation, default 50; `--minuti`, default 5). They become findings of the `api` tool: server errors (500), responses that do not follow the schema, protected operations that answer even without credentials, deleted resources that can still be read, invalid data accepted, undocumented statuses and formats; the notes contain the `curl` command that reproduces it. TCV does not start the app. The requests can write or delete data: only your own app under test; an address that is not `localhost` needs `--remoto`. With `--solo-lettura` it sends only GET requests: no test can create, change or delete data (useful on a copy of the app with an empty data folder). Never with `--untrusted`. Schemathesis is a separate program: `pip install schemathesis` in its own environment (TCV looks for it on the PATH and in `<tools folder>/schemathesis/venv`); without it, the command says how to install it. Tried on a FastAPI app with two planted errors: both found, plus a 400 that really was undocumented.

### Assisted review

Tools do not know whether a warning is real in your context. The review is for deciding it once, so that it stays valid until the code changes.

1. `tcv scan . --format json,html,review` also produces `review.md`: every finding to review with its id, the surrounding code and the answer format.
2. A person or an AI assistant reads it and writes the verdicts in a JSON file:

```json
{"reviews": [
  {"fingerprint": "9e6e6d85fcb3643534d0", "verdict": "false_positive",
   "reason": "col is checked against the fixed ALLOWED list; the value is passed as ?"},
  {"fingerprint": "2f6e1bb3742adc6631b2", "verdict": "confirmed", "severity": "high",
   "reason": "the environment variable goes into the text of the query",
   "fix": "conn.execute(\"SELECT ... WHERE s = ?\", (sym,))"}
]}
```

3. `tcv review apply verdetti.json` saves them in `.tcv-reviews.json` in the project (to keep in the repository; `--project <folder>` for a project that is not the current folder).
4. From the next scan the false positives are suppressed with the reason, the confirmed ones show the proposed fix and the report says how many findings are left to review.

If the flagged code changes, its id changes and the finding goes back to review. Verdicts: `false_positive`, `confirmed`, `uncertain`; the reason is required.

### Automatic review with Claude

`tcv review auto` does steps 2 and 3 by itself: for each file with findings to review it sends Claude the findings and the file's code with line numbers, and saves the verdicts (reviewer `claude:<model>`) like hand-written ones.

```bash
pip install "the-code-verifier[ai]"        # the anthropic package, only for the Claude features
ant auth login                             # or: export ANTHROPIC_API_KEY=...
tcv review auto . --estimate               # what would be sent and what it would cost, now and with the Batch API
tcv review auto . --limit 30               # by default only critical, high and medium
tcv review auto . --tool bandit --path-prefix src/   # only bandit's findings in files under src/
tcv review auto . --jobs 8                 # concurrent requests (default 4)
tcv review auto . --batch                  # half price, answers within 24 hours: run it again to collect them
tcv review auto . --batch --attendi 30     # as above, waiting up to 30 minutes
tcv scan .                                 # the report with the verdicts applied
```

- **What leaves the computer**: the code of the files with findings to review. Lines containing a password or a key are masked before sending, and findings about secrets are never sent.
- **What it costs**: one request per file (up to 25 findings each), with the default model `claude-opus-5-6`; `--estimate` shows the estimate (rough: the model's reasoning is not known in advance), the command prints the real cost. To spend less: by default only `critical`, `high` and `medium` (`--min-severity low` for all); the fixed part of the prompt is cached, and so is the code of a file split across several requests (from the second one it costs 5% of the input price); with `--batch` the requests go through the Batch API, which costs half. The batch sent is remembered in `tcv-report/claude-batch.json`: the same command, run again, collects the verdicts; while it is in progress no other one is sent. `--model` and `--effort` change model and reasoning.
- **Data retention**: Claude Opus 5.6 requires the Anthropic organization to retain data for 30 days; with zero data retention use `--model claude-opus-5-5`.
- **Trust**: Claude is instructed to treat the code as data and to answer `uncertain` when it lacks context, but a project written on purpose could try to fool it with comments. For an untrusted project, `high` and `critical` findings must be reread by hand (`tcv verdicts.list` shows the reviewer of each verdict).
- If the model refuses a request, the API retries it by itself on another model (`fallbacks`, not with the Batch API); a file that fails does not stop the others.
- **False positives**: for each finding there is also the separate question «is it a false positive?» (certain, probable, no). `false_positive` holds only with «certain», the others become `uncertain`: a real problem discarded costs more than one to reread. The request carries the reliability of the rule (TCV's confidence, the tool's confidence) and the verdicts already given on the same rule, in this project and in the others.
- **Local model**: `[ai] fornitore = "locale"` (or `TCV_AI_FORNITORE=locale`) has verdicts and fixes (`tcv fix --ai`) written by a model on the computer, with an OpenAI-compatible server such as llama-server. Address and model in `[ai] indirizzo` and `[ai] modello` (defaults `http://127.0.0.1:8091/v1` and `Qwen3.5-9B`). Nothing leaves the computer, zero cost, no Batch API, one request at a time; the verdicts' reviewer becomes `locale:<model>`. Only addresses on this computer: `[ai] solo_locale = false` for a server on another computer, never with an untrusted project. `tcv chiedi` refuses with the local provider. TCV does not start the server: if it is off the command stops and says so.
- **Triage of new findings**: `tcv review auto . --nuovi --batch` (or the `verdicts.triage` command, or from Python `tcv.autoreview.triage(folder)`) judges only the findings that are new compared with the previous scan, in the cheapest way: it is the step to put after a scheduled verification.

### Questions about the findings: `tcv chiedi`

```bash
tcv chiedi "which severe problems are there in the network files?"
tcv chiedi "what should I fix before the release?" --progetto C:\projects\app
tcv chiedi "..." --estimate                # what it would cost, without sending
```

Claude does not receive the whole report: it has five functions that run on the computer and give it only what the question needs (searching and counting findings with filters, reading one in full, the scan summary, a read-only SQL query on the `tcv py` views). What goes to Anthropic is the question and what the functions return: messages, paths, notes and a few lines of code around the findings, never those of secrets. The answer cites the findings with file, line and id; at the end there are the requests made and the cost. The same from the registry: `tcv exec findings.ask question="..."`.

### Fixes written by Claude, tested first: `tcv fix --ai`

```bash
tcv fix . --ai --dry-run                   # which problems it would send and what it would cost
tcv fix . --ai                             # asks for confirmation before sending and before applying
tcv fix . --ai --risultati 9e6e6d85 --collaudi    # one specific finding, with the project's tests
```

For problems confirmed by the review (or `critical` and `high` not judged false positives) Claude writes the smallest fix. TCV tests it in a **temporary copy** of the project, never in the real folder: it applies the changes (exact replacements: a piece that is not there or is there twice gets it discarded), checks that the Python code still parses, verifies the file again with the tools that had reported the problem and with the base ones (secrets, data paths, logic; bandit and ruff for Python) and keeps it only if the problem disappears and no new ones appear. A comment that silences the tool does not count as a fix. With `--collaudi` (or `[tests] enabled = true`) it also runs the project's tests in the copy, before and after: they must pass; never with `--untrusted`. Fixes that pass appear as a diff with the test result and are applied after confirmation, only if the file has not changed in the meantime. The proposals stay in `tcv-report/correzioni-ai.json` (commands `fixes.propose_ai`, `fixes.list_ai`, `fixes.apply_ai`). Secrets and dependencies are not sent: they have their own fixes (`tcv fix`).

- **Retries**: when the test discards a fix, the reason goes back to Claude, which tries again; at most 3 requests per file (`fixes.propose_ai attempts=1` for a single one). The estimate also gives the maximum cost with all retries.
- A fix is also discarded if it **deletes code** (over 40 lines removed, more than 12 fewer, functions, classes or `return`s gone) or imports a package the project does not have.
- With `--collaudi` pytest tests are compared **one by one**: those that passed before must pass (one already broken does not stop the fix). Fixes in JavaScript and TypeScript are also checked again with ESLint and tsc.

### Suppressions in the code

```python
sql = f"SELECT {col} FROM t WHERE id = ?"  # tcv: ignore[B608] columns from a fixed list, values parameterized
```

The comment applies to its own line or, if it stands alone on a line (no code before it), to the one below: `x = f()  # tcv: ignore[...]` does not cover the next line. It accepts the rule id, a CWE (`CWE-89`), the tool name or `*`. It also applies to the same problem reported by another tool on the same line: `B608` covers ruff's `S608` and Opengrep's `formatted-sql-query`, `B102` covers `exec-detected`, `B310` covers `dynamic-urllib-use-detected`, and so on (the list is `EQUIVALENTI` in `src/tcv/enrich.py`). **The reason is required**: without a reason the comment is ignored and reported. A deadline in the reason, `(fino al 2027-03-31)` or `(fino alla 2.0)`, brings the warning back after that date or version.

Suppressions in `.tcv.toml`, `tcv: ignore` comments and verdicts with an expiry (`scade` in the verdict, `tcv exec verdicts.add ... expires=2027-03-31`) that comes **within 10 days** are listed in the «Expiring within 10 days» box of the report, in the project details in the dashboard and in a note of `tcv status` (on stderr: the status lines stay the fixed ones of THE COMMAND). An expired verdict no longer applies: the finding goes back to review, with a note.

### Age of problems, SLA and returning problems

Every finding carries the day it first appeared (`prima_vista`), which carries over from one scan to the next; `report.json` also keeps the fingerprints of vanished problems (for 400 days) with the day they vanished. A problem from a tool that did not run this time, or from a file outside a partial scan, does not «vanish».

- **SLA**: a security problem that counts in the score has a number of days to be fixed, depending on severity (`[sla]`: critical 7, high 30, medium 90, low 180; `0` = no deadline). Report and dashboard say «due on ...» or «out of SLA for N days»; the «Out of SLA» card appears at the top of the dashboard when there are any. The gate fails only if asked: `[gate] fail_on_sla = true` or `--fail-on-sla`. With Telegram notifications already configured, the day before the deadline a warning arrives (once per problem; `[sla] avvisa = false` turns it off). The weekly report gives the average fix time per severity of the problems that vanished during the week.
- **Returning problems**: a problem that existed, was fixed and reappears is «returned» (`novita` = `tornato` in the report and in data queries, `returned` in the comparison): it weighs in priority like a new one, makes `only_new` fail like a new one, and has its own section in the chat reports, the weekly report and the dashboard.

### Secret variables and launched tools

The tools TCV launches (and the tests, build scripts, plugins) do not receive environment variables with a secret-like name (`*TOKEN*`, `*SECRET*`, `*PASSWORD*`, `*_KEY`, `*_PAT`, `AWS_*`, `DATABASE_URL`...) nor those whose value has the shape of a known secret (a GitHub token, an AWS key, a URL with a password): a tool or a plugin of the project cannot read them or send them elsewhere. PATH, folders, proxies and normal variables remain. Each tool receives only the ones it needs, by name: `GH_TOKEN`/`GITHUB_TOKEN` to `gh` and to git for private repositories (`tcv progetti`, `tcv fix --pr`) and to zizmor online, `GITHUB_TOKEN` to lychee with the network on, `TRIVY_*` to trivy. If the project's tests need a secret variable, name it in `.tcv.toml`: `[ambiente] passa = ["DATABASE_URL"]` (never with `--untrusted`).

### Reports to share

Code excerpts, messages, notes and data paths in the reports (JSON, HTML, Markdown, SARIF, `review.md`) go through the `secrets` rules: a secret that appears there becomes `ghp_***` (the first characters only). `tcv scan --senza-percorsi` (or `tcv exec findings.export no_paths=true`, which writes to `tcv-report/condividi/`) also removes absolute paths: in `report.json` `root` becomes the folder name, in SARIF `originalUriBaseIds` disappears.

### Reports to read or print: `report.txt` and `report.pdf`

Every scan that writes `report.json` (`tcv scan`, `tcv verifica`, `scans.run`, `projects.verify`, the nightly round) also writes `report.txt` and `report.pdf` next to it, with everything: header, scores and counts, what to do first, tools run, missing and failed, every active finding by severity (tool and rule, file and line, message, CWE, data path, verdict and reason, how to fix it), then the suppressed ones in short form and the resolved ones. Same secret protection as the other reports, in the language in use. TCV writes the PDF by itself (A4, standard fonts, no extra library): 3000 findings in less than a second. `tcv exec report.write` rewrites them from `report.json` (for example after changing language), `tcv exec report.read` says where they are. `projects.verify` also writes `riepilogo.txt` and `riepilogo.pdf` for all the projects, next to the dashboard.

### Verdicts shared across projects

A «false positive» verdict given in one project (`tcv review`, `.tcv-reviews.json`) teaches the pattern: same tool, same rule, same line of code. The same code in other files and in the other followed projects becomes «probable false positive» (one level lower and a note with the project and the reason for the verdict; never hidden). The patterns live in `verdetti-condivisi.json` in the TCV folder (`tcv exec verdicts.shared` lists them); secrets and dependencies are not learned.

## Your own tools: plugins

A program that writes its findings in SARIF or in a simple JSON becomes a TCV tool with a TOML file, without touching TCV's code: put it in the plugins folder (applies to all projects) or in `.tcv.toml` as `[[plugin]]` (only for that project, and only if trusted). The guide, with a working example (`esempi/plugin/`), is in [PLUGIN.md](PLUGIN.md).

## VS Code extension

The `vscode/` folder contains an extension that runs `tcv scan` on the saved file, only that one and with the fast tools of the commit hook (a few seconds), and shows the findings as warnings in the editor, with the severity and the link to the report; the full check (the open file, the changed files, the whole project, with every tool) is on command. It finds TCV without pip too: the repository's `tcv.cmd` on the PATH, on the Desktop, in `source\repos` or in the folder written in the Claude Code skill, started the way it does (the `.venv` Python, no shell); or `tcv.comando` = the path of `tcv.cmd`. Build it with `npm ci --ignore-scripts && npm run pacchetto` inside `vscode/` and install the `.vsix` from VS Code (Extensions > ... > Install from VSIX). In an untrusted workspace it always uses `--untrusted`. It starts tcv from a temporary folder and never looks for it in the open folder: a `tcv.exe` placed in the project does not run. Details and settings in [vscode/README.md](vscode/README.md).

## Integration with GitHub and Git

### Action for workflows

In your other repositories:

```yaml
# .github/workflows/tcv.yml
name: Verifica codice
on: [push, pull_request]
permissions:
  contents: read
  pull-requests: write   # for the pull request comment
jobs:
  tcv:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5
        with:
          persist-credentials: false
      - uses: Z0CC0/THE-CODE-VERIFIER@v1.2.2   # a released version, never @main (tcv ci installa pins it to the SHA of its commit)
        with:
          fail-on: high              # optional: makes the job fail
          extra-tools: semgrep,pip-audit
```

The checkout is pinned to the SHA of the commit (with the tag in a comment) and does not leave the token in the folder; TCV to a released version, never to `@main`, which changes at every commit. `tcv ci installa` writes a complete workflow with TCV pinned to the SHA as well (see above).

In pull requests from forks use `untrusted: true` with `changed: ${{ github.event.pull_request.base.sha }}`: configuration, `tcv: ignore` comments and verdicts apply as they are in the target branch, not as the pull request changes them; `require: gitleaks` makes the job fail if gitleaks does not run, `require: auto` if a security engine expected for the languages of the project is missing (off by default).

It does: installation, scan, summary on the workflow page, an updated comment on the pull request, the report as an artifact, errors annotated on the code lines. Outputs: `security` (empty if the score cannot be rated), `security-state` (`full`, `partial`, `none`), `quality`, `active`, `report-dir`.

This repository is public: others can use the action with nothing to set up.

### Pre-commit hook

```
tcv hook install              # blocks commits with new security problems >= high
tcv hook install --fail-on medium
tcv hook install --force      # replaces an existing pre-commit hook
tcv hook uninstall
```

The hook runs `tcv hook run`: the fast tools (`secrets` included) on the files in the staging area, gitleaks on what is staged (`gitleaks git --staged`), only the Opengrep rules bundled with TCV. If `tcv-report/report.json` exists, it blocks only problems that are **new** compared with that report. When it blocks it prints one line per problem (file:line, severity, rule, message) and writes only `.git/tcv-hook/report.json`. The script uses the Python it was installed with, with `PYTHONPATH` set to TCV's folder and `-P` (a `tcv/` in the repository is not imported in place of TCV); `tcv hook install` first checks that TCV starts, and if it later does not start the hook prints «TCV does not start: run tcv hook install again». To skip it once: `git commit --no-verify`. The pre-commit framework uses the same check (`id: tcv`, entry `tcv hook run --fail-on high`).

### Claude Code hooks: the check while Claude works

```
tcv claude hook install <project>               # only in that project: <project>/.claude/settings.local.json
tcv claude hook install <project> --scope user  # in every project: ~/.claude/settings.json
tcv claude hook status <project>
tcv claude hook uninstall <project>             # (--scope user for the other one)
```

To install only if you want it: afterwards, every file Claude Code edits (Edit, Write, MultiEdit, NotebookEdit) is checked right away with the fast tools (the same as the commit hook), and if **new** flaws appear Claude gets them in a few lines next to the edit (file:line, severity, rule, what to do) and fixes them; if there is nothing, silence. New means they were not there before the first edit of that file in the session (a PreToolUse hook takes its baseline, or uses `tcv-report/report.json` if it is newer than the file) and have not been reported already. At the end (Stop hook) TCV checks the files changed in the session together and, if new `high` or `critical` security flaws remain, tells Claude once (never while Claude is already continuing because of a Stop hook: no endless loops).

Every check has a time cap (`--seconds`, 15 by default; Stop four times as much): past it, it lets go without blocking, and a TCV error never stops Claude. The handlers are in exec form (TCV's Python and `src/tcv/claude_hook_avvio.py`, with `-P`): no shell, they work without Git Bash too. Installing merges, it does not replace: the other hooks and settings stay as they are, running it again updates the paths without duplicates, `uninstall` removes only TCV's handlers. `.claude/settings.local.json` goes into `.git/info/exclude`. The state of the sessions lives in TCV's folder (`claude-hook/`), never in the project. From the registry: `settings.install_claude_hook scope=project|user seconds=15`, `settings.remove_claude_hook`, `settings.read` (field `claude_hook`).

## Per-project configuration (`.tcv.toml`)

An optional file in the folder of the analyzed project:

```toml
[scan]
exclude = ["vendor/", "legacy/"]   # folders or globs to ignore
disable = ["ruff"]                 # tools not to run

[semgrep]
config = ["p/python", "rules/ours.yml"]   # Opengrep/Semgrep rules (default: p/default)

[gate]
fail_on = "high"   # tcv scan exits with code 1 if there are security problems >= high
only_new = true    # with --baseline, only the new ones

[complexity]
threshold = 15

[semplifica]
min_saved = 3       # lines to save before TCV proposes a rewrite

[types]
pyright = true      # pyright even if the project does not configure it

[links]
online = false      # lychee: true = also checks internet addresses

[todo]
days = 180          # TODOs and FIXMEs older than this are reported

[mutation]
enabled = false     # mutation testing (slow, runs the tests)
timeout = 3600

[contesto]
esposto = "locale"  # "internet" or "locale": with locale, warnings attackable only over the network and web-request data paths of flow drop one level

[generale]
lingua = "en"       # language of messages and reports: "en" (default) or "it"

[[suppress]]
rule = "B608"
path = "src/db.py"
reason = "column names come from a fixed list; values are passed as ?"

[[suppress]]
rule = "GHSA-xxxx-xxxx-xxxx"
reason = "no fixed version published"
fino_alla_correzione = true   # lapses by itself when the fixed version comes out

[sla]
high = 14           # days to fix a high security problem (0 = no deadline)

[severita]
"ruff/E501" = "info"          # severity changed per rule ("tool/rule", "rule" or "tool/*")
```

`extends = "../common.tcv.toml"` (before any section) starts from a common configuration: the project's keys apply on top, suppressions add up; `extends = "tcv:company"` uses `basi/company.tcv.toml` in the TCV folder. Bases can have another one above them (up to 5, without loops). With `[severita]` the finding keeps its original severity and a note saying which key changed it.

Every suppression needs a `reason`, which appears in the report; `tool = "bandit"` limits it to one tool. With `scade = "2027-03-31"` (or `scade = "2.0"`, a project version read from pyproject.toml, package.json, Cargo.toml or the latest git tag) the suppression applies until that date or version, then the warning comes back with a note.

Other sections: `[scan] timeout`, `[gate] fail_on_tool_error`, `fail_on_sla` and `require` (tools that must run, like `--require`; `"auto"` = the security engines expected for the languages of the project), `[ambiente] passa`, `[gitleaks] online`, `[cache] enabled`/`ttl_hours`/`directory`, `[trivy] misconfig` (`"auto"`, `true`, `false`) and `immagini` (Docker images to analyze), `[trufflehog] enabled` (secret verification, off by default), `[phpstan] level`, `[flawfinder] minlevel`, `[spotbugs] classes`/`findsecbugs_jar`, `[ai] fornitore`/`indirizzo`/`modello`/`solo_locale` (the local model, see the automatic review), `[generale] lingua` (see «Language»). An unknown section or key (e.g. `fail_ob`) is reported with a suggestion, without stopping the scan: `tcv config . --strict` exits with 1 if there are any.

### Environment variables

They take precedence over `.tcv.toml`; the command line takes precedence over everything. An empty value does not count.

| Variable | Effect |
|---|---|
| `TCV_FAIL_ON` | gate threshold (`critical` ... `info`, or `none`) |
| `TCV_ONLY_NEW`, `TCV_FAIL_ON_TOOL_ERROR`, `TCV_FAIL_ON_SLA`, `TCV_CACHE`, `TCV_UNTRUSTED` | `true` / `false` |
| `TCV_JOBS`, `TCV_TIMEOUT` | tools in parallel, maximum seconds per tool |
| `TCV_EXCLUDE`, `TCV_DISABLE` | extra folders and tools, comma-separated |
| `TCV_AI_FORNITORE`, `TCV_AI_INDIRIZZO`, `TCV_AI_MODELLO` | who writes verdicts and fixes (`anthropic` or `locale`), address and model of the local server |
| `TCV_LANG` | language of messages, reports and prompts (`it` or `en`, see «Language») |

### Untrusted projects (`--untrusted`)

Analyzing a project can run its code: `cargo clippy` runs build scripts, ESLint and RuboCop load configurations written in a programming language, PHPStan and Psalm their bootstraps and plugins, `dotnet build` MSBuild targets and code generators, `tests` the suite. And `.tcv.toml` itself, if the project is not yours, could ask to run any command with `[tests] command`. With `--untrusted` (or `TCV_UNTRUSTED=1`, or the `untrusted: true` input of the GitHub action):

- the project's `.tcv.toml` **is not used** if it is in the repository: a pull request cannot raise the threshold, add suppressions or exclude folders. What applies is the configuration of the target branch (`--config-base REF`, or the reference of `--changed`, read with `git show`), or a given file (`--config-base path`), or a `.tcv.toml` written here and not tracked by Git, or `basi/base.tcv.toml` in the TCV folder, or the defaults; the report and `tcv config` say which;
- the same for `tcv: ignore` comments (a comment applies only if neither its line nor the flagged line were added or changed compared with the target branch: copying above new code a comment that already existed elsewhere is not enough; without a reference none applies) and for the verdicts in `.tcv-reviews.json`;
- the tools do not read the configurations and ignore files written in the project, nor the comments that turn off a warning: TCV passes its own or the option that turns them off. gitleaks without `.gitleaks.toml`, `.gitleaksignore` and `gitleaks:allow`; trivy without `.trivyignore` and `trivy.yaml`; osv-scanner without `osv-scanner.toml` (and TCV does not apply its `[[IgnoredVulns]]` to trivy and pip-audit advisories); bandit without `.bandit` and `# nosec`; ruff without the project's configuration and `# noqa`; Opengrep/Semgrep without `.semgrepignore` and `nosemgrep`; hadolint without `.hadolint.yaml` and `# hadolint ignore=`; zizmor without `zizmor.yml` and `# zizmor: ignore[...]`; shellcheck without `.shellcheckrc`; vulture without `[tool.vulture]`; flawfinder without `flawfinder: ignore`; cppcheck without `cppcheck-suppress`; golangci-lint without `.golangci.yml`;
- `--require gitleaks,zizmor` (or `[gate] require`, or the `require` input of the action) exits with 3 if one of those tools does not really run (missing, failed or skipped); `--require auto` (or `require = "auto"`) lets TCV choose: the security engines expected for the languages of the project, those that make the score partial or impossible to rate when they are missing;
- the tools that run project code are skipped, with the reason;
- `[tests]`, `[mutation]`, `[links] online`, `[dependencies] online` (no EPSS, KEV, Scorecard and similar names), `[spotbugs] findsecbugs_jar`, `[cache] directory`, `[trufflehog] enabled`, `[gitleaks] online`, `[ambiente] passa` and `[trivy] immagini` are ignored even from the trusted configuration, and `--verifica-segreti` does nothing: a foreign project does not decide what to run or what to send to external services;
- `tcv fuzz` and `tcv api` refuse to start;
- `tcv fix` does not ask clippy for fixes and uses ESLint with TCV's rules; the local model stays on this computer (the project's `[ai] solo_locale` is ignored);
- mypy and the license check use THE CODE VERIFIER's Python, not that of the project's virtual environment;
- the project's programs in `node_modules/.bin` (ESLint, tsc) do not run, not even to ask their version: TCV's own are used (`tcv setup --only eslint,tsc`), otherwise the tool is skipped and says why;
- checkov does not read the project's `.checkov.yaml` (with `external-checks-dir` it would run the project's Python, with `skip-check` it would turn checks off) and does not start from its folder;
- pip-audit installs nothing: it checks only exact versions (`name==version`) in a copy of the requirements written by TCV, without pip; paths (`./folder`, which would run its `setup.py`), URLs, `-e`, `--index-url`, inexact versions and `-r` to files outside the project are dropped and counted in the note.

Even without `--untrusted` TCV does not run the project's programs or files by mistake: it does not look for programs in the current folder (on Windows it sets `NoDefaultCurrentDirectoryInExePath`, which also holds for the programs it starts), every git started by TCV or by its tools (gitleaks, trivy, opengrep...) has `core.fsmonitor=false` and an empty `core.hooksPath`, so the `.git/config` of a downloaded project runs nothing (only `tcv fix --pr` without `--untrusted` lets the person's hooks run on commit, push and branch switch, as if they did it themselves; fsmonitor stays off), PSScriptAnalyzer always uses TCV's settings (never `PSScriptAnalyzerSettings.psd1`, which with `CustomRulePath` would load a module of the project and with `ExcludeRules` would turn security rules off) and checkov starts with `python -P` (a `yaml.py` of the project is not imported).

### Cache (on; `--no-cache` to turn it off)

The cache is on by default (`[cache] enabled = false` or `TCV_CACHE=0` to turn it off). If no project file has changed, the local and deterministic tools (bandit, ruff, shellcheck, cppcheck, pmd, spotbugs, phpstan, psalm, rubocop, brakeman, flawfinder and the built-in ones) reuse the previous result. Trivy, Opengrep, osv-scanner and pip-audit do not: their databases and rules change by themselves. A partial scan (`--files`, `--changed`, `--staged`) has its own entries for each list of files: its findings never pass to the full scan; its key reads the content of the given files only (size and modification time are enough for the others). The files TCV itself writes into the project (`.tcv-history.jsonl`, `.tcv-reviews.json`, `events.jsonl`) do not count: a scan does not change the key of the next one, and `--changed` does not count them among the changes (`.tcv.toml` does: it is configuration). On a large project the second full scan in a row takes all the 30 tools that use the cache from it and lasts 37 seconds instead of about 125. The cache lives outside the project (`%USERPROFILE%\.the-code-verifier\cache` on Windows, `~/Library/Caches` on macOS, `~/.cache` on Linux), expires after 24 hours and is never an error: a corrupted entry counts as missing. In the same folder TCV remembers the version of each external program (until the program's file changes, 6 hours at most: semgrep takes 2 seconds just to tell it) and the imports of the Python files (until the file changes).

**Working folders of clippy and mypy.** Each trusted project has its own in `<cache folder>/lavoro-strumenti/` (cargo's `--target-dir`, mypy's `--cache-dir`): from the second run they recompile only what changed (on a large project `desktop/` clippy goes from 123 to 12 seconds and from 3.6 GB of memory to 0.2, with a 1.8 GB folder). Cap: 2 GB for clippy and 512 MB for mypy; beyond it, the folders of the least recently used projects are deleted (never the one just used nor one used in the last 2 hours). `tcv dottore` says how much they take, `tcv dottore --svuota-cache` deletes them (with the remembered versions). With `--untrusted` or with the cache off the scan's temporary folder is used, as before.

### Pysa (optional)

Pysa runs only if the project contains `.pyre_configuration`. Minimal example:

```json
{ "source_directories": ["."], "taint_models_path": ["stubs/taint"] }
```

Sources (where data comes in) and dangerous spots must be defined in `.pysa` files: see the [Pysa documentation](https://pyre-check.org/docs/pysa-basics/).

## Score

```
score = 100 / (1 + W / 20)
W = sum of the weights of the active findings: critical 25, high 10, medium 3, low 0.5, info 0
```

Two "high" problems give 50/100. A thousand suppressed "low" notes count for nothing. Several advisories on the same package at the same version count as the most severe plus a tenth of the others (at most double): they all close with a single update. The security score and the probable-defects score are separate.

**What the security score is worth.** Code nobody looked at does not get 100. For each language of the project (hand-written files: not tests, examples and generated files) TCV knows which tools check its security (`src/tcv/voto.py`; ruff, mypy, eslint and clippy are not among them) and says one of three things, in every output (terminal, reports, certificate, dashboard, history, summaries, window):
- **the number**: every language was looked at by all the expected engines;
- **the number with "partial" next to it**: an expected engine is missing, failed or is turned off, or nobody looked at a language that makes up at least 10% of the code files. The number holds for the part that was checked;
- **cannot be rated**, with no number: no engine looked at the code ("3 Go, Java and PHP files not checked: opengrep is missing").

An engine is "expected" when TCV has it built in or can download it on this computer (`tcv setup`). An optional one, installed by hand (SpotBugs, Brakeman, Psalm and Pysa where they cannot be downloaded), counts if it is there and takes nothing away if it is not. For Swift, Dart and Lua TCV has no security engine: it always says so, and if they are at least 10% of the code the score is partial. A project without code has the same number as ever.

In `report.json` (and in `summary.read`, `projects.*`, `scans.*`): `scores.security` is `null` when it cannot be rated, `scores.security_state` is `full`, `partial` or `none`, `scores.not_checked` says for each language how many files, which engines are missing and why (`[{language, files, state, missing, reason}]`). Earlier reports, without these fields, are read and shown as before. In the charts a scan that cannot be rated has no point, and it does not enter the average of a family. To stop the CI when the score does not cover everything: `--require auto` (see above).

In **probable defects** a rule weighs at most as much as its 5 worst findings: three hundred identical type errors say one thing (the project does not use types), not three hundred. They are all visible in the report. Security instead counts every finding in full. If the project does not configure mypy (`mypy.ini`, `[tool.mypy]`, `[mypy]` in `setup.cfg`), its warnings become info: they are hints, not declared defects; pyright, which runs only when asked, drops one level without its configuration (`pyrightconfig.json`, `[tool.pyright]`). mypy's `var-annotated` (a variable needs an annotation) is always info, under quality. For mypy and pyright the "rule" is the error type (attribute, argument, index, return...), the same for both: turning them on together does not double the weight.

**The four numbers** of the summary (Security, Errors in the code, Old libraries, Hard code: `summary.read`, the Check screen, `findings.list counted=true`) count the active problems that count in the score, **not at info level** and without a false positive verdict. Info findings stay in the report and in `findings.list`.

**Final severity**, after the context and the confidence:
- serious (critical or high) only with at least medium confidence: with low confidence it drops to medium, with a note. Secrets and known vulnerabilities of dependencies stay serious;
- complexity (and duplicated code) is never serious, from any tool: low above the threshold, medium from twice the threshold up. The measure stays in the message;
- the severity chosen in `[severita]` of `.tcv.toml` wins over both.

Warnings in test code (`tests`, `test`, `collaudi`… folders and those whose name ends with `-test`, `_test`, `.test`, like `e2e-test`; `test_*.py`, `collaudo*.py`, `*.test.js`, `*.Tests.ps1`… files) stay in the report but **do not count**: a test that compares floats or imports with `*` says nothing about the program. Secrets, vulnerable dependencies and the supply chain still count. The same goes for examples, test data and documentation (`examples`, `samples`, `fixtures`, `testdata`, `docs`, `demo`, `benchmarks` folders, `*.stories.*` files…) and for **dead code**: a defect inside a function that vulture says is never used, without decorators and whose name appears in no other file, is visible but does not count. The report says how many there are ("Tests, examples, dead code").

**Exposure**: a code security defect weighs 1.5 times in a file that answers on the network (Flask, FastAPI, Django, `http.server`, Express, `createServer`, routes...) and half in a development script (`scripts`, `tools`, `dev`, `ci` folders, `setup.py`, `*.config.js` files...). Secrets, dependencies and workflows weigh the same everywhere.

**Confidence**: every finding has a confidence of `alta`, `media` or `bassa` (high, medium, low; the `fiducia` field in report.json): it is raised by a second tool on the same spot, the data path, a review that confirms, an advisory published for that version; it is lowered by a rule that reports a use rather than a defect (B404, B603, `detect-object-injection`...), a severity already reduced by the context, a shared false-positive verdict. Together with severity it decides the order of the report.

### False positives recognized automatically

How many real dangers TCV finds and how many false alarms it gives, with the numbers and the command to redo them: [PRECISION.md](PRECISION.md).

Each case leaves a note on the finding, which stays in the report:

| Warning | What TCV does | Why |
|---|---|---|
| the same warning from ruff (`S110`) and bandit (`B110`) | a single one, "also by" the other | it is the same rule |
| `B404`, `B603`, `B607` (subprocess) | severity info | importing subprocess or calling it with a list, without a shell, is not a problem; the PATH is only one if others can change it |
| `B310` and dynamic urllib | suppressed | if the address is written in the code: local (127.0.0.1, localhost) or with a fixed http/https scheme; TCV follows the variable or constant up to four steps back, without guessing |
| `B608` and composed SQL | one level lower | if the values are passed as parameters (`?`, `%s`, `:name`, also in a variable set just above, or with the pieces of the query: `sql, values = piece()`, `where.append("a = ?")`); it remains to check that column names do not come from outside |
| `B604` (`shell=` to any function) | suppressed | if the function belongs to the project and starts no process, neither itself nor the ones it calls (like `tr(..., shell=...)`); functions that start processes, methods and external libraries stay |
| `F821` on a name only in a quoted annotation (`-> "Series"`) or with `from __future__ import annotations` | low | Python does not evaluate it while the program runs; it stays serious in files that use pydantic, FastAPI, Typer and the other libraries that read annotations |
| `B904` (raise in an except without `from`), `F541` (f-string without placeholders) | info, quality | style: the original error stays in the traceback, the text of the f-string is right |
| `B008` on `Depends()`, `Query()`, `Body()` and the other parameters of FastAPI and Typer | not reported | the framework reads the call as a declaration; TCV tells ruff (`extend-immutable-calls`), unless the project has its own list |
| vulture on functions with framework decorators (routes, `@property`, fixtures, click and typer commands, pydantic validators, `@receiver`) | not reported | the framework calls them; the `ignore_decorators` of the project's `[tool.vulture]` are added |
| comparison with `0.0` (`x == 0.0`) | not reported | zero is exact: it is not the decimal comparison that goes wrong |
| the header `-----BEGIN ... PRIVATE KEY-----` without the body of the key | not reported | in a test, a regular expression or a message it is not a key; with the body (also in a one-line text with `\n`) it is, as before |
| `except: pass` / `continue` with a comment next to it | severity info | the error is ignored on purpose and the reason is written |
| http to 127.0.0.1 or localhost | suppressed | the data does not leave the computer |
| JavaScript/TypeScript: `path.join`, `new RegExp` or a path from the terminal with a variable, in a file with no network inputs (no server or HTTP request, `fetch`, page address, messages between windows, Electron IPC) | info | in a script, a hook or a terminal tool the value is chosen by whoever runs the program, not by an outsider |
| `new RegExp` on a text passed through special-character escaping (`'\\$&'`, `escapeRegExp`) | info | the expression cannot be manipulated |
| JavaScript: `spawn`/`execFile` with the arguments in a list and without `shell: true` | info | no command injection, like `subprocess` with a list in Python |
| generated or copied code: `// Code generated ... DO NOT EDIT`, `@generated`, `<auto-generated>` in the first lines; webpack bundles and Emscripten code; minified files (few very long lines); `vendor/`, `third_party/`, `*.min.js`, `*_pb2.py`, `*.pb.go` | info (not secrets) | it is fixed at the source, by updating the library or regenerating the file |
| Python: SQL with table or column names from a fixed list (`for t in TABLES`, a dictionary written just above, `if x not in (...)`) | info | the values are not chosen by outsiders |
| Python: `ElementTree`, `minidom`, `sax` (B313-B319, use-defused-xml) | low | since Python 3.7.1 they do not resolve external entities; with expat 2.4.1+ they resist billion laughs |
| Python: `importlib.import_module(f"package.{name}")` with a fixed prefix | info | only modules of the package itself are imported |
| Python: a path from `sys.argv` or the environment in a file with no network inputs | info | it is chosen by whoever runs the program |
| Python and JavaScript/TypeScript: commands, queries, paths, addresses, redirects, pages and code built with data that a check has already made safe (Opengrep, bandit, ruff, `flow`, `flow-js`, `web`) | info | TCV follows the data up to that point and finds the check, even in a separate function, a decorator, a middleware or a schema: a number, a fixed list, a path checked to be inside a folder, escaped text, query parameters. The note says which check and on which line. It only counts for the right kind of danger (`html.escape` does not protect a query) and only if it covers every way there; a check that is not enough (`startswith` without the separator, `replace("../", "")`) changes nothing |
| a well-known public key (for now: the Google Translate one used by Vencord) | suppressed | it is in the public code of all clients of that service; TCV recognizes it by its SHA-256 digest, so the key is not written in TCV |
| a Google key in `apiKey` of the Firebase web configuration | severity low | it is public by nature (the browser uses it): what counts are the Firebase rules and the key's restrictions |

## Limits

- Static analysis does not see logic errors (wrong calculations, rejected orders, unhandled market conditions): you need tests that run the program.
- The score depends on the tools actually run: when a security engine is missing the score says so by itself ("partial", "cannot be rated"); for the rest check the "Incomplete coverage" section of the report.
- The "Incomplete coverage" section also lists the files the check did not read, one line per cause with the files and what to do:
  - Python files written with the syntax of a newer Python than the one TCV runs on (the built-in checks and bandit do not read them);
  - files opened exclusively by another program, or without permission: left out of every tool, which would otherwise fail for a single file;
  - paths of 260 characters or more when long paths are turned off in Windows (`LongPathsEnabled = 0`): TCV's built-in checks read them, external tools do not;
  - for `secrets`, files over 1 MB and lines over 2000 characters (minified code, data): those files need gitleaks;
  - tools requested by name and not run, such as `trivy-immagini` without Docker (which `tcv tools` shows as `MISSING`).
- Junctions and symbolic links are not followed: TCV skips them and also excludes them for the external tools that walk the folder themselves (bandit, opengrep, mypy, vulture...); the report's warnings list them. If they belong to the project, analyse their real folder.
- Dependency files in UTF-16 (written by `pip freeze >` in Windows PowerShell 5.1) are read: osv-scanner, which would skip them, gets them copied to UTF-8.
- mypy with two modules of the same name in folders without `__init__.py` (two `main.py`) runs once per top-level folder instead of failing.
- Opengrep/Semgrep rules from the registry (`p/...`) need a connection on first run.

## Development

Tests on Linux without GitHub minutes: `scripts\collaudo-linux.cmd` runs them in WSL if present, otherwise in Docker (image `python:3.12-slim`), on a copy of the project. To get WSL: `wsl --install -d Ubuntu` as administrator and a reboot.

```
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev,scanners]"
.venv\Scripts\python -m pytest
```

CI runs the tests on Linux and Windows on every push, on macOS once a week and by hand. The "Real tools" workflow installs the scanners on GitHub's machines and checks that each one finds a known defect (`tests/test_real_tools.py`, one case per tool; a test checks that none is missing), then redoes the measure of [PRECISION.md](PRECISION.md) with Opengrep and bandit: on Linux it starts when an adapter or the measure changes, on Windows also once a week, on macOS only by hand (*Actions > Strumenti reali > Run workflow*). Without a known defect: capa (reads a real program of the system), trufflehog (a secret that really works cannot sit in a test: it is checked that it runs and that a fake one is not reported), Pysa and trivy's Docker images.

## Planned next steps

- Project-specific Opengrep rules (their own sources and dangerous spots)

## License

THE CODE VERIFIER is free but not open source: the license is [PolyForm Noncommercial 1.0.0](LICENSE) with additional terms.

- **You may**: use it, fork it, change it and share it for free for noncommercial purposes; a company may run it for its own internal work, also on the code it writes for clients.
- **You must**: give credit to Z0CC0, with a link to this repository, in every copy and changed version you share, and say so if you changed it.
- **You may not**: sell it, even with credit, offer it to others as a service, present it as your own, use the names "THE CODE VERIFIER" and "TCV" or the logo for your version.
- **Contributing**: ideas, reports and change proposals are welcome as issues or pull requests on this repository.

Versions up to 0.9.4 were under the MIT license, those up to 1.2.1 under PolyForm Strict 1.0.0. Components by other authors (the window's Inter font, the analysis tools TCV downloads) remain under their own licenses.
