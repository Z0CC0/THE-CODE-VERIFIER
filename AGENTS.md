# THE CODE VERIFIER for an AI

It analyzes a project's code with many tools (SAST, secrets, dependencies, infrastructure, Supabase),
removes the noise using the project's context and gives a score weighted by severity.

## Where to start

1. `.\tcv.cmd status --data <project>`: how many findings, verdicts and scans there are, the settings, the last event.
2. `.\tcv.cmd commands`: the list of commands (with `!` the ones that cannot be undone).
3. `.\tcv.cmd describe <command>`: parameters, accepted values, an example ready to copy.

## The seven verbs

From this repository's folder (`tcv` if the package is installed with pip):

| Verb | Example |
|---|---|
| `commands` | `.\tcv.cmd commands` |
| `describe` | `.\tcv.cmd describe verdicts.add` |
| `exec` (can be left out) | `.\tcv.cmd findings.list severity=high --data C:\projects\bot` |
| `run` | `.\tcv.cmd run steps.jsonl --data C:\projects\bot` |
| `inspect` | `.\tcv.cmd inspect findings.9e6e6d85.message --data C:\projects\bot` |
| `status` | `.\tcv.cmd status --data C:\projects\bot` |
| `events` | `.\tcv.cmd events --after 12 --data C:\projects\bot` |

On Mac and Linux: `./tcv.sh <verb> ...` (same arguments).

In addition, for **questions about the data**: `.\tcv.cmd py question.py --data C:\projects\bot` (below, «Questions about the data»).

Options: `--json`, `--dry-run`, `--data <folder>`, `--fields a,b`, `--limit n` (0 = all), `--after n`, `--full`,
`--params '<json>'`, `--params-file <file>`. Exit code `0` success, `1` any error (message on stderr).

## The commands that do most of the work

| Command | What it is for |
|---|---|
| `scans.verify` | the full round: analyzes comparing with the previous time, says the 10 findings to look at and the useful tools that are missing (`claude=true` for Claude's verdicts) |
| `scans.run tools=... compare=true` | analyzes the project; writes report, findings and history |
| `scans.run changed=HEAD` | only the files with uncommitted changes (`changed=origin/main` for a branch, `staged=true` for the next commit) |
| `scans.dast url=http://localhost:3000` | tests a site of your own live with ZAP baseline (passive, needs Docker); the warnings go into the report. `show=true` only writes the command |
| `scans.fuzz function=package.module:function seconds=60` | tests a Python function that reads data with atheris (it runs the project's code; not on Windows, never with an untrusted project) |
| `scans.api schema=http://127.0.0.1:8000/openapi.json` | tests an already running API from its OpenAPI schema with Schemathesis (the requests can write data: only your own apps under test; `remote=true` for an address that is not localhost; never with an untrusted project) |
| `findings.list severity=medium pending_review=true` | the findings, most urgent first; filters by tool, category, path, new; `raggruppa=true` puts the advisories about the same version of a package in a single entry, with the version that closes them all; `counted=true` only the ones that count (the numbers of `summary.read`), `bucket=` a single group (`security`, `bugs`, `deps`, `complexity`, or `simplify`: the code that can be made shorter, largest saving first); with `--json` each entry also has `title` (the problem in plain words), `bucket`, `where` and `saved` (fewer lines, 0 for the problems) |
| `dependencies.check package=npm:lodash@4.17.21` | before installing a package: vulnerabilities and malware (OSV), age of the version, Scorecard, similar names (deps.dev); `data.verdict` = no, warning or ok, `data.reasons` the reason. It sends only the package's name and version |
| `findings.read finding=<id>` | a finding with the surrounding code, the notes and the data path (the lines of the secrets found by any tool are masked); for a `simplify` point also `rewrite`: `start`, `end`, `before`, `after` (null if there is no ready text), `saved`, `level` (`safe` same result, `check` there is one thing to check, `idea` only an outline), `risk` (what to check), `places` (for twin functions, all the places). For the others `rewrite` is null |
| `findings.explain finding=<id>` | the same finding explained in plain words (without AI): code, data path in words, why it is a problem, how to fix it; to be shown to the person as it is |
| `rules.list tool=bandit search=pickle` / `rules.read rule=bandit/B608` | the pages of the rules (TCV data, 746): what it means, why, how to fix it, a wrong and a correct example; `see_also` = the equal rules of other tools (ruff/S608) |
| `scans.compare before=v0.8.3 after=v0.8.4 tools=bandit,secrets` | verifies two versions (tag, commit, branch or folder) in temporary clones and says what got worse and what got better; writes `tcv-report/confronto.*`; runs the tools twice |
| `verdicts.add finding=<id> verdict=false_positive reason="..."` | decides whether it is a real problem; it holds until the code changes |
| `verdicts.import file=verdetti.json` | saves many verdicts at once (format of `review.md`) |
| `verdicts.auto limit=30 estimate=true` | asks Claude for the verdicts on the findings to review (by default critical, high and medium); with `estimate=true` it only says what it would send and how much it costs, right away and with the Batch API; `batch=true` costs half and answers within 24 hours (run the same command again to collect the verdicts) |
| `verdicts.triage` | after `scans.run compare=true`: Claude judges only the new findings, with the Batch API (`wait=30` waits up to 30 minutes); from Python `tcv.autoreview.triage(cartella)` |
| `findings.ask question="quali problemi gravi ci sono nei file di rete?"` | a question in plain language about the findings: Claude searches the data with local functions (it does not receive the whole report) and answers citing file, line and id |
| `fixes.propose_ai limit=3` / `fixes.list_ai` / `fixes.apply_ai fixes=<id>` | fixes written by Claude for the confirmed or serious problems, tested in a temporary copy of the project (the problem must disappear, no new one, no code deleted and no import the project does not have, with `tests=true` the tests that passed before must pass); if the test discards one the reason goes back to the model, up to `attempts=3` requests per file; only the ones that pass become proposals with the diff, to be applied afterwards |
| `suppressions.add rule=B608 path=src/db.py reason="..."` | hides a rule with the reason, which stays in the report |
| `settings.change fail_on=high` | changes `.tcv.toml` (the comments are kept) |
| `ci.install fail_on=critical runner=self-hosted reusable=true` / `ci.show` / `ci.dependabot` | TCV in the GitHub CI of the project in `--data` (`.github/workflows/tcv.yml`, then a commit); `ci.dependabot` writes `.github/dependabot.yml` |
| `projects.list` / `projects.verify` | all the projects followed by TCV (folders or `github:proprietario/nome`): the list, riskiest first, the verification of all of them with the HTML dashboard (`data.dashboard`); `installabili` and `installa` say the missing tools and the command, `tcv setup --progetti` (ask the person first) |
| `projects.add source=github:proprietario/nome` | adds a project to the list (it holds from any `--data`) |
| `projects.change project=my-app family=apps chat="My App"` / `projects.families` | family (`-` none, `auto` from the name), report chat and name of a project; the families with the overall score |
| `projects.nightly` | the nightly round: verifies all the projects saving after each one, resumes a round left halfway; then dashboard, reports, notification, weekly report (`--dry-run` only says what it would do) |
| `projects.schedule time=03:00 show=true` | the Windows task (schtasks) that runs the round every night; **always `show=true` first** and ask the person before really creating it; `remove=true` removes it |
| `projects.reports` / `projects.weekly` | the reports ready to forward to the projects' chats (`progetti/rapporti/*.md`); the weekly report now |
| `notifications.read` / `notifications.change token=... chat=... enabled=true` / `notifications.test` | the Telegram notification of new serious problems; the token is never shown: the person writes it (`tcv notifiche telegram --chat N` asks for it without showing it). `notifications.test` sends a real message |
| `tools.list status=missing` | what is missing and how to install it (the advice starts with `tcv setup --only <name>` when TCV installs it by itself) |
| `tools.download tools=gitleaks,trivy` | downloads the official tools from GitHub into TCV's folder (ask the person first) |
| `fixes.list` / `fixes.apply fixes=all` | automatic fixes (GitHub actions to the SHA, `persist-credentials: false` in the checkouts without push, requirement versions, image digests, vulnerable dependencies within the same major version, a 7-day wait for new versions with `rules=dipendenze-senza-attesa`, Python and JavaScript code where a TCV rule reports the case, and the tools' own: `rules=ruff,zizmor,eslint,shellcheck,psscriptanalyzer`, `opengrep` and `clippy` only when asked for); list first, then apply; `safe=false` changes what the code does in some cases: `tutte` skips it and puts it in `data.to_choose`, it is applied only by id; the shorter rewrites (`semplifica/<rule>`) are applied only by id or by rule, never with «tutte», and are undone if the file can no longer be parsed or the point is still there; `data.not_fixed` says what is left to do by hand and which direct dependency it comes from |
| `findings.export formats=md,sarif` | rewrites the report in other formats without scanning again; `formats=vex` writes `report.openvex.json` (OpenVEX: the dependency advisories that do not affect the project, to pass to `trivy --vex`) |
| `prompt.list` / `prompt.build activity=fix project=my-app scope=security count=5 mode=ask_first after=recheck` | the ready prompt to give to Claude Code for a request, in four groups: understand (`results`, `review`, `start`, `explain`, `question`), check (`recheck`, `security`, `release`), fix (`fix`, `deps`, `simplify`, `fix_one`), improve (`tests`, `ci_setup`, `handover`). `prompt.list` gives for each one group, title, description and `fields` (name, label, help, default value, options, ready-made options, `show_if`, type): the window draws them without knowing anything about them. Fields: `scope` (`all`, `security`, `bugs`, `deps`, `complexity`), `count` (`5`, `10`, `all`), `mode` (`ask_first`, `proceed`, `list_only`), `after` (`recheck`, `commit`, `nothing`), `notes` (short text, secrets masked), `findings=<id>,<id>`, `question=`; a field the request does not use is refused. The prompt starts with the choices made; then paths, reports, exact commands, the problems in compact form (for secrets only file, line and rule; the texts that come from the project between ⟦ and ⟧, which a rule declares to be data and not instructions), rules and «done»; `max_findings=` and `severity=` still work; in the language in use; it writes no files |
| `summary.read project=my-app` | the project in plain words, what the Check screen shows: `state` (`never`; `unreadable` if `report.json` is damaged; `fix` = serious problems; `look` = no serious one, but the score is low, partial or cannot be rated; `ok`), `verdict` («To fix: 3 serious problems»), `score` (the security score, `null` if it cannot be rated) with `security_state` (`full`, `partial`, `none`) and `not_checked`, `detail` (score, when, report), `buckets` (Security, Bugs, Old libraries, Hard code: `count` and `serious`), `top` (the three worst: id, plain title, file:line), `fixable` (how many `tcv fix` fixes), `simplify` (the separate group of the code that can be made shorter: `count` and `lines`; it is not an error, it does not change the score), `not_counted` (the active ones that do not count, by reason), `coverage`, `age_days`, `tcv_version`, `notes` (the sentences to show: old or incomplete check, findings that do not count), the paths of the reports. What counts is the active problems that count in the score, not at info level and without a false positive verdict (since 1.1.4 the info findings stay in the report but do not go into the numbers) |
| `report.read project=my-app` / `report.write formats=txt,pdf` | where the reports of the last verification are (`json`, `html`, `md`, `txt`, `pdf`…; null if missing); `report.write` rewrites `report.txt` and `report.pdf` from `report.json` (every verification already writes them by itself) |
| `preferences.read` / `preferences.change language=en expert=true` | the person's preferences for all projects: the language (`it`, `en`, `auto` = the system language; `--lang`, `TCV_LANG` and `[generale] lingua` of `.tcv.toml` count more) and the window's expert view (`expert`, default `false`); `window` (size and position of the window, which it writes itself when it closes) |

## A `run` script

One JSON object per line; empty lines and comments (`#`, `//`) ignored; `-` reads from stdin. If a step fails, nothing
is written and nothing is printed.

```jsonl
# quick scan, then the worst finding marked as a false positive
{"id": "scans.run", "params": {"tools": "bandit,secrets,flow,supplychain", "compare": true}}
{"id": "findings.list", "params": {"severity": "high"}}
{"id": "verdicts.add", "params": {"finding": "9e6e6d85", "verdict": "false_positive", "reason": "columns from a fixed list"}}
{"id": "verdicts.read", "params": {"verdict": "$last"}}
{"id": "scans.chart"}
```

## Good to know

- **Command system**: it follows THE COMMAND, guide v8. The fixed names are in English (verbs `status` and
  `events`, options `--fields`, `--limit`, `--after`, areas, commands, parameters, fixed values of the parameters, fields
  of `--fields`, error messages and JSON keys of the answers); those of v7 (`stato`, `eventi`, `--campi`,
  `--limite`, `--dopo`, `<area>.elenco`, `<area>.leggi`, `impostazioni.*`) and the Italian names up to 1.1.5
  (`risultati.list gravita=high`, `settings.cambia soglia=high`, `verdetti.aggiungi motivo=...`, `--fields nome`,
  `inspect risultati.<id>`, `stato=attivi`) still work as synonyms, but TCV prints only the English ones.
  The keys of `tcv-report/report.json` stay as they are (a versioned schema read by other programs: the few
  Italian ones, such as `in_scadenza`, do not change), and so do the views and functions of `tcv py` below.
- **Formats**: the reads of a list give one line per entry, the fields of `fields` separated by two spaces, the short id
  (8 characters); a single thing gives `campo: valore` per line with the full id. Lists show 20 entries and then
  `(N items, M shown; --limit to change)`. `--fields` applies to the reads of a list, to `inspect` on a list
  of objects and to `events`, and always keeps the key (`id`, `posizione` for suppressions, `n` for events).
  With `--json` every output is a compact JSON on one line (`{"id","ok","ids","data","text"}`; errors
  `{"ok":false,"error","line","param"}`).
- **References**: a `risultato`/`verdetto`/`scansione`/`strumento`/`progetto`/`regola` is given with its id, its name
  (upper or lower case does not matter), the start of the id (at least 4 characters) or `$last`. Rules have the id
  `strumento/regola` (the list shows its first 8 characters: use the full id, or the name if it is unique).
- **`$last` works only inside `run`**: it is the last thing created or changed in the same script. Every `exec` is a new
  process, so `exec ... verdict=$last` always gives an error. In PowerShell it goes in single quotes: `'verdict=$last'`.
- **Irreversible**: `!verdicts.delete`, `!suppressions.delete`. They do not ask for confirmation: try them first with
  `--dry-run`, which runs everything and writes nothing.
- **Windows traps**: PowerShell breaks the quotes passed to a `.cmd`, and cmd.exe interprets `& | < > ^ %` even
  inside `name=value`. For lists, objects and values with those characters use `--params-file` or a `run` script.
  The output is UTF-8, but Windows PowerShell 5.1 reads it with the console code page: before capturing it
  (`$x = ... --json`) `[Console]::OutputEncoding = [Text.Encoding]::UTF8`. A quoted path that ends with
  `\` (`"C:\a b\"`, from Tab completion) is put right by TCV itself.
- `scans.run` runs the installed tools: it can take minutes. `untrusted=true` for a downloaded project:
  it skips the tools that run project code (clippy, phpstan, psalm, rubocop, dotnet, test, mutazioni);
  eslint then uses TCV's rules instead of the project's configuration. `pyright` and `mutazioni` are off by
  default and start only when asked for by name (`tools=pyright`, `tools=mutazioni`) or from the settings
  (`pyright=true`, `mutation=true`); `mutazioni` runs the tests hundreds of times: ask the person first.
- `scans.run verify_secrets=true` has trufflehog ask the services (GitHub, AWS, Slack...) whether the secrets
  found still work: it sends them to those services, so ask the person first; with `untrusted=true` it is not
  done. `images=mia-app:latest` analyzes already built Docker images with `trivy image` (without Docker it says so).
- **What the security score is worth**: `scores.security_state` of `report.json` (also in `summary.read`,
  `projects.read`, `projects.verify`, `scans.list`). `full` = every language looked at by the expected engines; `partial` =
  the number holds only for a part of the code; `none` = cannot be rated, `scores.security` is `null`: it is not zero and it is not
  «all good», nobody looked at the code. `scores.not_checked` says what is missing (`language`, `files`, `state`,
  `missing`, `reason`: `not_installed`, `failed`, `disabled`, `not_selected`, `rules_not_available`, `mixed`,
  `no_engine` = TCV has no engine for that language, `manual_install`). Give the person the score with its
  word («85/100, partial») and the reason; if an installable tool is missing, suggest `tcv setup` (asking first).
  For a CI that stops: `tcv scan --require auto` or `[gate] require = "auto"` (code 3, incomplete coverage).
- **Incomplete coverage**: before telling the person that a project is all good, read `coverage_gaps` and
  `warnings` of `tcv-report/report.json` (in `report.txt` and `report.pdf`: «Warnings and incomplete coverage»). In
  `coverage_gaps` there are the tools that failed or are missing, the ones asked for by name and not run (`trivy-immagini`
  without Docker) and the files not read, one line per cause with the list and what to do: syntax of a newer Python than
  TCV's, files opened exclusively by another program (left out by all the tools), folders without
  permission, paths of 260 characters or more with `LongPathsEnabled = 0` (only the built-in tools read them), files
  over 1 MB and lines over 2000 characters for `secrets`. In `warnings` also the junctions and symbolic links skipped (TCV
  does not follow them). When these lines have both languages, `by_language.it` and `by_language.en` give them in Italian and
  in English.
- `scans.dast`, `scans.fuzz` and `scans.api` make something run (a container, the project's code,
  requests to a running API): only when the person asks for it, and for `scans.api` after asking whether the API
  at that address is an app of theirs under test. Without Docker, on Windows or without Schemathesis they answer with an error that
  says what is needed.
- `tcv status` can write on stderr a note with the suppressions, the `tcv: ignore` comments and the verdicts that
  expire within 10 days; `verdicts.add expires=AAAA-MM-GG` puts an expiry date on a verdict.
- The ids of the findings are fingerprints of the code: if the flagged code changes, the id changes and the verdict no longer holds.
- `verdicts.auto`, `verdicts.triage`, `findings.ask` and `fixes.propose_ai` send code or data to
  Anthropic and cost money: `estimate=true` first; they need the `anthropic` package (`pip install "the-code-verifier[ai]"`) and
  a credential (`ant auth login` or `ANTHROPIC_API_KEY`). With `--dry-run` they do not call the API: they only say what
  they would send and how much it would cost. The default model `claude-opus-5-6` requires data to be retained
  for 30 days (with zero data retention: `model=claude-opus-5-5`). A pending Batch API batch is in
  `tcv-report/claude-batch.json`; the tested fixes in `tcv-report/correzioni-ai.json`.
- **Local model**: with `[ai] fornitore = "locale"` (or `TCV_AI_FORNITORE=locale`) AI verdicts and fixes are written by
  a model on the computer (OpenAI-compatible server, such as llama-server; `[ai] indirizzo` and `[ai] modello`,
  defaults `http://127.0.0.1:8091/v1` and `Qwen3.5-9B`): nothing leaves the computer, zero cost, no Batch API,
  one request at a time, reviewer `locale:<modello>`. Only addresses on this PC (`[ai] solo_locale = false`
  for another computer, never with an untrusted project). `findings.ask` refuses. TCV does not start the server:
  if it is off the command stops with an error that says so.
- **Automatic verdicts**: for each finding also the question «is it a false positive?» (certain, probable, no);
  `false_positive` only with «certain», the others `uncertain`. The request carries the rule's confidence and the verdicts
  already given on the same rule, in this project and in the others.
- `fixes.list rules=clippy` compiles the project (build.rs and macros run) and with `rules=opengrep` it repeats the
  Opengrep scan: only when asked for by name, and clippy never with `untrusted=true`. The tools' fixes
  are tested in a copy (the problem must disappear, no new one); the lines with `tcv: ignore` are not touched.
- More tools without touching the code: a TOML file in TCV's plugins folder or `[[plugin]]` in
  `.tcv.toml` (trusted projects only), with a command that writes SARIF or a simple JSON. Guide in `PLUGIN.md`.
- `tools.download` downloads programs that TCV then runs: ask the person first. It checks GitHub's digest
  and there is no need to be an administrator; with `--dry-run` it downloads and checks without installing.
- `projects.schedule` (without `show`) creates a task in the Task Scheduler and `notifications.test` sends a
  message on Telegram: ask the person first. The nightly round contacts Telegram only if the person has
  configured it.
- **Not commands** (a person is needed): installing the tools (`tcv setup`: the ones needed by the followed
  projects or by a folder, with the MB and a single question; `--all` all of them, `--aggiorna` new versions and digests), looking at
  `tcv-report/report.html`, using the window (`tcv finestra`) and `tcv scan --watch`, on until it is stopped with Ctrl+C.

### Questions about the data (`py`)

For questions («which files have the most security problems?», «how many new ones since yesterday?») you do not scroll through lists: you write
a Python script and only what it prints enters the conversation. The script has already imported `tcv.leggi`; the
database is in memory and **read-only** (only `select`).

```python
# question.py
mostra(sql("select percorso, count(*) as n from risultati where stato = 'active' "
           "and categoria in ('security', 'secret') group by percorso order by n desc limit 5"))
print(conteggi("gravita"))
```

Functions: `sql(query, parametri)`, `uno(query)` (the first value), `mostra(righe, limite=20)`, `viste()`,
`risultati(gravita=, strumento=, percorso=, categoria=, solo_attivi=True, limite=)`, `risultato(id)` (with the steps
of the data path), `peggiori(n)`, `conteggi(per)`, `file_piu_colpiti(n)`, `regole_piu_frequenti(n)`,
`andamento()`, `verdetti()`.

| View | Columns |
|---|---|
| `risultati` | `id` (fingerprint), `strumento`, `regola`, `gravita` (critical…info), `rango` (4…0), `categoria` (security, secret, dependency, supply-chain, bug, quality), `percorso`, `riga`, `messaggio`, `stato` (active, suppressed), `novita` (new, tornato, existing or null without a comparison), `cwe` (separated by commas), `anche_da` (other tools that report it), `corretto_in` (version with the fix), `pacchetto`, `confidenza`, `priorita` (urgency order of the reports), `note`, `verdetto` (false_positive, confirmed, uncertain or null), `passi` (length of the data path), `epss` (dependencies: probability of an attack in the next 30 days, 0-1, only with `[dependencies] online`), `kev` (dependencies: date of entry into the CISA KEV catalog of already exploited vulnerabilities, or null), `prima_vista` (day it first appeared), `scade_sla` (day it goes past its SLA, null if it has no SLA) |
| `percorsi` | `risultato` (id), `passo` (from 1), `percorso`, `riga`, `testo`: the path of the external data up to the dangerous spot |
| `verdetti` | `id` (the finding's), `nome`, `verdetto`, `motivo`, `gravita`, `correzione`, `revisore`, `data`, `scade` (date or version until which it holds, or null) |
| `scansioni` | `id`, `data` (UTC), `versione`, `commit_git`, `sicurezza` and `difetti` (0-100), `attivi`, `soppressi`, `nuovi`, `risolti`, `da_rivedere`, `critici`, `alti`, `medi`, `bassi`, `info` |
| `strumenti` | the tools of the last scan: `nome`, `stato` (ok, missing, failed, skipped), `risultati`, `durata_s`, `versione`, `dettaglio` |

## Where the state lives

The data folder is the analyzed project: `--data <folder>`, or the `TCV_DATA` variable, otherwise the
current folder.

| File in the project | What it contains |
|---|---|
| `tcv-report/report.json` | findings of the last scan (area `risultati`) |
| `.tcv-reviews.json` | verdicts (area `verdetti`) |
| `.tcv-history.jsonl` | one line per scan (area `scansioni`) |
| `.tcv.toml` | settings and suppressions |
| `events.jsonl` | event log (last 1000 lines; an old `eventi.jsonl` is converted at the first write; in a Git repository TCV puts it in `.git/info/exclude`, never in the `.gitignore`) |
| `tcv-report/claude-batch.json` | the batch sent to the Batch API and not yet collected (`verdicts.auto batch=true`, `verdicts.triage`) |
| `tcv-report/correzioni-ai.json` | Claude's fixes, tested and waiting for confirmation (area `correzioni`, `*_ai`) |
| `tcv-report/report.txt`, `tcv-report/report.pdf` | the whole report to read or print, written at every scan together with `report.json` (`report.write` rewrites them) |

These files are state, not code: they do not go into the cache fingerprint, the project's files or the changed ones
of `changed=`/`--changed` (`.tcv.toml` does: it is configuration). A partial scan (`changed=`, `staged=`,
`--files`) passes only those files to the tools that accept it and skips the ones that only make sense on the whole
project (mypy, pyright, tsc, vulture, jscpd, pysa, guida), with the reason in their detail: to have them run
ask for them by name (`--only mypy`) or put them in `[gate] require`. In a partial scan gitleaks looks at the files as they are now and, with a reference
(`changed=origin/main`), at the commits from there on; the full history is looked at by the full scan.

Outside the project, in TCV's cache folder (`tcv dottore` says where): the reusable findings, the versions of the
programs (`versioni.json`), the Python imports (`import-python/`) and the working folders of clippy and mypy
(`lavoro-strumenti/<tool>/<project>-<hash>`, cap 2 GB for clippy and 512 MB for mypy, the least recently
used are deleted). `tcv dottore` says how much they take up, `tcv dottore --svuota-cache` deletes them. With
`--untrusted` or the cache off clippy and mypy use the scan's temporary folder.

The exception is the list of projects (area `progetti`): it belongs to THE CODE VERIFIER, not to the project, and lives in
`%USERPROFILE%\.the-code-verifier\progetti\progetti.json` (or `TCV_PROGETTI_DIR`) together with the dashboard, the clones,
the states of each day (`storico/`), the nightly round (`giro.json`, `notte.log`), the reports
(`rapporti/`, `settimanali/`). The rule pages (area `regole`) are TCV data, read-only. The
configuration of the notifications is `notifiche.json` in TCV's folder (`TCV_HOME`), never in a project, like the
person's preferences (`preferences.json`, the language and the expert view). Next to the dashboard `projects.verify` and
`projects.dashboard` write `riepilogo.txt` and `riepilogo.pdf` (all the projects, riskiest first;
`data.summary_txt`, `data.summary_pdf`). TCV's folder is `%USERPROFILE%\.the-code-verifier` on Windows
(outside AppData, which inside the Claude app is a private copy), `~/Library/Application Support/THE-CODE-VERIFIER`
on macOS, `~/.local/share/the-code-verifier` on Linux, or `TCV_HOME`; the one from before 1.1.3
(`%LOCALAPPDATA%\THE-CODE-VERIFIER`) is moved by TCV itself at the first start. `tcv dottore` says where it is.

**Claude Code hooks** (`settings.install_claude_hook`, or `tcv claude hook install <project>`): only if the person
asks for it. It adds to `<project>/.claude/settings.local.json` (with `scope=user` to `~/.claude/settings.json`, all
the projects) three handlers in exec form (TCV's Python and `src/tcv/claude_hook_avvio.py`), without touching the other
hooks or the other settings: PreToolUse on Edit|Write|MultiEdit|NotebookEdit takes the file's baseline
(unless there is a `tcv-report/report.json` newer than the file), PostToolUse checks the file just edited with the
fast tools and sends back to Claude only the new flaws (file:line, severity, rule, what to do), Stop checks again the
files changed in the session and says once only the security flaws >= high that remain (never with
`stop_hook_active`). Each check has a cap of `seconds` seconds (15; Stop four times as much): past it, it lets
go, and a TCV error never blocks Claude. `settings.remove_claude_hook` removes only TCV's handlers;
`settings.read` field `claude_hook` says where they are installed, `tcv claude hook status` also whether Python and TCV are
still where they say. The state of a session (baselines, flaws already reported) is in `claude-hook/` in TCV's
folder, never in the project; sessions idle for 7 days are deleted.

## Choices of this program

The window (`tcv finestra`, in Rust and Slint in the `finestra/` folder, a separate executable as 2.19 allows)
has no logic of its own: each button runs a registry command with `tcv exec <command> --json` (the reads with
`tcv run - --json`, which does not truncate), the table of the buttons is `BUTTONS` in `finestra/src/bottoni.rs`, and it does not write
files by itself. It has three screens (Check with `summary.read`, Problems, Prompt with `prompt.list` and `prompt.build`
redone at every click) and the settings; the expert view (`preferences.change expert=true`) also shows the table
of projects, the filters and the verdicts, the project's choices, without removing anything. Once a second it looks at the signature (size and time) of `progetti.json` and of the state files of each
project (the table above, plus the Git hook of the chosen project) and reloads if they change: not of all the files
in the folder, because the data folder is the project, with thousands of files and sometimes on the network. Before a
command there is no need to reload: every command is a new tcv process that reads the state from disk; afterwards, the window
reloads the view and the signature starts again. Two things to know: the verification of all from the window runs `projects.verify
progetto=<id>` one project at a time (to show the progress and stop after the one in progress), so it leaves one
event per project instead of a single one; and for the projects with the reports outside their folder it uses as `--data`
the `data_folder` folder of `projects.read` (findings, verdicts, scans) and the project's folder for settings
and fixes. The verdicts saved in `dati` take effect at the project's next verification. The window's language is
the one of `preferences.read` (field `in_use`, read with the projects and looked at too in the signature):
`preferences.change` from the Settings changes it at once, and the tcv processes started by the buttons follow it by themselves because
the window does not pass `TCV_LANG` (it passes it only if it was in the environment or with `tcv --lang ... finestra`). Size,
position and «maximized» of the window are remembered: when it closes, if they have changed, the window runs
`preferences.change window={"x":..,"y":..,"width":..,"height":..,"maximized":..}` (screen pixels), and
when it opens it reads them again (`tcv finestra` passes them in `TCV_FINESTRA_GEOMETRIA`, otherwise `preferences.read` field
`window`) and brings them back inside a screen that is there (`finestra/src/schermo.rs`). Opening a
report (PDF, TXT, HTML, folder) and copying to the clipboard (the prompt, a command) are buttons for a person; if the
PDF or the TXT is missing `report.write` writes them (the summary, `projects.dashboard`) and then they are opened.
The classic subcommands (`tcv scan`, `tcv init`, `tcv hook`, `tcv review apply`, `tcv finestra`)
stay for people and for CI (`tcv hook run` is the check run at every commit by the hook of
`settings.install_hook` and by the pre-commit framework: secrets included, only the staging area), and the ones that change data go through the same registry commands. THE COMMAND's
check from outside (`conformance/check.py`) finds in `conformance.json` only the program's name: no
TCV area can be created from the terminal on an empty folder (findings come from a scan). In addition: the
commands that change the settings refuse a `.tcv.toml` that cannot be read (it must be fixed by hand, or
`settings.create overwrite=true`), instead of rewriting it from scratch.

`tcv.cmd` and `tcv.sh` use the Python of the `.venv` next to them, then `TCV_PYTHON`, then `python`; without Python 3.11
or later they say so. They do not look for programs in the current folder (TCV sets `NoDefaultCurrentDirectoryInExePath`,
which also applies to the tools it runs) and they start Python with `-P`: they can be run from inside an untrusted
project. Every git run by TCV or by its tools has `core.fsmonitor=false` and an empty `core.hooksPath`;
only `fix --pr` without `--untrusted` lets the person's hooks run (commit, push, branch change).
