# Changelog

Numbering: `1.1.8 -> 1.1.9 -> 1.2.0 -> 1.2.1 ... 1.9.9 -> 2.1.0`
(the last digit goes up by one at a time; after 9 the middle one goes up and the last restarts from 0,
up to 1.1.9 it restarted from 1; after X.9.9 the first one goes up and it restarts from X+1.1.0). Worked out by
`python scripts/bump_version.py`.

Every entry starts with `### In short`: one sentence and a few points, 8 at most, each with its area.
That text becomes the release on GitHub once CI has passed the tests on `main` (`release.yml`); the rest of the
entry is the detail. The tag `vX.Y.Z` is pushed with Git after the commit.

"Project A" and "project B" are two large private projects on which every version is tried.

## [1.2.2] - 2026-12-31

### In short

TCV now catches the checks that look enough and are not, and everything the public sees is in English.

- **A check that is not enough is reported**: if data from outside goes through a check that can be bypassed, TCV says which one it is, on which line, why it is not enough and how the right one is written.
- **More dangers found** in Python and JavaScript/TypeScript: page templates, regular expressions, rebuilt objects, internal addresses, MongoDB filters, objects merged with data from outside. On 80 cases written to deceive and never shown to whoever fixes TCV: 36 dangers of 40 (they were 25), 4 false alarms of 40 (they were 9).
- **English first**: whoever downloads TCV finds it in English and can choose Italian in the Settings; who already used it finds it as it was. README, changelog, manuals and the VS Code extension are in English too, with Italian where it was.
- **New license**: PolyForm Noncommercial 1.0.0 with additional terms. TCV can be changed and shared for free giving credit to Z0CC0; it cannot be sold.
- **What it weighs**: the README has a table with memory, processor, graphics card and disk.
- **Known limits**: checks on who may see what (authorization) are not covered yet, and one false alarm on a library (werkzeug) is known.
- **Windows first**: this version was tried on Windows, and by the automatic checks on Linux. It has not been tried on a Mac yet.

### Added

- `external-to-template`: the text of a template (Jinja, Mako, Django, Tornado, Bottle, EJS, Handlebars, Pug, Nunjucks) built from outside data. Comments, `.tcv.toml`, baselines and verdicts written for `external-to-code` are still valid for it.
- Rule pages for regular expressions, deserialization, MongoDB filters and recursive merges: 752 pages in all.
- 120 new cases in `tests/misura` (494 in all): on these TCV goes from 203 to 244 dangers of 247 and from 19 to 0 false alarms. The numbers on code never seen before, which are lower, are in `PRECISION.md`.
- `scripts/footprint.py` measures memory, processor, graphics card and disk always in the same way.

### Changed

- In TypeScript types, `as`, `!`, decorators and declared properties no longer interrupt the data path.
- The starting language is English. With the preference `auto` TCV follows the language of the system.
- `README.md` and `PRECISION.md` are the English pages, `README.it.md` and `PRECISION.it.md` the Italian ones.
- `CLAUDE.md` is no longer asked for by the command guide's check when it is not there.

### Fixed

- The analysis never ended on code with dictionaries nested inside a loop.
- An archive opened with `extractall(..., filter="data")`, the protection TCV itself suggests, was still reported as serious.
- In JavaScript, a request whose `lookup` function refuses internal addresses while it connects was still reported when the finding came from Opengrep.
- `tcv setup` could not install a tool when its latest release came out without the file for this system: now it takes the most recent one that has it.

### Notes

- **Version**: released after the full tests on the PC (3583 passing, 115 for the window).

## [1.2.1] - 2026-12-29

### In short

The security score now says how much it is worth, false alarms are far fewer, and TCV's precision is measured: the numbers are public, even the ugly ones.

- **The score says how much it is worth**: code that nobody looked at no longer gets 100. If a security engine is missing, the number has «partial» next to it and is never green; if nobody looked, the score is «cannot be rated», with the reason («3 Go, Java and PHP files not checked»). This applies in the window and in every report.
- **«All good» only when it is true**: no serious problems, all the code looked at, a green security score and a code score that is not red. Otherwise, in yellow, «No serious problem, but 7 to look at».
- **Fewer false alarms** in Python and JavaScript/TypeScript: when a tool flags an operation, TCV checks whether the data has already been made safe (a number, a fixed list, a checked path, escaped text, a schema), even in another function, a decorator or a middleware. If so, the finding stays in the report as informational and says which check and on which line. A check that is not enough changes nothing.
- **Precision is measured**: on 80 cases never seen by whoever made the fixes, false alarms drop from 18 to 9 out of 40, with the dangers found unchanged (25 out of 40). On the project's 374 cases they drop from 83 to 2 out of 187, with the dangers unchanged (166 out of 187). The test runs at every change and stops if a case gets worse: it is all in `PRECISIONE.md`.
- **For CI**: `--require auto` (also `[gate] require = "auto"` and in the GitHub action) stops the check if an engine expected for the project's languages is missing.
- **In the data**: `scores.security` can be `null`; new `scores.security_state` and `scores.not_checked`. Earlier reports are read as before.
- **Good to know**: for Swift, Dart and Lua TCV has no security engine and now says so; projects that are at least 10% made of them come out as partial.
- **JavaScript files written on Windows**: with Windows line endings one Opengrep rule (pages built by pasting text together) never fired. Now those files are read like the others.
- **Fixed**: `os.path.commonpath` counts as a path check; a project file named like a Python module no longer hides the dangers.
- **Version**: released after the full tests on the PC (3147 passing, 115 for the window).

## [1.2.0] - 2026-12-29

### In short

TCV now also says what can be rewritten shorter, with the before, the after and the lines saved, and it sees 15 more security defects in Python and JavaScript/TypeScript.

- **Can be simplified**: the built-in tool `semplifica` finds the code that really gets shorter in Python, JavaScript/TypeScript, PowerShell and Rust, and the functions copied into several files. It only proposes what removes at least 3 lines (`[semplifica] min_saved`). It has a group of its own: it does not lower the score and is not part of the four numbers.
- **How far to trust it**: every proposal says whether it does the same thing, whether there is a condition to check (and which one) or whether it is only an idea. The rewrites are applied only by choosing them, by id or by rule, never with «all», and they are tried before being written.
- **With Claude**: the `simplify` request starts from the spots that save the most and asks for passing tests before and after; it also works for a single spot.
- **Window**: Check says in one line how many spots get shorter; in Problems the «CAN BE SIMPLIFIED» group shows the code as it is and what it becomes. SIMPLIFY IT prepares the message for Claude, I DON'T NEED IT sets the spot aside and «SET ASIDE» brings it back.
- **Security, 15 new rules**: secrets with a fallback value in the code, recovery codes that can be guessed, permission checks that say yes on error, allow lists that let everyone through when empty, routes that show the environment or stay in debug, open GraphQL, logins without a limit on attempts or that reveal who is registered, sessions that are not renewed, lists without a maximum, servers on 127.0.0.1 that obey any web page, Electron updates that go back to older versions or do not check the signature, IPC channels that do not look at who is calling.
- **Deeper security check with Claude**: a list of the entry points, logic defects, a second reading that tries to disprove every problem, a test for every fix.
- **Arrow keys**: in the window they move from one item to the next like Tab; in the list and in long texts they scroll and leave at both ends; the drop-down and the menu open with Alt+down arrow.
- **Score of Rust projects**: the clippy warnings that save at least 3 lines are now under «Can be simplified» and no longer weigh on the score, so it can go up a little.
- **Measurements**: on ten real projects 43 spots to simplify, 248 fewer lines, opened by hand one by one. The new security rules give 8 findings there, all correct and all from the same rule (IPC channels); the other 14 are tested only on examples and on 44,000 library files.
- **Numbering**: after x.y.9 comes x.(y+1).0.
- **Version**: released after the full tests on the PC (1993 passing, 113 for the window).

## [1.1.9] - 2026-12-27

### In short

The window fits on every screen and can also be used without a mouse: scroll bars, remembered size and position, the whole keyboard, names for Narrator, the Windows text size. Second part of the review of the window (points 26-33).

- **Scroll bars**: where the content does not fit there is a bar that can be seen and dragged (views, list of problems, text of the prompt, project drop-down, message at the bottom). The project table of the expert view scrolls sideways on its own.
- **Nothing sticks out of the panel**: «IS IT A FALSE ALARM?» and the other rows of buttons wrap when there is little room.
- **Screens**: the window opens inside the work area, even on a 1080p screen at 150-200%, where the close and minimize buttons used to end up outside. Size, position and «maximized» are remembered from one start to the next and come back inside the screen if it changes. `preferences.change` accepts `window`, and `preferences.read` returns it.
- **Title bar**: a double click maximizes and restores; the □ button presents itself to Windows 11 as the «maximize» button, for Snap layouts.
- **Keyboard**: every button, switch and list is reached with Tab and pressed with Enter or Space; a border shows where you are, only when the keyboard is in use. Ctrl+1/2/3 open Check, Problems and Prompt, Esc goes back, F5 reloads. The invisible stops are gone; drop-down, menu and list work with the arrow keys.
- **Narrator**: the window talks to screen readers: every element has its role, its name in the chosen language and its state; messages are read out by themselves.
- **Text**: no writing below 11 points; the Windows «Text size» (100-225%) is followed even while the window is open; in the list of problems the severity is written in words, not only shown by color.
- **Not yet**: Windows high contrast and a help page with F1.
- **README**: the repository, the action and the Docker image are public, and now the text says so (it still spoke of access to be enabled).
- **Window tests**: from 55 to 92, with keys, names for Narrator, measurements on different screens and scales.
- **Version**: released after the full tests on the PC (1744 passing, 92 for the window).

## [1.1.8] - 2026-12-27

### In short

GitHub back in order: CI is green again on Linux and Windows, the GitHub action with downloaded tools works, the Docker image has all the tools and gets published, the releases are all there.

- **Releases**: on GitHub the releases from 0.6.7 to 1.1.7 (38) were missing, left behind while CI was off; now they are all there, with the text taken from the CHANGELOG.
- **GitHub action**: with `setup` (the tools downloaded by TCV) the action stopped before starting: the cache key used `hashFiles` outside the repository and contained commas. Now the key is a fingerprint of the catalog and of the list of tools; the comment on the pull request and the SARIF look at the report files without `hashFiles`.
- **Docker image**: 10 tools added after 0.6.5 were missing (actionlint, squawk, lychee, trufflehog, kube-linter, PSScriptAnalyzer with PowerShell, tsc, jscpd, pyright, flow-js) and 1.1.7 had not been published; now they are all there. trivy-immagini stays out of the check: it reads images from Docker, which does not run inside the image.
- **Linux**: TCV no longer stops when Python cannot work out the user's scripts folder (without HOME, for example inside a git hook). The tests no longer depend on the system: paths with the right slash, equal file sizes, fingerprints computed on paths with the Linux slash, the shape of Python nodes the same from 3.11 to 3.13, the order of threads ignored where it does not matter.
- **Workflows**: the `cache` and `upload-artifact` actions at the versions on Node 24 (GitHub is removing Node 20).
- **Version**: released after the full tests on the PC (1736 passing) and with GitHub's CI green on Linux (Python 3.11 and 3.13) and Windows.

## [1.1.7] - 2026-12-26

### In short

The window does what it says: the first click is not lost, the numbers are the same on every screen, errors arrive in plain words and a TCV that does not answer no longer blocks it. First part of the sixth review, dedicated to the window (points 1-25 and 42).

- **Clicks and keyboard**: the first click after opening, after typing in a field or in a confirmation question is no longer lost; F5 always reloads; Esc and Enter work in confirmations even after a click. The «Add a folder» dialog has the keyboard in the field, Esc closes, Enter adds, and the error for a wrong path is shown inside the dialog. The drop-down also closes with Esc or with a click outside.
- **Always fresh data**: the change in security is visible again (1.1.6 had renamed the data and the window was still looking for it under the old name); a change made from the terminal while the window is reading triggers a reload; the prompt is rebuilt when the data changes and COPY does not copy an old prompt; «Remove X from the list?» follows the project and not the position; a verdict always goes to the finding that is shown; ADD, REMOVE and the switches turn off while they work.
- **TCV that does not answer**: every command has a maximum time; after a wait «TCV has not answered yet» appears with STOP WAITING; STOP also stops the current project right away (the reports stay as they were); closing the window leaves no hanging processes (Windows Job Object). Commands start from a neutral folder, so the chosen language always applies.
- **Errors in plain words**: if TCV does not start the window says what happened and what to do, instead of «No projects yet»; if the check of a project fails it always says so, even in the simple view; long messages scroll instead of covering the window; technical errors become sentences in both languages, with the detail after them.
- **Damaged report**: `scans.run` and `projects.verify` set aside a `report.json` that cannot be read (`report.rotto-<data>.json`) and redo the check; `summary.read` says «report unreadable» instead of «never checked».
- **The same numbers everywhere**: the table of the expert view, the advice and the card count problems in the same way, and a piece of advice never leads to an empty list; the expert view gives the breakdown («322 active findings: 230 count · 81 informational · 11 in code that is never used»); scores read as scores («security score 38/100»); the prompt uses the same numbers and mentions the chosen problems by title.
- **What the numbers do not say**: the simple view says how many findings do not count and where to see them, whether the check is incomplete (tools missing, turned off or failed) and whether it is old or done with an old version of TCV; the date carries the year when it is not the current one. `summary.read` has the new fields `not_counted`, `notes` and the coverage; `projects.read` has `counted`.
- **Words for everyone**: CHECK everywhere (no more «verify» and buttons that do not exist); in the simple view no abbreviations in the Automatic fixes, which list all the types found; «WHAT IT IS» shows TCV's text in the chosen language and the tool's original message only in the expert view; severity and NEW translated; the apostrophes of the Italian texts shown as accents; the empty drop-down and the turned-off CHECK say what to do.
- **Untrusted projects**: the «Add a folder» dialog has the «Untrusted» switch, and the Automatic fixes respect it (`untrusted` to `fixes.list` and `fixes.apply`).
- **Texts shown properly**: no `\\?\` prefix in paths; the control and direction characters in the code are shown as `<U+202E>` instead of flipping the line; ⟦ ⟧ readable in the prompt preview; generic examples in place of the name of a private repository.
- **Window tests**: one test compares every piece of data the window reads with TCV's real answers (it would have caught the change in security that disappeared); nine tests of clicks and keyboard with Slint's testing engine. Rust tests from 24 to 55.
- **Version**: released after the full tests on the PC (1736 passing, 55 for the window).

## [1.1.6] - 2026-12-26

### In short

The last version of the Windows work list: commands have English names (the Italian ones are still accepted), Italian no longer appears in the English output and vice versa, the documentation says what the program does, the tests really try the installed tools and the most complex code is split into small pieces.

- **Commands in English**: areas, commands, parameters, values and fields of the registry have English names, as version 8 of THE COMMAND requires (`findings.list severity=high`, `scans.run`, `verdicts.add finding=<id> verdict=false_positive reason="..."`, `dependencies.check package=...`, `settings.change fail_on=high`). The Italian names up to 1.1.5 and those of v7 still work as synonyms, also in the files for `run` and in the window; TCV prints only the English ones. The full table is in `src/tcv/nomi.py`. The keys of `tcv-report/report.json` and the SQL views of `tcv py`, which other programs read, stay as they are.
- **Two clean languages**: no Italian in the English output (notifications, verdicts, details of 17 tools, temporary folder, Docker errors) and no English in the Italian output outside the fixed names. Gaps, warnings, limits, formula and tool details are saved in the report in both languages, so a report can be read in the other one without scanning again (old reports go through the catalog). In English the comments of the examples in the rule pages are translated too, and the files TCV writes in a project (`tcv.yml`, `dependabot.yml`, the lines of `tcv fix`) have their comments in the language in use.
- **Stricter command line**: a «²» in `--limit` or `inspect` gives an error for the AI instead of a Python traceback; a wrong `--lang` exits with 1; `py` refuses `--json`; `run` splits lines only at line breaks; huge numbers and empty arguments refused; `--dry-run` worded in the conditional; singular and plural right in both languages («1 problem», «1 fix»); a help text for every option.
- **Documentation**: AGENTS.md without broken characters and with its titles glossed in English, so the conformance to THE COMMAND passes one more line (64/64, only the area line stays skipped by choice); 719 rule pages where it said 648; the 17 options that were only in `--help` are in the two READMEs, aligned with each other; phpstan and psalm stated as Linux and macOS only.
- **Tests with the real tools**: the folder of the installed tools is read in read-only mode (`TCV_TOOLS_READONLY_DIR`) and no test can write to it: if it changes, the test session fails. Skipped tests drop from 47 to 15; the commit hook is also tested on Windows with Git's sh. The «Real tools» workflow also has a case with a known defect for lychee, squawk, actionlint, PSScriptAnalyzer, tsc, jscpd, pyright, flow-js and trufflehog, and the Windows part runs every week.
- **Simpler code**: the functions above complexity 25 drop from 24 to 5 (the worst from 69 to 31), with the behavior pinned beforehand by fingerprint tests; the dead code that was safe to remove is gone. The PDF writer breaks very long words in a single pass (200,000 characters: from 1.46 to 0.04 seconds); the SQL queries of `tcv chiedi` have a cap of 5 seconds and 5000 rows.
- **THE COMMAND 9**: the conformance test uses the version 8 check (from the `v8.0.0` tag) even now that THE COMMAND has moved to 9.0.0-alpha: TCV follows version 8.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC (1701 passing).

## [1.1.5] - 2026-12-26

### In short

TCV fast while you work: the cache really works, a file is checked in a few seconds instead of 20, and a hook (installed only if you ask for it) has TCV check every file Claude Code edits, sending the new security holes back to it at once.

- **A cache that is really useful**: `.tcv-history.jsonl`, `.tcv-reviews.json` and `events.jsonl` are TCV's state files and no longer change the project's fingerprint (before, every scan added a line to the history and the cache was never used). On project A the second full scan goes from 125 to 37 seconds, with the same findings.
- **Few files, little work**: with `--files` and `--changed` bandit, ruff, opengrep/semgrep, gitleaks, ESLint, cppcheck and PSScriptAnalyzer receive only the given files; flow looks at those files and their neighbors; mypy, pyright, tsc, vulture, jscpd, pysa and guida (which make sense on the whole project) are skipped and TCV says so, except with `--only` or `[gate] require`. In partial scans gitleaks looks at the files as they are now (and with `--changed RIF` at the commits since RIF), the whole history stays with the full scan. On project A one file with the fast tools goes from 17-25 to 5-6 seconds, `--changed` with one file from 34-40 to 6-9 seconds and from 2 to 0.6 GB of memory.
- **clippy and mypy do not start from scratch**: every project has its own working folders in TCV's cache (2 GB at most for clippy, 512 MB for mypy, the oldest are deleted); the second clippy run on project A goes from 123 to 12 seconds and from 3.6 to 0.2 GB. `tcv dottore` says how much they take up, `tcv dottore --svuota-cache` deletes them.
- **Hooks for Claude Code**: `tcv claude hook install <progetto>` (or `--scope user` for all projects) adds three checks to the Claude Code settings. After every change to a file TCV checks it with the fast tools and sends back to Claude only the new security holes (never twice), so it fixes them at once; at the end of the work it checks the files of the session again and reports once the serious security holes that are left. It never blocks Claude because of an error in TCV, has a time cap, merges the settings without touching the rest; `uninstall` and `status`.
- **VS Code extension**: on save it checks only the saved file with the fast tools (the full verification stays a command) and it finds TCV even when it is used from `tcv.cmd`, with the Python of its `.venv`.
- **Small things**: `--watch` suggests `tcv regola <id>`, which works; the skill warns that a full verification exceeds the 2 minutes of Claude's terminal; `events.jsonl`, `tcv-report/` and Claude's local settings end up in `.git/info/exclude`; clear messages for `hook install` and `hook uninstall`; in the GitHub Actions examples TCV at a version and the checkout at a SHA, never `@main`.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC (1568 passing).

## [1.1.4] - 2026-12-26

### In short

Fewer false alarms: the numbers and the «serious problems» say what really counts. On project A the findings that count go from 1049 to 367 and the serious ones from 34 to 1, and the first of the «three worst» is the real defect (`sys` used without importing it) and no longer a false alarm.

- **Summary and severity**: informational findings no longer enter the four numbers (they stay in the report); complexity and duplicates are never «serious» (the measurement stays, medium at most); a finding is serious only with at least medium confidence, except for secrets and known vulnerabilities of dependencies; at equal priority the most serious comes first. `[severita]` in `.tcv.toml` wins over everything.
- **Python**: mypy without a project configuration and `var-annotated` become information; vulture no longer reports FastAPI routes and the other decorators as never used; ruff B008 knows `Body()`, `Depends()` and the other parameters of FastAPI and Typer; `== 0.0` is no longer a suspicious comparison between decimals; B904 and F541 are style; F821 on a name that appears only in a quoted annotation drops to low; B608 with placeholders taken from the pieces of the query drops to low; B604 no longer flags the project's functions that do not start processes.
- **Local-only servers**: a flow from a web request to an app that listens only on 127.0.0.1 (uvicorn, Flask, Quart, Sanic, gunicorn/hypercorn in scripts, `esposto` in `.tcv.toml`) drops one level, with a note; with 0.0.0.0 or with no start found nothing changes.
- **Secrets**: a private key counts only if the body follows the header; the fake secrets of TCV's tests are built while the test runs (TCV on itself: security from 32 to 100 from the secrets alone).
- **PowerShell and C#**: an empty catch on the same line as the try («try, otherwise nothing») is information; those on several lines become one entry per file with all the lines; `PSAvoidGlobalVars` is style.
- **Other tools**: jscpd no longer reads csv, txt and Markdown; tests are also recognized in `-test`/`_test`/`.test` folders, `collaudo*.py` files and `*.Tests.ps1`; no CFG asked of .NET assemblies; a single entry for the platform variants of the same release (TypeScript 7.1.2: from 21 entries to one) and «1 day ago»; SC1017 one entry per file, low if the Windows lines come only from `core.autocrlf`; correct clippy paths when the crate is in a subfolder; `no-unsafe-declaration-merging` a single entry, and `mql-esito-ignorato` low for changes to orders and positions.
- **Line numbers**: a character such as `\x0b` or U+2028 in a file no longer shifts excerpts, `tcv: ignore` comments and fixes, and a fix no longer turns it into a line break.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC (1514 passing).

## [1.1.3] - 2026-12-26

### In short

TCV works the same from every place on this PC: a single data folder, seen by the Claude app as well as by the Start menu and the terminal, and tools that are installed and updated only when they are needed, saying how big they are.

- **Data folder**: on Windows it is now `%USERPROFILE%\.the-code-verifier`. Before it was in AppData, which for programs started by the Claude app is a private copy: from outside, TCV saw neither projects nor tools, and uninstalling the app would have made everything disappear. At the first start TCV moves the data of the old folders there (only once, leaving `SPOSTATA.txt`); `strumenti.json` and `progetti.json` save relative paths, so the folder can be moved with `TCV_HOME` without losing anything. `tcv dottore` says where the data is and whether something was left in an old folder. The window follows the new rule too.
- **Installing TCV**: the README explains the venv in the repository folder with `pip install -e` (the one `tcv.cmd` and the window look for first, and which stays up to date after `git pull`); AGENTS.md travels in the package. `tcv dottore` and `tcv verifica` warn when the Claude Code skill is from another version, with the command `tcv claude installa`.
- **`tcv setup`**: it proposes only the tools needed by the followed projects (or by the given folder), with the MB of each and the total, and a single question; `--all` for all of them, `--progetti`, `--only` as before. `progetti.list`, `progetti.verifica` and the dashboard say which tools the projects are missing (today lychee, SwiftLint, opengrep) and the command.
- **Updates**: `tcv dottore` and `tcv setup --aggiorna` also check the tools installed with pip and npm (checkov, eslint, tsc, jscpd, pyright, flow-js and those in TCV's environment), at most once a day and without errors when there is no network. Tools downloaded before TCV kept the checksum are recorded without downloading them again (they were 470 MB). The versions in the report are the number (`1.9.4`, not `bandit.EXE 1.9.4`).
- **Tools**: official SwiftLint for Windows, downloaded with its checksum verified; the installation tips begin with `tcv setup --only <nome>` when TCV can install the tool by itself; the ESLint configuration for TypeScript is written in the scan's folder and no longer in the shared tools folder.
- **PowerShell 5.1**: a quoted path ending with `\` (the one from Tab completion) no longer swallows the options that follow; accented letters no longer come out garbled when the output is captured in a variable or a file (for `--json` use `[Console]::OutputEncoding = [Text.Encoding]::UTF8`, written in the README).
- **Language**: with `--data` or `--project` the language in the `.tcv.toml` of the given project counts, not only that of the current folder.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC (1470 passing).

## [1.1.2] - 2026-12-26

### In short

Security and lost findings: a checked project can no longer make TCV run code or silence it, and when TCV cannot read something it says so instead of giving 100/100.

- **The project's programs never run**: command line, `tcv.cmd`, window and VS Code extension no longer look for programs in the current folder (a `git.bat` or a `python.bat` in the project used to start); `tcv.cmd` and `tcv.sh` use TCV's `.venv` first and say so when Python is missing. With `--untrusted`: no ESLint and tsc from `node_modules`, checkov without the project's `yaml.py` and `.checkov.yaml`, pip-audit without building packages (only `nome==versione` lines), PSScriptAnalyzer with TCV's settings. Every git started by TCV ignores the project's `core.fsmonitor` and hooks; hooks run only for `tcv fix --pr` on a trusted project.
- **Configurations that silenced the tools**: with `--untrusted` gitleaks, trivy (on images too), osv-scanner, bandit, semgrep/opengrep, hadolint, shellcheck, zizmor, vulture, flawfinder and ESLint ignore the project's allowlists, ignore files and suppression comments. A `tcv: ignore` comment is valid only if neither the comment nor the flagged line was added or changed compared with the target branch.
- **Secrets**: lines with a secret, found by any tool, are covered in every code excerpt (reports, explanations, prompts, AI review and fixes); Hugging Face, Azure, Shopify, Twilio, JWT, Bearer, Doppler and Linear are recognized too.
- **Commit hook**: new `tcv hook run`, used by `tcv hook install` and by the pre-commit framework. It also checks the secrets of staged files (before, they got through), it starts even when installed from `tcv.cmd` (before, it blocked every commit with «No module named tcv») and when it blocks it lists file, line, severity and rule.
- **Reports and prompts**: `report.md` and `report-pr.md` escape HTML and Markdown taken from the project; `prompt.build` marks off the project's text and tells Claude that it is data, not instructions.
- **Incomplete coverage stated, no longer silent**: the report's gaps now include files with the syntax of a newer Python, paths over 260 characters, junctions and symbolic links (no longer followed, neither in the scan nor in the copies), files opened exclusively by another program (left out without making the whole tool fail), tools asked for and not run (images without Docker: `tcv tools` says MISSING), files and lines too large for the secrets tool.
- **Tools**: Opengrep really used when it is there (pip's semgrep always won); the cache no longer passes the findings of a partial scan to the full one; `requirements.txt` in UTF-16 (PowerShell 5.1's `pip freeze >`) read as in UTF-8; mypy no longer fails with two `main.py` files in different folders; actionlint also works outside a git repository.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC (1441 passing).

## [1.1.1] - 2026-12-25

### In short

The window redone to be simple: three sections (Check, Problems, Prompt), words that even people who do not program understand, and a guided prompt builder made of buttons. Everything else is still there, behind the «Expert view» switch.

- **Check**: you choose the project (or «Add a folder…») and press CHECK. The card says how it went in one sentence, with four numbers (Security, Bugs, Old libraries, Hard code), the three worst problems (the same problem in several places counts once, with «+ N more») and the buttons FIX THEM WITH CLAUDE, OPEN THE PDF REPORT, SEE ALL and AUTOMATIC FIXES.
- **Problems**: filters All, Serious, Security, Bugs, Libraries, Hard code; every problem with its simple title, the explanation and three buttons: EXPLAIN IT, FIX IT, IS IT A FALSE ALARM?, which open the Prompt already prepared.
- **Guided prompt**: 15 requests in four groups (Understand, Check, Fix, Improve), not only fixes; with buttons you choose on what, how many problems, how (ask first, go ahead, list only) and what to do at the end, and the message is rewritten at every click. COPY, then paste it into Claude Code.
- **Expert view**: a switch in the Settings (off at first, saved in the preferences): columns, filters, verdicts, «what to do now», the table of all projects and the check choices. When it is off nothing is lost.
- **Commands**: new `summary.read` (the summary of the card: sentence, four numbers, the three worst, reports); `risultati.list` with `counted` and `bucket`; `prompt.list` and `prompt.build` with groups and fields (`scope`, `count`, `mode`, `after`, `notes`; `max_findings` and `severity` are still valid); `preferences.change expert=true|false`.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC (1323 passing).

## [1.1.0] - 2026-12-25

### In short

TCV also speaks English, prepares the prompts to give to Claude Code and after every check writes the full report as PDF and as text; the window becomes simpler to use, with «what to do now», the explanation of every finding and the choice of language.

- **English**: command line, help, reports (HTML, MD, SARIF, PDF, TXT), dashboard, window, 719 rule pages, tool descriptions and `README.en.md`. The language is chosen with `--lang it|en`, `TCV_LANG`, `[generale] lingua` in `.tcv.toml`, the person's preference (`preferences.change language=auto|it|en`, also from the window's Settings) or, with «automatic», from the Windows language. Command names, options, JSON keys and rule ids do not change; in Italian the output is identical to before.
- **Finding messages in two languages**: the 687 messages of TCV's checks, the steps of the data path and the notes are saved in Italian and in English, so a report already written can be read in the other language without scanning again. Fingerprints, verdicts and cache do not change; the messages of external tools stay as those tools write them.
- **Prompts for Claude Code** (`prompt.list`, `prompt.build`): 10 activities (fix the serious problems or just one, review the findings, explain one, update the dependencies, reduce complexity, check before a release, CI and hooks, report for another chat, free question). Every prompt has paths, reports, exact tcv commands, the findings in brief and when the work is finished; of secrets only file, line and rule.
- **PDF and TXT reports**: every scan also writes `report.pdf` and `report.txt` with everything (scores, what to do first, tools, every finding with its data path, verdict and how to fix it); `progetti.verifica` writes the summary of all projects. TCV writes the PDF by itself, without libraries: 3000 findings in half a second. `report.read` says where they are, `report.write` rewrites them (for example in another language).
- **Window**: Prompt screen with the COPY button; «WHAT TO DO NOW» in the dashboard; at the end of a check the buttons to open PDF, TXT and folder; in the Findings the explanation in plain words and PROMPT FOR CLAUDE; reports menu; language in the Settings, which changes at once.
- **Data path in JavaScript**: the fields of a destructured parameter are followed one by one and doubled quotes (`'` -> `''`) count as protection for SQL and PowerShell: the false alarms on ATLAS-max, ATLAS-mem and ATLAS-video are gone. `@babel/parser` is now on the PC and the tests use the real parser.
- **Live tests and APIs**: `tcv api --solo-lettura` sends only GET requests (tried on a copy of project A: 7 server errors (500) found and reported); the local model really tried for verdicts and fixes, with a fix accepted even when the model gets the indentation of the lines wrong.
- **Clean-up**: 109 functions from round 13 brought back to complexity 15 or less, with 172 new tests and identical findings on the real projects; an Opengrep fix at the start of the file is no longer skipped; an OSV advisory with a strange `database_specific` does not stop the reading.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC (1306 passing).

## [0.9.9] - 2026-12-24

### In short

New checks, which work without a network too and speak Italian: AI agent files, hidden characters, Docker Compose, workflows, logs, and many more checks for Electron, encryption and web servers. It closes the round of four releases that started with 0.9.6.

- **AI agents** (tool `agenti`): Claude Code settings that skip confirmations or approve everything, changed API address, hooks and MCP servers that download and run code or start without a pinned version, secrets in the `env` entries, hidden instructions in the files for the AI, interpreter inside the project in the VS Code settings.
- **Text** (tool `testo`): in every text file, characters that reverse text direction (Trojan Source), invisible characters, tag characters and variation selectors (text hidden for the AI), leftover git conflicts.
- **Electron**: unrestricted navigation and new windows, no permission handler, missing CSP, webviews with `allowpopups`, custom protocols that read files, `executeJavaScript`/`insertCSS` with variables, security warnings turned off, dangerous Chromium options, fuses (RunAsNode, NODE_OPTIONS, asar integrity). 22 findings on the 8 Electron apps, all correct.
- **Encryption**: certificates not checked in Node, Rust and PowerShell, old TLS protocols, signatures and tokens compared with `==` (rule `confronto-non-costante`, with the fix from 0.9.8), outdated ciphers, short RSA keys, short GCM tags.
- **Web servers**: decimal numbers from the request that accept `nan` and `inf` (`numero-nan`: 8 on project A, all correct), passwords and hashes returned in responses (FastAPI, Django REST Framework).
- **Data path**: HTML pages with external data in `flow` (Python); messages from other Discord users as external data in Vencord plugins and prototype pollution in `flow-js`; arguments of Tauri commands reaching programs and files.
- **Infrastructure**: tools `compose` (privileged containers, Docker socket, host network, database ports open on all interfaces, plain-text passwords) and `workflow` (`curl ... | bash`, `iwr ... | iex`, secrets in the `env` of the whole workflow).
- **Logs** (tool `log`): passwords, tokens, keys and card numbers written to the logs.
- **ESLint**: `eslint-plugin-no-unsanitized` installed by `tcv setup` and used in TCV's rules.
- **Fixes and false alarms**: the date of the KEV catalog, which comes from the network, is read again as a real date (TCV gave 4 false alarms on itself); the `import math` added by the fixes goes next to the other imports of the standard library.
- **Not done**: the typescript-eslint rules on promises (625 findings, almost all noise, and 4-20 more seconds per app); CRLF in headers (Node already refuses it by itself); YARA-X.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC (987 passing).

## [0.9.8] - 2026-12-24

### In short

Automatic fixes: `tcv fix` also uses the tools' own fixes, corrects security defects in Python and JavaScript code, and the AI fixes are more reliable, even with a model on the computer.

- **The tools' fixes**: ruff, zizmor, ESLint, shellcheck, PSScriptAnalyzer, Opengrep and clippy fix in a temporary copy; TCV keeps only what makes the problem disappear without creating others. Only those the tool calls safe are safe; the others are proposals that `tcv fix` shows separately and that are applied one by one by id (`sicura=false`, `data.da_scegliere`). clippy and Opengrep only when asked for by name, clippy never with `--untrusted`. On project A: 17 safe fixes from ruff and 2 from clippy (a third did not compile and was removed by itself).
- **Security in the code**: constant-time comparison for signatures and tokens, tar with `filter="data"`, `secrets` in place of `random` for secrets, `mktemp`, jinja2 with autoescape, cookies with `secure`/`httponly`/`samesite`, jwt with the signature verified, `send_file` with a built path, SQL with parameters, `float()` that refuses nan and inf; only where a TCV rule flags the case, almost all as proposals.
- **Defects**: forgotten `breakpoint()` calls, mutable lists in dataclasses, locks created at every use, comparisons with NaN.
- **AI fixes**: up to 3 attempts with the reason for the rejection sent back to the model; those that delete code or import packages the project does not have are rejected; tests compared one by one (the ones that passed before must pass); JS/TS verified again with ESLint and tsc; a false positive is valid only when the model is certain.
- **Local model**: `[ai] fornitore = "locale"` for verdicts and fixes written by a model on the computer (llama-server, compatible with the OpenAI API): no code leaves the PC and zero cost; only addresses on this PC, never for an untrusted project. Not tried live (the server was off): tried with a fake server.
- **Not done**: Python files with a BOM are skipped by the code fixes (5 on project A); Opengrep is not installed on this PC, tried with a fake output.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC (949 passing).

## [0.9.7] - 2026-12-24

### In short

Managing findings and the security of TCV itself: age and deadlines of problems, untrusted pull requests that cannot hide their own problems, secrets in the history rated by how exposed they are, live API testing.

- **Tool environment**: the programs started by TCV (the project's tests, `build.rs`, ESLint configurations, plugins) no longer receive the variables whose name or value looks like a secret; each one receives by name only its own (`GH_TOKEN` for gh and git, `TRIVY_*` for trivy); for the tests there is `[ambiente] passa`, never with `--untrusted`.
- **Cleaned reports**: secrets are covered in excerpts, messages, notes and steps of the data path, in every format (before, only in findings of the secret type); `--senza-percorsi` removes absolute paths from the reports to give to others.
- **Age and deadlines (SLA)**: every finding has the day it first appeared; `[sla]` (7/30/90/180 days by severity) with "due on" or "out of SLA for N days" in reports and dashboard, `fail_on_sla` in the gate, a Telegram warning the day before, average fix time in the weekly report.
- **Returning problems**: a fixed problem that reappears is "returned", with the same priority as the new ones and its own section.
- **Upcoming deadlines**: suppressions, `tcv: ignore` comments and verdicts that expire within 10 days in `status`, reports and dashboard; `verdetti.aggiungi scade=`.
- **Configuration**: `[severita]` to change the severity of a rule; `extends` to start from a shared configuration.
- **Untrusted pull requests**: with `--untrusted` the repository's `.tcv.toml`, comments and verdicts are valid only as they are in the target branch (`--config-base`), `nosec`/`noqa`/`nosemgrep` are ignored, `--require` makes the check fail if a required tool does not run (in the GitHub action too).
- **Secrets in Git history**: for every secret, which branches it is in, whether it is already on the remote, whether it is still in the code, the dates; severity and advice follow from that ("rewrite the history before pushing" or "revoke the key"). A defect is fixed too: a secret found in an old commit but still in the file takes its current line, so the `tcv: ignore` comment next to it is valid even if the file has changed above it.
- **SARIF**: every rule carries its page in Markdown and `helpUri`; `security-severity` only for security rules.
- **API testing**: `tcv api` / `scansioni.api` with Schemathesis on an API that is already running, from its OpenAPI schema (server errors (500), responses that do not follow the schema, routes without authentication); only on request, never with `--untrusted`.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC (857 passing).

## [0.9.6] - 2026-12-24

### In short

Dependencies and supply chain: TCV says which vulnerabilities are really being attacked, which packages are malicious, suspicious or poorly maintained and which lockfiles have been tampered with.

- **Malicious packages**: OSV's MAL- advisories (and CWE-506) are critical, under supply chain, with no discount even if the package is only needed for development; the message says to remove it and change the keys. Before, they came out as medium.
- **osv-scanner 2.x**: it reads `experimental_analysis` (2.x had renamed the field, and the "function never called" reduction no longer took effect), uses `--all-vulns` and `--output-file`, handles `unimportant`.
- **Priority**: EPSS from FIRST and the CISA KEV catalog with `[dependencies] online` (24-hour cache, off with `--untrusted`); defects of the hang or slowdown kind found only in development dependencies drop to info (project B: 11 out of 25; THE-CORD: 8 out of 9); reachability estimate for Rust and Go from the affected functions in the OSV records; `[contesto] esposto = "locale"` lowers the advisories that can only be attacked over the network.
- **Package health**: from deps.dev quarantine and archiving on PyPI, low Scorecard ("poorly maintained": 6 on the real projects), names similar to much more widely used packages; command `dipendenze.controlla` before installing.
- **Supply chain**: lockfiles with packages taken from outside the registry or without integrity hashes, `--extra-index-url`; rule `dipendenze-senza-attesa` (npm, pnpm, uv, bun, Dependabot) with an automatic fix that sets 7 days and does not block fixed versions that have just come out; the `dependabot.yml` written by TCV has the `cooldown`.
- **Report**: one update per package ("tar 7.5.24: 22 advisories, updating to 8.0.2 closes them all"), also with `risultati.list raggruppa=true`; exceptions from `osv-scanner.toml` and `fino_alla_correzione` in the suppressions; OpenVEX export (`--format vex`) to pass to `trivy --vex`.
- **Not done**: the check on the health of the GitHub repository (SECURITY.md, automatic updates, tests in CI) would give 3-4 warnings on every project: left out.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC (783 passing).

## [0.9.5] - 2026-12-24

### In short

The license changes: THE CODE VERIFIER stays free of charge for everyone, but it can no longer be taken, modified and republished as one's own.

- **License**: from MIT to PolyForm Strict 1.0.0 with an additional permission. You can use it for free for yourself, for study, in a nonprofit organization and also in a company to check your own code. You cannot modify it (except to propose the change to the official repository), distribute it, sell it, offer it as a service, or use the names "THE CODE VERIFIER" and "TCV" for other programs. Summary in Italian at the top of `LICENSE` and in the License section of the README.
- **Packages**: `pyproject.toml`, `finestra/Cargo.toml` and `vscode/package.json` point to the `LICENSE` file instead of MIT; `vscode/LICENSE` is the same license.
- **Before**: versions up to 0.9.4 stay under MIT for those who already have them.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC (743 passing).

## [0.9.4] - 2026-12-24

### In short

The redirect check in `flow` for Python becomes the right one: `startswith("/")` alone is no longer enough, because `//altro-sito` also begins with `/`.

- **Open redirects**: a redirect with external data counts as checked only if the path begins with `/` and also not with `//` (in the same `if` with `or`/`and`, in two `if` statements in a row, or with `abort()`), or if the prefix fixes the page (`startswith("/ordini/")`, `startswith("https://sito.it/")`). `url_for`, `reverse` and functions like `url_has_allowed_host_and_scheme` are still valid checks. Refusing only `//` is not enough either.
- **On the real projects**: no finding changes (no followed project uses redirects with external data).
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC (743 passing).

## [0.9.3] - 2026-12-24

### In short

End of the 103-point plan: TCV's code is simpler (point 99) and better tested (point 100), every finding has its own page, and three defects that slowed TCV down or stopped it are fixed.

- **Simpler code** (99): the 35 most complex functions of web, binaries, fixes, Tauri, encryption, dependencies, OSV, certificate, MQL, Supabase, logic, zizmor and discord are split into smaller parts with tables of rules; none is above 15 any more (the worst was at 77). The findings do not change: compared on 12 real projects and on about 31,000 cases, with 33 new tests that pin down every branch.
- **Tests** (100): downloading the tools, reading library, tsc, and the defects below; 742 tests in all.
- **Rule pages**: 648 (they were 410): all the new built-in rules (server-aperti, tauri, discord, web, crittografia, archivi, todo, copertura, mutazioni, fuzz, flow-js, the new ones of binari, supabase and flow), ruff and clippy complete for the rules TCV keeps, pyright, kube-linter, squawk, lychee and trufflehog with the common rules, a generic page for plugins. On the real reports the findings without a page go from 28 out of 2013 to 0. A test makes the suite fail if a new rule is born without a page.
- **Defects fixed**:
  - reading JavaScript constants: a regular expression backtracked exponentially on files with many slashes (`@babel/parser` never finished, now 0.01 seconds);
  - secrets: long lines had a quadratic cost (0.086 seconds per line, now 0.0001);
  - online dependencies: a PyPI or npm date without a time zone stopped the analysis with an error.
- **Fewer false alarms**: `flow` understands that `abort()` in Flask, Werkzeug and Quart closes the branch (`if not ok: abort(400)`); `web` recognizes access checks written in Italian (`utente_corrente`, `verifica`, `richiedi_accesso`...); the Opengrep rule on actions with a movable tag counts as `unpinned-action` for suppressions.
- **Good to know**: in `flow` for Python a `startswith("/")` alone still counts as a redirect check, but it lets `//sito-esterno` through: the right check (also not `//`) is the one in the pages; making it mandatory is the next step.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC (742 passing).

## [0.9.2] - 2026-12-24

### In short

Group 10 of the plan: reports, dashboard and automation. The dashboard becomes an interactive page with charts and project families, every finding has its explanation and its page, two versions can be compared, and TCV can do the nightly round by itself with reports and notifications.

- **Dashboard** (68, 86): filters, search, sorting, a chart of the trend of all projects and of each one, «what changed since yesterday» (from the second day of saved states); a single file, with no libraries from the internet.
- **Reports** (69): highlighted code and a data path to follow step by step, even without JavaScript; every rule links to its page. Project A's report goes from 5.0 to 5.9 MB.
- **Explanations** (70, 71): `tcv spiega <id>` / `risultati.spiega` without AI; 410 rule pages (648 since 0.9.3; TCV, bandit, ruff, opengrep, zizmor, gitleaks, osv...) with `tcv regola` and `regole.list` / `regole.read`; on the followed projects 99% of the findings have their page.
- **Comparison** (73): `tcv confronta v1 v2` / `scansioni.confronta` checks two tags or commits in temporary copies, without touching the folder (even with unsaved changes).
- **Watch** (74): `tcv scan --watch` checks the files just saved again with the fast tools.
- **Families** (85): ATLAS*, THE-CORD*... worked out from the name or set with `progetti.cambia`, with the overall score and the weakest project (`progetti.famiglie`).
- **Night** (87): `tcv progetti notte` restarts from where it had stopped (within 36 hours); `tcv progetti pianifica` creates the Windows task (`--prova` to see the command). The task has not been created on this PC.
- **Notifications and reports** (88-90): Telegram for new severe problems, only if configured (token never in the output; no real message sent); weekly report; a report for the chat of every project with news (`progetti.rapporti`).
- **Verdicts**: the verification of projects whose reports are outside their folder applies the verdicts saved next to the reports in the nightly round too.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC (685 passing).

## [0.9.1] - 2026-12-24

### In short

Group 7 of the plan, second part: the data path comes to JavaScript/TypeScript and recognizes the Python frameworks that keep data safe. Also the first tests of point 100 on the least covered parts of TCV.

- **JS/TS data path** (3): new tool `flow-js`: it follows data from Express, Koa, Fastify, Next.js, from the Electron window (IPC and preload), from the page, from the network and from the command line, across functions, callbacks, classes and files (`require`, `import`, `tsconfig.json` aliases), to shell, eval, SQL (Prisma `*Unsafe` included), paths, redirects, contacted addresses, HTML and external programs. The @babel/parser reader (pinned version, without scripts) is installed with `tcv setup --only flow-js`; without Node the tool is skipped with the reason.
- **Safe frameworks** (8): `flow` recognizes Django's ORM and `raw()`/`extra()` with the parameters passed separately, SQLAlchemy's `select()` and `text()` with `:nome`/`bindparams`, Pydantic's typed and validated fields, and FastAPI's `Query()`/`Body()` as request data. `text()`, `raw()` and `RawSQL` composed with the data, `EmailStr` and `model_construct()` are still reported.
- **Bundled rules** (8): the SQL rule for opengrep no longer reports SQLAlchemy's `select()` and `bindparams()` (2 fewer false positives) and reports `text()`, `literal_column()` and `Model.objects.raw()` composed with the data (5 out of 5).
- **On real projects**: THE-CORD 7 findings in 4 seconds, all correct (6 have a single cause in `rivela/native.ts`: the folder chosen by the page is not restricted); project B (Windows) none, and on a copy with 4 dangerous IPC handlers added it finds them all; project A from 7 to 11 paths in Python (the 4 new ones are `Body(...)` parameters previously mistaken for `Depends`).
- **TCV's own tests** (100, first part): tool download from 68 to 89% of lines covered, reading library from 65 to 95%, tsc from 59 to 83%; TCV's overall coverage measured at 87%.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC (645 passing).

## [0.8.9] - 2026-12-24

### In short

Group 11 of the plan: the AI part costs less and tries its fixes before proposing them, you can ask questions about the findings, data paths can be read in words, tools can be added without touching the code, and there is an extension for VS Code.

- **Review with Claude** (92): model `claude-opus-5-6` (with zero data retention `claude-opus-5-5`); by default only critical, high and medium; instructions and code in the cache; `--batch` uses the Batch API at half price, with the verdicts collected when it is run again; the estimate gives the cost right away and with the Batch API. **Change**: with `--dry-run` the AI commands no longer call the API. On project A the estimate goes from 1955 to 21 findings (about $0.73, $0.37 with the Batch API).
- **Triage** (95): `verdetti.triage` and `tcv.autoreview.triage()` judge only the new findings, with the Batch API.
- **Questions** (94): `tcv chiedi "..."` / `risultati.chiedi`: Claude searches the data with local functions (search, count, read, summary, read-only SQL) and does not receive the whole report; the code of secrets never leaves.
- **Claude's fixes, tried first** (63, 93): `tcv fix --ai` and `correzioni.proponi_ai` / `list_ai` / `applica_ai`: every fix is tried in a temporary copy of the project (the problem must disappear, no new one, a `tcv: ignore` does not count, tests only on request and never with `--untrusted`); it is applied after confirmation and only if the file has not changed.
- **Data paths** (96): every finding with a data path has as its first note the sentence that tells it («The input comes from standard input in engine/cli.py at line 409, ... and ends up in code that is executed at line 583»), without AI; on project A 7 out of 7.
- **Plugins** (103): an external tool is added with a TOML file (SARIF or simple JSON) in the plugins folder or with `[[plugin]]` in `.tcv.toml` (trusted projects only); guide in `PLUGIN.md`, example in `esempi/plugin/`.
- **VS Code** (75): extension in `vscode/` that shows the findings of `tcv scan` in the editor (tried with a fake `vscode` module: VS Code is not on this PC).
- **Not tried live**: Batch API, cache, questions and AI fixes (no API key on this PC: only fake clients).
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC (608 passing).

## [0.8.8] - 2026-12-24

### In short

Group 12 of the plan: TCV has a real window, in Rust and Slint, which does exactly what the terminal does.

- **Window** (67): dashboard of the followed projects (the riskiest at the top with its three problems), verification of one or all of them with the progress and «stop after this one», findings with filters, surrounding code, data path and verdicts, fixes shown line by line and applied after a confirmation, settings, Git hooks and followed projects. Every button is a command of the registry (`tcv exec ... --json`), the window writes no files by itself and reloads when the state files change from the terminal. Colors all taken from one theme, checked by a test.
- **Commands** (67): `tcv finestra` (if it has not been built it prints the `cargo build` command) and `tcv finestra --menu-start`; `progetti.read` gives `dati`; `progetti.verifica` applies the verdicts saved next to the reports of the projects that keep them outside their folder (before, they were lost); «use the window» among the non-commands.
- **Numbers**: 19 MB executable, about 33 MB of memory, dashboard of the 12 projects in about 2 seconds, project A's 3145 findings in about 3.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC (573 passing, 9 for the window in Rust).

## [0.8.7] - 2026-12-24

### In short

Group 9 of the plan: probable defects and quality. Checks that find real defects and not style: pyright on request next to mypy without counting twice, more ruff rules, Rust crashes, complex functions without tests, mutation testing on request, SQL migrations that lock the database, broken links and forgotten TODOs.

- **Types** (42): new tool `pyright` (separate npm), if the project configures it or it is asked for; without a configuration it drops one level; with mypy the same error stays one and weighs once. It is not faster than mypy: that is why it is off by default.
- **Python** (43): 45 ruff defect rules picked on real projects (`__eq__` without `__hash__`, identical branches, `open()` without encoding...), explained in Italian. On project A, THE ATLAS, THE STUDIO and TCV: 4 new findings, all correct.
- **Rust** (44): clippy reports `unwrap`, `expect`, `panic!`, `todo!` outside tests, without the harmless cases (`build.rs`, `.lock().unwrap()`, constants) and without the code generated by Slint.
- **Tests** (46, 47): new built-in tool `copertura` (complex functions never run by the tests, from `coverage.xml`/`lcov.info`, or never mentioned); `mutazioni` with mutmut or Stryker, only on request and never with `--untrusted` (not tried live: no project has them installed).
- **SQL** (49): `squawk` from the catalog with its digest: PostgreSQL migrations that lock tables.
- **Documentation** (51, 52): `lychee` from the catalog with its digest, broken links and anchors without the network (3 real ones in THE STUDIO, 1 in THE ATLAS); new built-in tool `todo`, TODOs and FIXMEs older than 180 days according to git blame.
- **Settings**: `pyright`, `mutazioni`, `link_online`, `todo_giorni` in the command registry.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC (559 passing).

## [0.8.6] - 2026-12-24

### In short

Group 8 of the plan: new security checks. Four built-in tools for source code (Tauri, Discord plugins, web, cryptography), routes without a check, a more precise Supabase check; and analysis beyond the sources: archives and mobile apps opened in memory, macOS programs, Kubernetes, and on request verified secrets, Docker images, live tests of sites and functions.

- **Tauri** (19): new tool `tauri`: overly broad permissions in Tauri 1 and 2 (allowlist with all, home folder files, shell with free arguments, http to any site), remote pages that call the app's commands, missing CSP, withGlobalTauri, devtools in the shipped version.
- **Discord plugins** (21): new tool `discord` for Vencord, Equicord, BetterDiscord and Replugged: token sent outside Discord, searching for the token in the client's files, data-collection services, code downloaded and executed. A normal fetch does not count.
- **Web** (23): new tool `web` and Opengrep rules `web-sicurezza.yml`: open CORS with credentials, insecure cookies and sessions, JWT without verification or with none, JWT keys in the code, open redirects (in Python `flow` follows them, CWE-601).
- **Cryptography** (24): new tool `crittografia`: fixed keys and IVs, ECB, passwords with fast hashes or without salt, random and Math.random for tokens and secrets.
- **Routes without a check** (25): a route that changes data without the check the same app uses elsewhere; an app that never checks who is calling gets a single informational note.
- **Supabase** (29): policies that are always true also with ALTER POLICY, write policies that only look at login, service_role key in browser code (SB-KEY-004) and in the Next and Vite bundle (SB-KEY-005).
- **Verified secrets** (17): new tool `trufflehog`, only with `--verifica-segreti` or `[trufflehog] enabled = true`, never with `--untrusted`: a secret that still works is critical, «must be revoked now», and the value never enters the report.
- **Docker images** (30): new tool `trivy-immagini` (`--immagini` or `[trivy] immagini`); without Docker it says so and the scan goes on.
- **Kubernetes** (31): new tool `kube-linter`, downloaded with its digest; it runs only with Kubernetes manifests or Helm charts.
- **Archives** (32): new built-in tool `archivi`: zip, jar, war and tar.gz read in memory with limits; zip slip, programs and secrets inside, sensitive files.
- **macOS** (33): `binari` reads Mach-O files (32/64-bit and universal: signature, PIE, executable stack, libraries from writable folders) and recognizes extensionless files by their first bytes.
- **Mobile apps** (37): in the `.apk` the Android manifest (debug apps, backup, plain-text traffic, exported components), in the `.ipa` the `Info.plist` (App Transport Security) and the programs inside.
- **Live tests** (38, 39): `tcv dast` / `scansioni.dast` (ZAP baseline with Docker) and `tcv fuzz` / `scansioni.fuzz` (atheris, never with `--untrusted`, not on Windows).
- **On real projects**: 1 new and correct finding (THE-CORD-LITE's `null` CSP), no false alarms; project A's Mach-O for macOS can now be read (signed, PIE). Not tried live on this PC: verified trufflehog (it would send the secrets to the services), `trivy image` and ZAP (Docker is missing), atheris (it does not run on Windows), real APKs and IPAs (none on the PC).
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC (519 passing).

## [0.8.5] - 2026-12-24

### In short

Group 7 of the plan, first part: precision. Every finding now has a confidence, weighs according to where it is (network server, development script, examples, dead code), and a false positive judged once applies to all projects. The data flow between files for JavaScript and the frameworks (points 3 and 8) come with a later version.

- **Verdicts** (4, 5): a confirmed false positive teaches the pattern (tool, rule, line of code): the same code in the other files and in the other projects becomes «probable false positive», one level lower with the note of the verdict. New command `verdetti.condivisi`.
- **Expiry dates** (6): suppressions with `scade = "2027-03-31"` or a version of the project in `.tcv.toml`, and `(fino al 2027-03-31)` / `(fino alla 2.0)` in `tcv: ignore` comments: afterwards, the warning comes back.
- **Dead code** (7): a defect inside a function nobody calls (vulture, without decorators, name absent from the other files) is shown but does not count.
- **Examples** (9): `examples`, `samples`, `fixtures`, `testdata`, `docs`, `demo`, `benchmarks` and `*.stories.*` files count like tests.
- **Confidence** (10): high, medium or low for every finding, from agreeing tools, data path, reviews, noisy rules; it decides the order of the report.
- **Exposure** (11): a security defect weighs 1.5 times in a file that answers on the network, half in a development script.
- **Open servers** (26): new built-in tool `server-aperti`: who listens on the whole network, medium without a token, low with an access check or in a container. Project A and project B (Windows) have the token: low.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC.

## [0.8.4] - 2026-12-24

### In short

Group 6 of the plan: workflows, CI and automatic fixes. `tcv fix` fixes by itself the injections in workflows, the missing permissions and five common Python defects, and can open a pull request with the fixes; the CI can run on your PC or through a reusable workflow, and in pull requests it lists only the new problems.

- **Workflows** (54, 55): `--only template-injection` moves `${{ github.event... }}` from the `run:` steps to `env:` variables (bash and PowerShell); `--only permessi-workflow` writes the permissions needed by what the workflow does. On THE-CORD: one workflow without permissions.
- **Python** (56-59): `timeout=30` on `requests` calls, `yaml.safe_load`, `shell=True` with a fixed command becomes a list of arguments, `usedforsecurity=False` on hashes used for caches and names. Every fixed file must still parse. On the followed projects there is nothing to fix today.
- **Secrets in git** (60): `--only file-sensibili`, only on request: `.gitignore` and `git rm --cached` for `.env`, private keys, keystores.
- **Pull requests** (64): `tcv fix --pr` puts the fixes in a new branch with commit, push and pull request, then goes back to the previous branch.
- **CI** (79, 80): `tcv ci installa --runner self-hosted` to run the job on a PC registered as a runner (no GitHub minutes); `--riutilizzabile` writes a short `tcv.yml` that calls TCV's reusable workflow.
- **Pull requests** (81): the comment lists only the new problems (the action also analyzes the base on the same files); new `tcv scan --files` and `pr` format (`report-pr.md`).
- **Linux** (82): `scripts\collaudo-linux.cmd` runs the tests in WSL or Docker; on this PC they are not there today, WSL has to be installed.
- **Fixed**: a `tcv: ignore[...]` suppression also applies to the same zizmor rule (`unpinned-uses`, `excessive-permissions`).
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC.

## [0.8.3] - 2026-12-24

### In short

Group 5 of the plan: dependencies. Dependency advisories weigh for what they are: one per package, less if the package only serves to build the program or is never imported. Also the checks on packages just published, deprecated or with a changed publisher, the built-in check of Rust projects, Dependabot with one command and the pinned version in workflow installations.

- **Score** (1): several advisories on the same package at the same version count as the most severe one plus a tenth of the others (double at most): a single update closes them all.
- **Dev dependencies** (2, 14): advisories drop one level if the package only serves to build or test (read from pnpm-lock and package-lock; not Electron, it ships with the app), if a direct dependency is never imported, and if osv-scanner says the vulnerable function is never called.
- **Packages** (15, 16): versions published less than 7 days ago, deprecated packages (from deps.dev, without turning on anything else), publisher changed between the last two versions, packages with installation scripts; the detail says how many have a signed provenance.
- **Rust** (20): new built-in tool `rust`: crates taken from git instead of crates.io, crates in several versions, `unsafe` blocks counted per file.
- **Fixes** (61): for a major version jump TCV asks the npm registry which version of the direct dependency already uses the fixed one («wait-on 9.0.0 uses axios ^1.12.1»), or says that it must be replaced.
- **Dependabot** (65): `tcv ci dependabot` (and `ci.dependabot`) writes `.github/dependabot.yml` for the project's ecosystems.
- **Workflows** (66): `tcv fix --only installazione-senza-versione` pins today's version in the `npm install -g` and `pip install` of workflows.
- **Fixed**: `tcv dottore --rete` stopped with an error at the check of the TCV version; the files of the fixes are written only inside the project; `usedforsecurity=False` on a line after the call is now recognized; type and style warnings in TCV's code.
- **Today's scores** (full recheck): project B (Windows) from 3 to 27, THE-CORD from 17 to 23; THE-CORD-LITE drops from 91 to 82 and project A from 18 to 17 because of RUSTSEC advisories published in the meantime and MPL licenses now known.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC.

## [0.8.2] - 2026-12-24

### In short

Group 4 of the plan: trading, licenses, SBOM and certificate. More checks on Expert Advisors and the new checks on Python bots, the automatic fix of MQL orders whose outcome is not checked, the licenses of all dependencies from deps.dev, the SBOM at every verification and a verification certificate to give to whoever receives the program.

- **MQL** (27): for every EA, check of margin, of the minimum stop level and of trading allowed; slippage over 100 points; orders in a `while` with no exit. On project A: 12 EAs without a margin check.
- **Python bots** (28): new built-in tool `trading`: orders whose outcome is not checked, `order_send` without `retcode`, broker credentials in the code.
- **Fixes** (62): `tcv fix --only mql-esito-ignorato` adds `if(!...) Print(...)` with the broker's error code to orders on a single line.
- **Licenses** (12): the licenses of packages that are not installed come from deps.dev (one request for all, 30-day cache); pnpm lockfiles can now be read. On THE-CORD 278 licenses out of 278.
- **SBOM** (13): `tcv verifica` and the dashboard write `sbom.cdx.json` at every verification.
- **Certificate** (72): new `tcv attestato` (and `risultati.attestato`): a page to print with scores, open problems, tools, SHA-256 digests of report and SBOM.
- **Fixed**: pdh.dll and other system DLLs are no longer reported as loaded by name.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC.

## [0.8.1] - 2026-12-24

### In short

Group 3 of the plan: project B for Windows and local projects. TCV checks Electron apps, PowerShell scripts (also with Microsoft's PSScriptAnalyzer) and C# code without compiling it; it follows local folders and those of the Mac without writing anything inside them. Project B (Windows) and the Mac's ATLAS-brain enter the dashboard.

- **Electron** (18): new built-in tool `electron`. On the 5 Electron apps of the HUB folder the window settings are fine; two `openExternal` and one preload in THE MACRO remain to be looked at.
- **PowerShell** (22): built-in tool `powershell` (download-and-run, Defender, firewall, UAC, certificates, passwords) and `psscriptanalyzer`, downloaded from the PowerShell Gallery with its SHA-512 digest checked.
- **C#** (53, 34): built-in tool `csharp`: dangerous deserialization, certificates, SQL, async void, blocked Tasks, empty catches, and non-system DLLs loaded by name (P/Invoke, LoadLibrary).
- **Windows** (35): programs that always ask for administrator rights (requireAdministrator manifest).
- **Local projects** (84): for folders added from now on, report and history live in the TCV folder, not in the project; network folders (the Mac) are analyzed from a temporary local copy.
- **Clones** (91): a GitHub project is cloned starting from a clone you already have (less network, less time).
- **Fixed**: findings inside excluded folders (node_modules, build, `release/` of built apps...) no longer count for the tools that look at all files by themselves either, like gitleaks.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC.

## [0.7.9] - 2026-12-24

### In short

Group 2 of the plan: TypeScript and JavaScript. TypeScript's type check, TCV's defect rules on .ts files too, copied code, regular expressions that hang the program, broken workflows and configuration files. On THE-CORD ESLint now finds 10 spots in the TypeScript code, which it did not look at before.

- **TypeScript** (40): new tool `tsc` with the project's tsconfig.json; it runs when the dependencies are installed, or installs them without scripts with `[typescript] dipendenze = "installa"`. On THE-CORD, with the dependencies, the code comes out clean.
- **TypeScript** (41): ESLint uses TCV's defect rules on TypeScript files too, with typescript-eslint installed by `tcv setup --only eslint` in a TCV folder (npm without scripts).
- **Duplicates** (45): new tool `jscpd`: copied blocks of at least 100 tokens.
- **ReDoS** (48): new built-in tool `redos`: regular expressions with nested repetitions that can take exponential time, in Python and JS/TS; 20 test cases recognized, no false alarms on the projects.
- **Configurations** (50): new tool `actionlint` for the correctness of workflows, and the built-in tool `configurazioni` for JSON files that cannot be read.
- **Installation**: `tcv setup` installs npm packages in a TCV folder for each tool (`npm a parte`), without scripts and without touching the rest of the system.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC.

## [0.7.8] - 2026-12-24

### In short

Group 1 of the 103-point plan: speed and maintenance. The cache is on, `tcv progetti verifica` skips unchanged projects, capa analyzes a big program only once, and TCV can tell whether its tools have been changed or are old.

- **Speed** (97): the results cache is on by default; the key covers the content of every file, the tool version and the settings.
- **Speed** (98): `tcv progetti verifica` skips projects with the same commit, no changes, the same TCV version and a verification less than 20 hours old; `--tutto` (or `tutto=true`) to redo them.
- **Speed** (36): capa remembers the result by file digest and version: a big program (project A's exe) is analyzed once, until it changes.
- **Tools** (101, 102): `tcv setup --aggiorna` updates the tools downloaded by TCV; TCV records the digest of every executable and `tcv dottore` says whether it has been changed.
- **Diagnosis** (76): new `tcv dottore`: writable folders, programs present, missing tools, digests; with `--rete` also the new versions of the tools and of TCV.
- **Folders** (77): `TCV_HOME` moves tools, projects and cache together (useful inside the Claude app).
- **CI** (78): the TCV action keeps the downloaded tools in the cache: less time and fewer Actions minutes at every run.
- **Hook** (83): the pre-commit uses only the Opengrep rules bundled with TCV (`TCV_REGOLE_INCLUSE`), without downloading the registry at every commit.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC.

## [0.7.7] - 2026-12-24

### In short

The copies of GitHub projects made by TCV on Windows no longer change the files' line endings: with `core.autocrlf` the `.sh` scripts arrived with Windows line endings and shellcheck reported every line. And a script for zsh, which shellcheck cannot read, is no longer a severe defect. On project B the probable defects score goes back from 17 to almost 100.

- **Fixed**: the copies are made with `core.autocrlf=false`; those already made are put right at the next verification (local setting, then the files rewritten from the rebuilt index).
- **Fixed**: shellcheck's SC1071 and SC1008 (unsupported shell, like zsh) become info «script not checked» instead of a high defect.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC.

## [0.7.6] - 2026-12-24

### In short

The skill for Claude Code and AGENTS.md describe what is new in the last rounds: what `tcv fix` fixes, what is left to do by hand and where it comes from, the dashboard commands for each project, compiled programs, workflows, the test engine.

- **AI**: the skill explains the «Not fixed» lines of `tcv fix` (with the direct dependency to update), `progetti.read` (`comandi`, `aggiornare_a_mano`, `ci_vecchia`), what TCV can read and that the notes explain why a finding dropped to info.
- **AI**: AGENTS.md lists all the automatic fixes and `data.non_corretti`.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC.

## [0.7.5] - 2026-12-24

### In short

TCV reports sensitive files saved in git (`.env`, private keys, keystores, credentials) even when the content does not look like a token, and the dashboard says when the TCV workflow in a project's CI is old (project A is at 0.4.9).

- **Secrets**: new rule `file-sensibile` (high) for files saved in git that usually contain secrets: `.env` (not `.env.example`), `id_rsa` and the like, `.p12`, `.pfx`, `.jks`, `.keystore`, `.kdbx`, `.ppk`, `.git-credentials`, `.netrc`, `credentials.json`; `.npmrc` and `.pypirc` only if they have a token or a password.
- **Dashboard**: among the commands to put things right, `tcv ci installa` when the workflow written by TCV is from an earlier version.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC.

## [0.7.4] - 2026-12-24

### In short

Three defects in what was added in the last rounds, found by rereading the code: the test engine could block TCV forever, ESLint 8 failed with an incomprehensible message, and some type errors remained.

- **Fixed**: a test engine that prints nothing and does not close blocked the verification forever (reading its ready line never timed out); now it is read in a thread and after 45 seconds TCV goes on.
- **Fixed**: TCV's ESLint rules need ESLint 9 or later; with ESLint 8 the tool now says so, with the command to update it, instead of failing on an unknown option.
- **TCV on itself**: fixed the type errors left in the new parts (test engine, cppcheck, osv, dashboard).
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC.

## [0.7.3] - 2026-12-24

### In short

The dashboard says which direct dependencies to update by hand and why: on THE-CORD «update zip-local (brings in jszip 2.7.0), svgo (brings in domutils 3.2.2), eslint-plugin-path-alias (brings in decode-uri-component 0.2.2)».

- **Dashboard**: among the commands to put things right, the direct dependencies that bring in a vulnerable package fixed only in a new major version (the ones `tcv fix` does not do by itself), most severe first, with the packages they bring in.
- **AI**: `progetti.read` has `aggiornare_a_mano` (direct dependency, vulnerable packages, severity).
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC.

## [0.7.2] - 2026-12-24

### In short

The `guida` tool can no longer reach a program's real engine: on project A it was talking to the engine running on the PC (with the real data) and came out of it with 5 false alarms. Now it always uses a free port and, if the program describes its engine, starts a test one on temporary data.

- **Security**: for programs with an always-on engine the port variable (`<NOME>_PORT` and the one in `conformance.json`) points to a free port: the checks never reach the person's engine. They were reads and trials with `--dry-run`, but they were not supposed to touch it.
- **Analysis**: with `conformance.json` (key `engine`) `guida` starts a test engine on the free port and on the temporary data, runs the checks and stops it; if it does not start (its libraries are missing) it says so and checks what can be checked with the engine off.
- **Effect**: on project A the 5 problems of `status` and `inspect` were false; the informational warning «engine off» remains.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC.

## [0.7.1] - 2026-12-24

### In short

The rules on compatibility with Python 3.6 and 3.7 no longer count in projects that require a recent Python, and TCV's code has no more type errors (there were 59): one was a real defect. On TCV itself the probable defects score goes from 24 to 48.

- **Analysis**: the `compatibility.python36/37` rules are suppressed when the project declares a more recent minimum version (requires-python, python_requires, .python-version, runtime.txt); without a declaration they drop to info. On TCV they weighed 30 in the probable defects.
- **Fixed**: the recognition of paths «from the terminal» (0.6.7) read the trace as a dictionary and never saw where the data came from.
- **TCV on itself**: mypy no longer finds errors (variables reused with different types, values that may be missing, a Windows-only path recognized as such).
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC.

## [0.6.9] - 2026-12-23

### In short

For every vulnerable dependency TCV says which direct dependency it comes from: on THE-CORD jszip comes from zip-local, domutils from svgo, decode-uri-component from eslint-plugin-path-alias. So you know what to update by hand when the fix cannot be done automatically.

- **Dependencies**: new `src/tcv/catene.py`: the shortest chain from the direct dependency to the package, read from pnpm-lock.yaml (v6-v9), package-lock.json (v2-v3) and Cargo.lock, without external dependencies.
- **Dependencies**: the chain appears in the notes of every dependency advisory and in the notes of `tcv fix` on major version jumps.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC.

## [0.6.8] - 2026-12-23

### In short

`tcv fix` removes the GitHub token from workflow checkouts: it adds `persist-credentials: false` to `actions/checkout`, but only in jobs that do not push with git.

- **Fixes**: new rule `checkout-token`; in jobs that use git with the credentials (`git push`, `git commit`, actions that publish) the fix is not made and is listed.
- **Fixes**: it combines with `unpinned-action` on the same step (first the SHA, then the added line); fixes that add lines are applied from the bottom up, so the others stay in their place.
- **Dashboard**: zizmor's artipacked warning counts among the safe fixes.
- **Version**: released without GitHub's CI (December minutes used up): full tests on the PC (Windows); the release on GitHub will come out when the CI runs again.

## [0.6.7] - 2026-12-23

### In short

TCV recognizes four Python cases that were false alarms: SQL with names from a fixed list, ElementTree in modern Python, imports inside one's own package, paths from the terminal in scripts. On project A security goes from 16 to 19.

- **Analysis**: B608 and formatted-sql-query drop to info when every name put into the query comes from a loop over a constant (`for t in TABELLE`), from a list or dictionary written by hand just above or from an `if x not in (...)` check; a list built from other data is not enough.
- **Analysis**: ElementTree, minidom and sax (B313-B319, use-defused-xml) drop to low: since Python 3.7.1 they do not resolve external entities.
- **Analysis**: `importlib.import_module` with a fixed prefix of the package and paths from `sys.argv`/environment in files with no network inputs drop to info.

## [0.6.6] - 2026-12-23

### In short

JavaScript projects without an ESLint configuration no longer come out as «100 in defects» just because nobody was checking them: TCV uses its own defect rules (duplicate keys, wrong `typeof`, unreachable code...), without style.

- **Analysis**: ESLint with the project's configuration when there is one; otherwise with `src/tcv/rules/eslint-difetti.mjs`, on JavaScript files (TypeScript needs the project's parser).
- **Security**: with `--untrusted` ESLint is no longer skipped: it ignores the project's configuration (which is code) and uses TCV's.
- **Installation**: `tcv setup --only eslint` installs it with npm (`--global --ignore-scripts`, without administrator rights).
- **Effect**: on ATLAS-max it finds two `switch` statements that fall through to the next case; ATLAS and THE-CORD stay clean, now with the check really done.

## [0.6.5] - 2026-12-23

### In short

THE CODE VERIFIER checks the security of GitHub Actions workflows with zizmor, and TCV's own workflows no longer leave the GitHub token in the folder while the other steps run.

- **Analysis**: new tool `zizmor`, downloaded by TCV with its digest checked: text chosen by others inside commands, dangerous triggers, broad permissions, tokens left by `actions/checkout`, poisonable caches; with `GH_TOKEN` also actions with known vulnerabilities.
- **Analysis**: zizmor and TCV's rule on unpinned actions are merged into a single warning, which `tcv fix` fixes.
- **Projects' CI**: the workflow written by `tcv ci installa` uses `persist-credentials: false`.
- **TCV's security**: all the `actions/checkout` in TCV's workflows have `persist-credentials: false`; the values of the previous steps reach the commands as environment variables; the intended cases (action tried on itself, `workflow_run` with the push check) have a comment with the reason.

## [0.6.4] - 2026-12-23

### In short

Warnings in code that is generated or copied from a library (bundles, minified files, Emscripten code, `vendor/`) drop to info: they are not fixed in the file but at the source. On ATLAS-max the 5 warnings of `tree-sitter.js` no longer weigh.

- **Analysis**: generated code is recognized by the header (`Code generated ... DO NOT EDIT`, `@generated`, `<auto-generated>`), by the bundle and Emscripten markers repeated in the file, by the very long lines of minified files and by the name (`vendor/`, `third_party/`, `*.min.js`, `*_pb2.py`, `*.pb.go`...).
- **Analysis**: secrets and dependencies stay as they were: a secret in a bundle is real.

## [0.6.3] - 2026-12-23

### In short

A `tcv: ignore` comment with the reason also applies when another tool reports the same problem, and `spawn` without a shell is no longer a command injection. On THE CODE VERIFIER itself security goes from 29 to 77, on ATLAS-max from 32 to 47; and TCV's release workflow has one hole less.

- **Suppressions**: `tcv: ignore[B608]` also covers ruff's `S608` and Opengrep's `formatted-sql-query` on the same line (and `B102`/`exec-detected`, `B310`/`dynamic-urllib-use-detected`, `B202`/`tarfile-extractall-traversal`...), and the other way round.
- **Analysis**: in JavaScript `spawn`/`spawnSync`/`execFile`/`fork` with the arguments in a list and without `shell: true` drop to info, like `subprocess` with a list in Python.
- **TCV's security**: the Release workflow (`workflow_run`) runs only after a successful CI on a push to this repository; before, a pull request from a fork with a branch called main was enough to run its code with write permission.
- **TCV on itself**: the SQL and archive extraction spots, already safe, have a comment with the reason; `.tcv.toml` explains the three checkov rules that do not apply.

## [0.6.2] - 2026-12-23

### In short

Same content as 0.6.1 (compiled programs read by TCV and by capa), with a corrected test: on the Mac the Python interpreter is a Mach-O file and the test took it for PE or ELF, so the CI had stopped the release.

- **Fixed**: the test of damaged files accepts that on the Mac the sample program is neither PE nor ELF (TCV does not read Mach-O and says so).

## [0.6.1] - 2026-12-23

### In short

THE CODE VERIFIER also reads the compiled programs found in projects (.exe, .dll, .so): the headers with its own reader (protections, signature, dangerous capabilities, secrets hidden inside) and the machine code with Mandiant's capa, without running them.

- **Analysis**: new tool `capa` (Mandiant), downloaded by TCV with its digest checked: it recognizes injection into other processes, code loaded in memory, keylogging, autostart, anti-analysis, deleting backups; one entry per kind and per file, with the rules and the ATT&CK techniques.
- **Analysis**: capa is slow on big files (more than 10 minutes for a 20 MB Go program): above `[capa] max_mb` (10 MB, from `.tcv.toml`) the file is skipped and the tool's detail says so.
- **Fixed**: when the time ran out TCV stopped only the program it had launched, not its children: with executables that restart in a child process (capa, others made with PyInstaller) the child stayed running and TCV waited forever. Now the whole process group is stopped, with Ctrl+C too.
- **Fixed**: on Windows a copy of cppcheck in the PATH that does not work (the one from Strawberry Perl) hid the one downloaded by TCV.
- **Version**: 0.6.0 was numbered by hand and does not follow TCV's version scheme (the CI stopped it, the release on GitHub did not come out): the same changes are here.

- **Analysis**: new built-in tool `binari`, with a PE (Windows) and ELF (Linux) reader written in TCV: headers, sections, imported system functions, text inside the file.
- **Analysis**: protections turned off (ASLR and DEP/NX medium; CFG, PIE, RELRO low or info) and `.exe` files without a digital signature.
- **Analysis**: functions that together make it possible to write into other processes, read the keys of the whole system, download and run programs; compressed or obfuscated files (UPX, Themida, VMProtect...); tokens and keys inside the file (without reporting their value).
- **Supply chain**: a compiled program saved in git; if the source is next to it (Cargo.toml, CMakeLists.txt, Visual Studio project...) TCV advises building it in the CI and publishing it as a release.
- **Effect**: on project A it reports `desktop/app.exe`, saved in git next to its Cargo.toml, without a signature and without CFG.

## [0.5.9] - 2026-12-23

### In short

The dashboard and `tcv verifica` suggest `tcv setup` only for the tools that can really be installed on this computer; for the others they say how to do it (SwiftLint on Windows needs the Swift toolchain, or the Docker image).

- **Dashboard**: the coverage tells apart «missing» (installed with `tcv setup`), «do not install here» and «failed» (the tool was there but it failed: the reason is in the report).
- **Dashboard**: the commands to put things right no longer suggest a `tcv setup` that cannot work.
- **AI**: `progetti.read` has `installabili`, `a_mano` (tool -> how to install it) and `falliti`.

## [0.5.8] - 2026-12-23

### In short

In JavaScript projects Semgrep's generic rules no longer crush the security score of local scripts: ATLAS-max goes from 8 to 32, ATLAS from 11 to 49, THE-CORD from 11 to 18, without hiding anything.

- **Analysis**: `path.join`/`path.resolve`, `new RegExp` and file names with a variable drop to info when the file receives nothing from the network (no server or HTTP request, `fetch`, page address, messages between windows, Electron IPC): they are chosen by whoever runs the program.
- **Analysis**: the same for TCV's rule on paths from external data, when the data can only come from the terminal or the environment.
- **Analysis**: `new RegExp` on a text passed through special-character escaping drops to info everywhere.
- Files that receive data from the network stay as they were; all the warnings stay in the report, with the reason.

## [0.5.7] - 2026-12-23

### In short

GitHub actions not pinned to a SHA are a single warning, on the right line, and `tcv fix` fixes them all: before, the same action was counted twice and came out as not fixable.

- **Fixed**: with an empty line before `uses:` the built-in check pointed to the wrong line, and Semgrep's rule on the same action stayed as a separate warning.
- **Analysis**: when Semgrep and TCV report the same action TCV's rule wins, severity included: it is the one `tcv fix` fixes, and the dashboard counts it among the safe fixes.
- **Analysis**: an unpinned third-party action weighs medium (whoever controls that repository can change the code that runs in the CI, with its secrets); one from GitHub itself (`actions/`, `github/`) stays low.

## [0.5.6] - 2026-12-23

### In short

Secrets that are not secrets no longer lower the security score: the Google Translate public key in THE-CORD (from Vencord's code) is no longer a severe problem.

- **Secrets**: well-known public keys are recognized by their SHA-256 digest (the key is not written in TCV) and suppressed with the reason.
- **Secrets**: a Google key in the Firebase web configuration (`apiKey`) drops to low, with a note on what to check.
- **Fixed**: the test of `tcv setup` on Windows expected cppcheck from winget; since 0.5.5 it is downloaded from the official `.msi`.

## [0.5.5] - 2026-12-22

### In short

TCV now downloads cppcheck on Windows by itself too: C and C++ code is no longer left uncovered because of an installer to run by hand.

- **Installation**: for Windows cppcheck exists only as an `.msi` installer; TCV downloads it with its digest checked and extracts its files (`msiexec /a`), without installing it in the system and without administrator rights.
- **Installation**: the project's new address (cppcheck-opensource/cppcheck).
- **Fixed**: the extraction happens in the system's temporary folder, because msiexec does not see the folders that a packaged app (like the Claude app) virtualizes.

## [0.5.4] - 2026-12-22

### In short

The probable defects score becomes honest: the same rule repeated hundreds of times no longer crushes it to 1/100. On project A it goes from 1 to 11, on THE CODE VERIFIER from 11 to 33; security does not change.

- **Score**: in probable defects a rule weighs at most as much as its 5 worst findings; all of them stay in the report.
- **Score**: security still counts every finding in full.
- **Analysis**: if the project does not configure mypy, its warnings drop one level, with a note on the reason.

## [0.5.3] - 2026-12-22

### In short

THE CODE VERIFIER analyzes MetaTrader Expert Advisors (MQL4 and MQL5), the programs that move real money and that no public tool checks.

- **Analysis**: new built-in tool `mql`: orders whose outcome is not checked (if the broker rejects them, the EA does not know), positions opened with stop loss 0, orders without a magic number, `Sleep()` inside `OnTick`, `==` between prices, `#import` of DLLs.
- **Analysis**: on the 14 EAs of project A it finds 49 spots (39 ignored outcomes, 9 positions without a stop loss, 1 comparison between prices); the ones looked at by hand are real.
- **Coverage**: MQL is no longer among the «not analyzed» languages of the dashboard.

## [0.5.2] - 2026-12-22

### In short

The `guida` tool follows rule 146 of THE COMMAND: in v8 programs it asks for `list` and `read` exactly for the areas that `status` counts; the others can be a single thing with `read` only, like `settings`.

- **Analysis**: for v8 programs the required reads are checked on the areas of `status --json`, no longer worked out from the parameters of `<area>.read` (that rule stays for v7 programs).
- **Commands**: in TCV `ci.mostra` stays the name of the command that reads the workflow; `ci.read` and `ci.leggi` work as synonyms.

## [0.5.1] - 2026-12-22

### In short

THE CODE VERIFIER follows THE COMMAND, the v8 guide of the command system: the fixed names and the messages are in English, and the official check of THE COMMAND gives 62/62 OK. The v7 names still work.

- **Commands**: verbs `status` and `events`, options `--fields`, `--limit`, `--after`, reads `<area>.list` and `<area>.read`, area `settings` (`settings.read`, `settings.cambia`...).
- **Commands**: error messages E1-E10 in English (`unknown command; see "commands"`, `given ..., accepted: ...`), JSON keys `text`, `data`, `error`, `line`, `param`, `summary`, `params`...; every JSON is compact.
- **Commands**: the event log becomes `events.jsonl` (an old `eventi.jsonl` is converted at the first write); `status --json` has the keys `program`, `version`, `areas`, `settings`, `skipped`, `engine`, `last_event`.
- **Commands**: `stato`, `eventi`, `--campi`, `--limite`, `--dopo`, `<area>.elenco`, `<area>.leggi` and `impostazioni.*` stay as synonyms; TCV no longer prints them.
- **Commands**: `ci.leggi` from 0.4.9 becomes `ci.mostra` (the old name works).
- **Analysis**: the `guida` tool recognizes v8 programs (texts in English) and v7 ones (GUIDA in Italian); with `conformance.json` and `TCV_COMMAND_CHECK` it uses the official check of THE COMMAND.

### Added
- `conformance.json` (only `program`: no TCV area is created from the terminal on an empty folder).

### Changed
- The launchers have the v8 comment line and set `TCV_TERMINALE`: started without arguments they give error E8 (rule 140); `tcv` installed with pip, without arguments, still shows the help.

## [0.4.9] - 2026-12-22

### In short

TCV enters the GitHub CI of your projects with one command: `tcv ci installa`.

- **CI**: it writes `.github/workflows/tcv.yml`: on every push and pull request it checks the changed files, every Monday the whole project, and by hand whenever you like; the action is pinned to the SHA of the TCV version.
- **CI**: the TCV action downloads gitleaks, trivy, osv-scanner, opengrep, shellcheck and hadolint by itself before the scan (input `setup`).
- **CI**: the findings go to GitHub's Security tab where there is one (input `sarif`); in private repositories without Code Security that step does not stop the job.
- **AI**: commands `ci.installa` (with `fail_on`) and `ci.leggi`; the skill for Claude Code can do it.
- **Fixed**: `tcv fix` never hangs waiting for a password when it asks GitHub for the SHA of a tag of a private repository.

## [0.4.8] - 2026-12-22

### In short

The projects dashboard says what to do: for each project what has changed, the three problems to look at first and the commands to fix them.

- **Dashboard**: a card per project (the three riskiest open) with how security has changed since the last verification and the new and resolved problems.
- **Dashboard**: the three problems to look at first, only among those that count in the score, with file, line and tool.
- **Dashboard**: the commands to fix things: `tcv fix` when there are safe fixes (with how many), `tcv setup` for missing tools, reviewing the findings; for GitHub projects they point to your own copy.
- **AI**: `progetti.leggi` and `progetti.elenco --json` have `primi`, `comandi`, `correggibili`, `risolti` and `cambio_sicurezza`.

## [0.4.7] - 2026-12-22

### In short

THE CODE VERIFIER also analyzes Swift (SwiftLint) and Kotlin (detekt): only defects, not style.

- **Analysis**: `swiftlint`: 23 defect rules (`as!`, `try!`, strong delegates, duplicate conditions and keys, errors lost in Tasks); TCV writes the configuration.
- **Analysis**: `detekt`: the potential-bugs, exceptions, coroutines, performance and empty-blocks sets.
- **Installation**: `tcv setup` downloads SwiftLint on macOS and Linux and detekt where there is Java, with the digest checked; the Docker image has both.
- **Installation**: on Windows SwiftLint needs the Swift toolchain: TCV says so instead of downloading a program that does not start; Swift files are analyzed with the Docker image or from a Mac.
- **Fixed**: in CI the job that tests `tcv setup` on Windows and macOS did not see the tools downloaded by TCV.
- **Fixed**: golangci-lint without Go, phpstan and psalm without PHP, PMD, SpotBugs and detekt without Java are shown as «missing: needs go/php/java» instead of failing halfway through the scan; `tcv setup` does not download golangci-lint where Go is not there.

### Changed
- The Swift and Kotlin languages are no longer «not analyzed» in the coverage of the dashboard.

## [0.4.6] - 2026-12-22

### In short

`tcv fix` updates vulnerable dependencies by itself when there is a safe fix, and every advisory says which version to move to.

- **Fixes**: new rule `vulnerable-dependency`: Python requirements pinned with `==`, pnpm and npm overrides only for the affected versions, `cargo update --precise`; then the lockfile is updated without running the packages' scripts.
- **Fixes**: never a major version jump (it can change the API): it is listed to be done by hand.
- **Analysis**: osv-scanner advisories say the fixed version («fixed in 8.23.0»), taken from the ranges in the database; with trivy, the first fixed version after the installed one.
- **Analysis**: the RUSTSEC advisories «library no longer maintained» are not vulnerabilities: they drop to low with the explanation.

### Added
- `src/tcv/correzioni_dipendenze.py`; `version` (installed version) in the dependency advisories.
- `correzioni.applica` returns in `dati.comandi` the commands that update the lockfiles; `tcv fix --yes` runs them.

## [0.4.5] - 2026-12-22

### In short

Less noise: warnings in tests no longer lower the scores, and TCV recognizes the most common false positives by itself, always explaining why. On project A security goes from 6 to 14 without hiding anything real.

- **Score**: warnings in tests stay in the report but do not count (secrets, dependencies and supply chain always count); the report says how many they are.
- **Score**: the folders `collaudi` and `collaudo` are recognized as test code.
- **Analysis**: the same warning from ruff and bandit (S110 and B110, S608 and B608…) counts once.
- **Analysis**: subprocess with a list and no shell, `import subprocess` and the PATH become informational notes.
- **Analysis**: `urlopen` to an address written in the code (local, or with fixed http/https) is no longer a warning; TCV follows the variable or the constant up to four steps back.
- **Analysis**: SQL queries that pass values as parameters drop one level, with a note on what is left to check.
- **Analysis**: `except: pass` with the reason written next to it becomes an informational note.

### Added
- `in_test` in every finding of the report and `in_collaudi` in the scores.

## [0.4.4] - 2026-12-22

### In short

The `guida` check no longer marks as errors the choices that the GUIDA allows for programs with an always-on engine (2.20), and no longer hides different problems of the same kind. Tried on project A: from 6 warnings (4 wrong) to 1 real one and a note.

- **Analysis**: with the engine off, `stato`, `stato --json` and `inspect` cannot be tested: now it is an informational warning («check again with the engine running») instead of three errors.
- **Analysis**: message E8 can list other verbs after the seven, like `| py <file|->` (2.21).
- **Analysis**: `<area>.elenco` is asked for only in areas with ids; not for a single thing like the archive, nor when `leggi` points to a thing of another area (`calcoli.leggi lavoro=<n>`, listed by `lavori.elenco`).
- **Analysis**: if the program refuses `--data` for `exec` (2.20), E2 and E3 are tested without it, always with `--dry-run`.
- **Fixed**: several warnings from the same tool and the same rule on the same file, but different, were merged into one: now they all stay.

### Changed
- `guida.py`: `e8_ok`, `motore_spento`, rule 2.2 for areas with ids; new informational rule `guida-motore`.
- `dedup.py`: warnings on the whole file (without a line) from the same tool are merged only if the message is the same.

## [0.4.3] - 2026-12-22

### In short

`tcv setup` installs checkov and pyre-check in an environment of their own: they no longer change the packages of the environment THE CODE VERIFIER runs in.

- **Installation**: before, checkov, installed next to TCV, downgraded common packages (for example `packaging`) and broke other programs of the same Python, such as pytest.
- **Installation**: now it goes into `<cartella degli strumenti>/checkov/venv` and TCV finds it there by itself; `--dry-run` shows where.
- **Fixed**: mypy stopped («file found twice under different names») in projects where a test imports another test as `tests.x`, like THE CODE VERIFIER itself: now it tries again with the module names taken from the paths (and `src/` as root) and the type check is done.

### Changed
- `setup.py`: new installation method `pip a parte` (a virtual environment per tool), used for checkov and pyre-check.
- `download.find` also finds the executables in the tools' environments, never their Python.

## [0.4.2] - 2026-12-22

### In short

The projects dashboard says how much each score is worth: a 100/100 without the right tools is no longer mistaken for «safe».

- **Projects**: new «coverage» column: languages that no TCV tool analyzes (Swift, Kotlin, MQL, Dart...) and useful tools that are not installed.
- **Projects**: `tcv progetti elenco` and the command `progetti.elenco` really are in order from the riskiest, like the dashboard.
- **Fixed**: on Linux two folders that differ only in upper and lower case were treated as the same project.
- **Fixed**: the CI of 0.3.9 and 0.4.1 was red on Linux, so their releases on GitHub had not been created; now they are created together with this one.

### Changed
- Swift, Kotlin, Dart, Scala and Lua files are recognized (`ANALYZED_LANGUAGES` says which languages have an analyzer).

## [0.4.1] - 2026-12-22

### In short

You use THE CODE VERIFIER from Claude Code just by asking: «verify the project», «verify and fix», «check all my projects».

- **Claude Code**: after the download, `installa-per-claude.cmd` (or `tcv claude installa`) installs the `the-code-verifier` skill among the user's skills, noting where TCV lives on that computer.
- **Claude Code**: the skill tells Claude which commands to use for each request; for «verify and fix» Claude does the review itself, with no API and no cost, records the verdicts, fixes the code and verifies again.
- **Claude Code**: if the TCV folder is moved or missing, the skill says where to look for it and how to download it.

### Added
- `src/tcv/skill/SKILL.md` (in the package), `src/tcv/claude.py`, the subcommand `tcv claude` (`installa`, `togli`,
  `mostra`) and `installa-per-claude.cmd`. It does not overwrite a skill with the same name that is not TCV's.
- A test that every command mentioned in the skill really exists.

## [0.3.9] - 2026-12-22

### In short

THE CODE VERIFIER follows all your projects: one list, a verification of all of them with one command and a single dashboard.

- **Projects**: `tcv progetti aggiungi` accepts a folder or `github:proprietario/nome`; GitHub repositories are cloned by TCV and updated before every verification.
- **Projects**: `tcv progetti verifica` verifies all of them (or one), comparing each with the previous time, and writes the HTML dashboard.
- **Dashboard**: one project per row, riskiest first: scores, severe problems, new ones, ones to review, guide check, trend and link to the report.
- **AI**: new area `progetti` (`elenco`, `leggi`, `aggiungi`, `togli`, `verifica`, `cruscotto`).

### Added
- `src/tcv/progetti.py`: list with `schema` in the TCV folder (`TCV_PROGETTI_DIR`), clones made with the computer's git,
  summary from the reports of each project, HTML dashboard without external scripts and with a Content-Security-Policy.
- The subcommand `tcv progetti` (`elenco`, `aggiungi`, `togli`, `verifica [--apri]`, `cruscotto [--apri]`).

### Changed
- `stato` and `inspect` also show the `progetti` area; the tests never touch the real list.

## [0.3.8] - 2026-12-22

### In short

THE CODE VERIFIER checks whether a program follows the GUIDA of the command system, testing it from the outside as an AI would.

- **Analysis**: new tool `guida`: it checks AGENTS.md (the seven parts in order), the references from CLAUDE.md and README.md, the launchers and `.gitattributes`.
- **Analysis**: then it runs the program's terminal command on an empty, temporary data folder and checks `commands`, every `describe`, `stato`, `eventi`, `inspect`, the error messages E1, E2, E3, E8, E9 and the `--json` outputs.
- **Analysis**: the exact texts are checked in programs in Italian; for the others (like THE MACRO, in English) only the formats that do not depend on the language.
- **This project**: THE CODE VERIFIER passes all 27 checks.

### Added
- `src/tcv/tools/guida.py` and the tests `tests/test_guida.py` (this project, a program that gets it wrong, a program
  in English). The tool runs the program, so it is skipped with `--untrusted`.

## [0.3.7] - 2026-12-22

### In short

There is a Docker image with THE CODE VERIFIER and all the tools inside: a single download, the same findings on every computer and in CI.

- **Installation**: `docker run --rm -v "$PWD:/progetto" ghcr.io/z0cc0/the-code-verifier verifica /progetto`.
- **Installation**: the image contains Python, Java, PHP, Ruby, Node, Go, Rust and .NET with all the tools in `tcv tools`; it is rebuilt, checked and published at every version.
- **Installation**: TCV now also downloads PMD, SpotBugs (if there is Java), PHPStan and Psalm (if there is PHP) by itself.

### Added
- `Dockerfile`, `.dockerignore` and the workflow `docker.yml`: it builds the image, checks that every tool shows up as
  installed, verifies this repository with the image and, on a version tag, publishes it on ghcr.io.
- In the `download.py` catalog: pmd, spotbugs, phpstan, psalm, with the program that runs them (`needs`).

### Changed
- On Windows `download.py` picks the `.bat`/`.cmd` launcher of Java programs.

## [0.3.6] - 2026-12-22

### In short

`tcv fix` fixes by itself the problems that have only one safe solution, after showing the changes.

- **Fixes**: GitHub actions pinned to the SHA of the commit the tag points to today, with the tag in a comment.
- **Fixes**: Python requirements without a version pinned to the version installed in the project's environment, never a made-up version.
- **Fixes**: Docker Hub images without a tag or with `latest` pinned to today's digest.
- **Supply chain**: the `action.yml` files of composite actions are checked too, not only the workflows.
- **AI**: new commands `correzioni.elenco` and `correzioni.applica`.
- **This project**: its GitHub actions are now pinned to the SHA, with `tcv fix`.

### Added
- `src/tcv/correzioni.py` and the subcommand `tcv fix` (`--dry-run`, `--yes`, `--only`): `git ls-remote` for the tags,
  the Docker Hub registry for the digests, the project's virtual environment for the versions. Lines changed in the
  meantime are skipped and the files keep their line endings.

## [0.3.5] - 2026-12-22

### In short

`tcv verifica` does everything in one command: missing tools, scan, comparison with the previous time, Claude's verdicts if asked for and the problems to look at.

- **Usage**: it finds the missing tools that are useful to that project and offers to install them (a single question, or `--yes`).
- **Usage**: it analyzes, comparing with the previous report, writes HTML, Markdown and `review.md`, records the history and prints the 10 most urgent problems.
- **Usage**: with `--claude` it has the findings to review judged and rewrites the report with the verdicts.
- **AI**: new command `scansioni.verifica`, with the missing tools and the 10 most urgent findings in the data.

### Added
- `src/tcv/verifica.py` and the subcommand `tcv verifica` (`--yes`, `--no-installa`, `--claude`, `--limit`,
  `--untrusted`, `--top`).

### Changed
- `scansioni.esegui`: the verdicts given in the same script go into the report written at the end.
- `download.py`: tar extraction written as two readable branches, with the reason for the bandit suppression.

## [0.3.4] - 2026-12-22

### In short

THE CODE VERIFIER downloads the missing tools by itself, without package managers and without administrator rights.

- **Installation**: `tcv setup` downloads gitleaks, trivy, osv-scanner, hadolint, opengrep, shellcheck and golangci-lint from their official repository on GitHub.
- **Security**: every file is checked with the SHA-256 digest that GitHub publishes; a different file is thrown away. Archives cannot write outside their folder.
- **Installation**: the programs go into a TCV folder and TCV finds them by itself, without touching the PATH.
- **AI**: new command `strumenti.scarica` (with `--dry-run` it downloads and checks without installing).

### Added
- `src/tcv/download.py`: catalog of the repositories, choice of the file by system and architecture (Windows, Linux,
  macOS; x64 and arm64), digest check, safe extraction of zip and tar, manifest `strumenti.json`.
- `TCV_TOOLS_DIR` to choose the tools folder.
- Test on GitHub: on a clean machine `tcv setup` downloads the tools and the tests with the real programs use them
  (Linux at every change, Windows on request).

### Changed
- `tcv setup` prefers the download to winget and brew when the tool allows it.
- The tests never download real programs and do not write to the user's tools folder.

## [0.3.3] - 2026-12-22

### In short

The data path analysis (`flow`) has been rewritten in small parts, without changing what it finds.

- **Code**: the most complex functions of `flow.py` (up to 70 branches) are split into steps with a name; none goes over the threshold of 15 any more.
- **Verification**: on 295 Python files (this project and others) before and after give the same 16 findings and the same summary for each of the 1589 functions.

### Changed
- `Walker.stmt` and `Walker.eval` choose the handler from the node type (tables `_STATEMENTS`, `_EXPRESSIONS`)
  instead of a long chain of `isinstance`.
- `Walker.call` separates project code, sources of external data, library functions and containers;
  `check_sinks` uses `_sink_of`, split between operations that execute the data and operations that choose files,
  queries or addresses; `guards`, `apply`, `attribute`, `join` and the collection of imports are split the same way.

## [0.3.2] - 2026-12-22

### In short

The path of external data is now followed in JavaScript and TypeScript too, with the bundled rules for Opengrep.

- **Analysis**: seven rules for JS/TS: from HTTP requests, the address bar and the command line to shell, eval, SQL queries, files, page HTML, redirects and requests made by the server.
- **Analysis**: with Opengrep the data is followed across the functions of the same file; the report shows the path step by step when Opengrep provides it.
- **Fixed**: the GitHub action of 0.3.1 did not load (an expression in the description of the `changed` input).
- **Known limits**: no path across different files in JS/TS; with Semgrep CE only within a function.

### Added
- `src/tcv/rules/javascript-taint.yml`: CWE-78, 94, 89, 22, 79, 601, 918; `execFile`/`spawn` with a list of arguments,
  queries with parameters, `textContent`, `DOMPurify.sanitize`, `parseInt` and `Number` are not reported.
- `--dataflow-traces` in the Opengrep command and reading of `dataflow_trace` into the `trace` field of the findings.
- Tests: the JS/TS rules on real Semgrep in CI and on real Opengrep across two functions ("Real tools"); a
  test that forbids `${{ }}` expressions in the descriptions of `action.yml`.

## [0.3.1] - 2026-12-21

### In short

THE CODE VERIFIER can look only at what has changed: the changes not committed yet, a branch compared with main or the next commit.

- **Analysis**: `--changed` (uncommitted changes), `--changed origin/main` (everything the branch has changed) and `--staged` (the next commit).
- **Analysis**: what remains are the findings in the changed files and those whose data path goes through a changed file; tools that the changed files do not concern are skipped.
- **Git**: the pre-commit hook checks only the files in the commit, so it is faster.
- **CI**: the GitHub action has the `changed` input to check only the files of a pull request.
- **AI**: `scansioni.esegui` has `cambiati` and `in_stage`.

### Added
- `git_changed()` in `context.py`: `git diff --relative` from the point where the branch split off (merge-base), plus
  the new files not added yet; deleted files do not count. It also works from a subfolder of the repository.
- `relevant()` in the tools: dependencies only if a dependency file changes, infrastructure only if an infrastructure
  file changes, the others according to the languages of the changed files.

### Changed
- A partial scan does not go into the history; the comparison with a previous report considers only the changed
  files, so the findings in the other files do not show up as «resolved».
- HTML and Markdown reports say when the scan is partial; `report.json` has the `changed` field.

## [0.2.9] - 2026-12-21

### In short

THE CODE VERIFIER can ask Claude whether each finding is a real problem, and saves the verdict like a review written by hand.

- **Review**: `tcv review auto` (or the command `verdetti.automatici`) sends Claude the findings to review with the code of the file and saves verdict, reason, corrected severity and proposed fix.
- **Review**: `--estimate` shows what would be sent and how much it would cost, without sending anything; at the end it prints the real cost.
- **Security**: lines with passwords or keys are masked before sending, and findings about secrets never leave the computer.
- **Review**: the list of verdicts shows who gave them (`claude:<modello>` or the person).
- **Known limits**: it needs the `anthropic` package (`pip install "the-code-verifier[ai]"`) and an API key; tested with a fake client, not yet against the real API.

### Added
- `src/tcv/autoreview.py`: one request per file (up to 25 findings), long files sent as windows around the
  findings, answer in JSON with a fixed schema (structured outputs), default model `claude-opus-5-5` with
  effort `high`, server-side `fallbacks` if the model refuses, system prompt cache, parallel requests,
  a file that fails does not stop the others.
- Extra `ai` in `pyproject.toml`.

### Changed
- `verdetti.elenco` has the `reviewer` field.

## [0.2.8] - 2026-12-21

### In short

The adapters for Java, PHP, Ruby and .NET are now tested with the real programs, and the one for .NET really finds the security problems.

- **Analysis**: the «Real tools» test installs PMD, SpotBugs, PHPStan, Psalm, RuboCop, Brakeman and the .NET SDK on GitHub and checks that each one finds a known defect.
- **Analysis**: the `dotnet-format` tool becomes `dotnet`: it builds the project with the security and reliability analyzers, which stayed silent before (dotnet format shows only what it can fix by itself).
- **Analysis**: Psalm without `vendor/autoload.php` is skipped with the reason («run composer install first») instead of being shown as failed.

### Changed
- `dotnet`: `dotnet build --artifacts-path` in the working folder (no files in the project), with
  `AnalysisModeSecurity=All` and `AnalysisModeReliability=Recommended`; CA1xxx rules as quality, CA2100/CA3xxx/CA5xxx
  as security, compiler errors as defects; restore and MSBuild problems do not become findings.
- The test with the real tools can prepare the project (Java compilation for SpotBugs) and can be run
  on Linux only (`solo_linux`).

## [0.2.7] - 2026-12-21

### In short

The command system now follows the guide to the letter, and an AI can ask questions about thousands of findings with SQL without reading them all.

- **AI**: `tcv py domanda.py` runs a script with the views `risultati`, `percorsi`, `verdetti`, `scansioni` and `strumenti`, read-only; only what the script prints enters the conversation.
- **AI**: `--json` outputs on one line, reads with the fields in columns, errors with the names of the types, checks in the order of the guide.
- **AI**: the event log moves from `tcv-report/eventi.jsonl` to `eventi.jsonl` in the project folder.
- **Fixed**: a verdicts file without `schema` is no longer rewritten when only a setting changes.

### Added
- `src/tcv/leggi.py` (reading library) and the verb `py <file|->`; description of the views in `AGENTS.md`.
- Field `campi` in the registry and in `commands --json`; `stato --json` with `motore`.

### Changed
- Detailed rules of the guide (2.24): `--opzione=valore` is not accepted; options in the wrong place with the
  message `non vale per`; E4 on the numbers of `--limite` and `--dopo`; `null` from JSON counts as missing; `integer`
  accepts `3.0`; `si`/`sì` count as true; a reference by the start of the id ignores upper and lower case; `inspect`
  finds names that contain dots, hides internal keys and is compact with `--json`; a `run` script is read
  and executed one line at a time and prints nothing if it fails; after reads only, nothing is written.
- A missing `.tcv.toml` is created only if the settings differ from the default ones; a non-numeric schema
  counts as a newer version; a broken JSON file counts as missing.
- `dati` of the actions: the item as it is after the command (`{"id"}` for a deletion, all the settings for the
  settings); `NON_COMANDI` with name and reason.

## [0.2.6] - 2026-12-21

### In short

THE CODE VERIFIER grows: new languages, Supabase checks, untrusted projects and a command system designed for an AI.

- **Analysis**: Java (PMD, SpotBugs), PHP (PHPStan, Psalm with the data path), Ruby (RuboCop, Brakeman), C# (dotnet format) and Flawfinder for C/C++.
- **Supabase**: tables without RLS, policies that are always true, SECURITY DEFINER functions, views that bypass RLS, public buckets and service_role keys in browser code, from the project's files and without network.
- **Security**: `--untrusted` for downloaded projects: it skips the tools that run project code and ignores `[tests]` in `.tcv.toml`.
- **Report**: findings in order of urgency, the first ten in the terminal, `tcv report` rewrites a report without scanning again, warnings for wrong keys in `.tcv.toml`.
- **AI**: `tcv stato`, `tcv commands` and 22 named commands to scan, review, suppress and configure (see `AGENTS.md`).
- **Fixed**: multi-stage Docker builds (`FROM builder`) are no longer reported as unpinned images.

### Added
- Tools `pmd`, `spotbugs`, `phpstan`, `psalm`, `rubocop`, `brakeman`, `flawfinder`, `dotnet-format` (only
  defects and security, no style; SpotBugs paths mapped back to the project's files;
  Psalm's data path in the `trace` field).
- Built-in tool `supabase`: rules SB-DB-001...SB-KEY-003 applied to the SQL migrations,
  to `supabase/config.toml` and to the frontend code; it runs only if the project uses Supabase.
- `--untrusted` / `TCV_UNTRUSTED` / `[scan] untrusted`; every tool declares whether it runs project code.
- Findings cache (`--cache`, `[cache]`, `TCV_CACHE`) outside the project, only for deterministic tools.
- Environment variables `TCV_FAIL_ON`, `TCV_ONLY_NEW`, `TCV_FAIL_ON_TOOL_ERROR`, `TCV_JOBS`, `TCV_TIMEOUT`,
  `TCV_CACHE`, `TCV_UNTRUSTED`, `TCV_EXCLUDE`, `TCV_DISABLE`; precedence: file < environment < command line.
- `tcv report`, `tcv config [--strict]`, `--timeout`, `--top`, `--fail-on-tool-error` (exit code 3), `--fail-on none`.
- Detection of infrastructure (Docker, compose, Terraform, Kubernetes, CloudFormation, Ansible, Helm, CI) and
  of build files; `trivy` also checks infrastructure when checkov is not installed.
- Plugins: an installed package can add tools with the entry point `tcv.tools`.
- Supply chain: missing lockfiles also for Composer, Bundler, Go, Pipfile and Poetry; unpinned images in
  compose files.
- Command system: registry `comandi.py`, verbs `commands`, `describe`, `exec`, `run`, `inspect`, `stato`,
  `eventi`, launchers `tcv.cmd` and `tcv.sh`, `AGENTS.md`.

### Changed
- Order of the findings in every report by priority: severity, then secrets, dependencies with a fix available,
  confirmed verdicts, data path, new ones, reported by several tools.
- `tcv init`, `tcv hook` and `tcv review apply` go through the same commands of the registry (and write an event).
- HTML report with a Content-Security-Policy; reports written atomically; `report.json` has `schema`.
- `.tcv-reviews.json` has `schema`; a file written by a newer version is not touched.
- `mypy` and `dependencies` do not run the Python of an untrusted project's virtual environment.
- The Git hook also checks `supabase`.

## [0.2.5] - 2026-12-21

### In short

The data path no longer reports names already cleaned character by character.

- **Analysis**: it recognizes clean-ups that keep only letters, numbers and a few symbols, written with `isalnum`, with a list of characters or with `re.sub`.
- **Analysis**: what counts is which symbols remain. If `/`, `\` or `:` get through, the file path is still reported; a hyphen is fine in a name, not in an SQL query.
- **Analysis**: conditions with several alternatives (`or`), ignored before, are understood too.
- **Known limits**: lists of forbidden characters, instead of allowed ones, are recognized only with `re.sub`.

### Changed
- `flow`: checks joined by `or` hold for what all the alternatives guarantee; lists of
  characters are read from strings, module constants and `string.*`.

## [0.2.4] - 2026-12-21

### In short

THE CODE VERIFIER follows external data by itself across Python functions, classes and files, to the point where it becomes dangerous.

- **Analysis**: from web requests, chat messages, the network and the user to commands, `eval`, pickle, SQL, files and addresses.
- **Analysis**: the severity depends on who controls the data; checks already present in the code are recognized.
- **Report**: every finding shows the complete path, step by step; in SARIF GitHub shows it too.
- **Git**: included in the check before the commit.
- **Known limits**: Python only; calls decided while the program runs are not followed.

### Added
- Built-in tool `flow`: for each function it works out which parameters reach a dangerous
  operation, the returned value or an attribute, and repeats until nothing changes; it follows imports,
  re-exports, inheritance, tuples and dictionaries. It needs no external programs.
- Field `trace` in the findings, shown in HTML, `review.md`, JSON and SARIF (`codeFlows`).

### Changed
- When two duplicates are merged the data path is kept, whichever tool it comes from.

## [0.2.3] - 2026-12-21

### In short

Passwords, keys and tokens in the code are found even without installing anything.

- **Security**: fifteen formats recognized, including AWS, GitHub, Telegram, Discord, Stripe, Google and passwords in addresses.
- **Security**: random values assigned to names like `password` or `api_key` are reported too; examples and placeholders are ignored.
- **Security**: the secret never enters the report; in files excluded from Git the severity drops to information.
- **Git**: the check before the commit now includes secrets too.
- **Known limits**: it reads the current files; for the Git history gitleaks is still needed.

### Added
- Built-in tool `secrets`: known formats (high severity) and generic assignments with a measure
  of randomness (medium severity). Same CWE as gitleaks, so duplicates are merged.
- `secrets` among the tools of `tcv hook`.

## [0.2.2] - 2026-12-21

### In short

The adapters have been tested with sixteen real scanners on Linux, macOS and Windows: four defects found and fixed.

- **Tests**: every scanner is installed on GitHub's machines and must find a known defect.
- **Fixed**: clippy discarded the most severe errors, mistaking them for a project that does not compile.
- **Fixed**: on Windows checkov almost never started and the report showed it as successful.
- **Fixed**: on Windows an incomplete copy of cppcheck hid the good one.
- **Fixed**: a tool that stops without writing anything is now shown as failed, not clean.

### Added
- `tests/test_real_tools.py` and the "Real tools" workflow: for each scanner a minimal project with
  a known defect; it checks rule, file, line, version and that the scan leaves no files in the
  project. Also: gitleaks on the Git history, merging of duplicates between trivy, osv-scanner and
  pip-audit. On Windows and macOS the installation goes through `tcv setup`, which is tested this way too.

### Fixed
- `clippy`: "deny" lints make the build fail and were discarded as a compilation error.
- `checkov` on Windows: `checkov.cmd` works only if .py files are associated with the right Python;
  now that Python is called directly.
- `cppcheck` on Windows: the copy without the `cfg` folder is discarded; it is also looked for in
  `Programmi\Cppcheck`, which the installation does not add to the PATH.
- shellcheck, hadolint, checkov, eslint, cppcheck: exit code 1 without a report no longer counts as
  "no problems". For a Python error the useful line is shown.

### Changed
- GitHub actions updated (checkout v5, setup-python v6, upload-artifact v5).

## [0.2.1] - 2026-12-21

### In short

Releases can be read in a few seconds: one sentence, a few points and the link to the details.

- **Release**: the ten already out have been rewritten in this form too.
- **Release**: they follow the CHANGELOG by themselves, even when a description is corrected.
- **Fixed**: removing an element from a list and leaving the loop right away is no longer reported as an error.

### Changed
- `scripts/release_notes.py --publish` creates the missing Releases and updates those that differ from the
  CHANGELOG; it replaces the code that was inside `release.yml`.
- A test checks that every version has its short part.

### Fixed
- `logic` tool: `mutated-while-iterating` no longer reports `lista.remove(x)` followed by
  `break` or `return`, which is a correct use.

## [0.1.9] - 2026-12-21

Commit: 7040492

### In short

First test with the real scanners on Windows: two defects found and fixed.

- **Fixed**: tools installed with pip are found outside the PATH too; before, they were shown as missing right after `tcv setup`.
- **Fixed**: on Windows semgrep failed as soon as a file contained an accented letter.
- **Tools**: `tcv setup` also installs hadolint on Windows.
- **Release**: they are created from the tags published with Git, with no token to create.

### Fixed
- Tools installed with pip are found even if their folder is not in the PATH
  (virtual environment not activated, Python installed without "Add Python to PATH"): before,
  they were shown as missing even right after `tcv setup`.
- semgrep on Windows: the report was written with the system encoding and one accented
  character was enough to make the tool fail; now it is requested in UTF-8.

### Added
- `tcv setup` installs hadolint on Windows with winget (`hadolint.hadolint`). All the winget
  identifiers used have been checked to exist in the catalog.

### Changed
- Releases are created on the tags already published with Git, without needing the secret
  `RELEASE_TOKEN`.

## [0.1.8] - 2026-12-21

Commit: 384b514

### In short

THE CODE VERIFIER can also be used inside other repositories, in pull requests and before every commit.

- **GitHub**: reusable action with a summary, a comment on the pull request, errors on the lines of code and a threshold that blocks.
- **Git**: `tcv hook install` stops commits that introduce new security problems.
- **Git**: a hook is ready for the pre-commit framework too.

### Added
- GitHub action (`action.yml`) reusable in other repositories: installation,
  scan, summary in the workflow, comment kept up to date on pull requests, report as an
  artifact, annotations on the lines and blocking threshold; outputs `security`, `quality`,
  `active`, `report-dir`. Verified in the CI of this repository.
- `tcv hook install|uninstall`: Git pre-commit hook that blocks commits with new security
  problems, comparing with the last saved report.
- Hook for the pre-commit framework (`.pre-commit-hooks.yaml`).

## [0.1.7] - 2026-12-21

Commit: ddf9695

### In short

The trend of the project over time, on a single page.

- **History**: every scan adds a line with scores, findings by severity and commit.
- **Report**: `tcv dashboard` draws the charts and the changes; a single file, which opens without a connection.

### Added
- History: every scan adds a line to `.tcv-history.jsonl` (scores, findings by
  severity and category, Git commit, tools run, findings to review);
  `--no-history` to leave it out.
- Dashboard `dashboard.html` (`tcv dashboard` or `--format dashboard`): SVG charts
  of the trend, changes compared with the previous scan, most frequent rules.
  No external resources.

## [0.1.6] - 2026-12-21

Commit: 4e1142a

### In short

Dependencies under control: licenses, suspicious names and a complete inventory.

- **Dependencies**: it reports licenses that can require you to publish your code or that forbid selling it.
- **Security**: it reports packages whose name is one letter away from a famous one.
- **Dependencies**: optional online check for abandoned, withdrawn or deprecated packages.
- **Report**: inventory in CycloneDX format with `--format sbom`.

### Added
- Built-in tool `dependencies`: it reads Python, npm, Cargo and Go manifests and lockfiles;
  it reports copyleft (GPL, AGPL, SSPL, LGPL, MPL, EPL) and non-commercial licenses, names one
  letter away from very common packages (typosquatting).
- Optional online check (`[dependencies] online = true`): packages without new versions
  for over 2 years, versions withdrawn from PyPI, packages deprecated on npm.
- `--format sbom`: inventory of the dependencies in CycloneDX 1.5 (`sbom.cdx.json`) with
  version, license and origin.

## [0.1.5] - 2026-12-21

Commit: e67debc

### In short

Python code read all together: errors between different files and dead code.

- **Analysis**: mypy finds calls with wrong arguments from another file and `None` values used as numbers.
- **Analysis**: vulture finds unreachable code and functions never used.
- **Known limits**: Pysa stays experimental, in testing it found nothing.

### Added
- `mypy`: type checking across the whole Python project, also in functions without
  annotations (`[types] check_untyped`); it finds errors between different files (functions called
  with wrong arguments, values that can be None used as numbers or objects).
  It uses the project's Python to find the installed libraries.
- `vulture`: unreachable code (medium severity) and functions or classes never used
  (informational, it does not weigh on the score).
- `tcv setup` also installs mypy and vulture.

### Notes
- Pysa stays experimental: in testing the calls were not resolved and it produced no
  findings; it is not configured automatically.

## [0.1.4] - 2026-12-21

Commit: f8dcaed

### In short

Here come the checks on logic errors, the ones security scanners do not see.

- **Analysis**: results discarded by mistake, exact comparisons between decimal numbers, lists modified while iterating.
- **Analysis**: errors hidden by `except: pass`, dates without a time zone, lost asyncio tasks.
- **Tests**: on request it runs the project's test suite and reports the complex functions never tested.

### Added
- Built-in tool `logic`: discarded results of pure functions (`s.strip()` on its own),
  exact comparisons with decimal numbers, collections modified while iterating.
- Additional ruff rules: silent `try/except/pass` and `continue`, datetimes without a time
  zone, asyncio tasks not kept.
- Tool `tests` (optional, `[tests] enabled = true`): it runs the project's test suite with
  pytest and coverage; failed tests and complex functions never run by the tests become findings.

## [0.1.3] - 2026-12-21

Commit: a353283

### In short

The missing tools are installed with one command.

- **Tools**: `tcv setup` uses pip, winget or brew and asks for confirmation for each one.
- **Tools**: `--dry-run` shows the commands without running them; for those without a package there is the link.

### Added
- `tcv setup`: installs the missing tools with pip, winget (Windows) or brew (macOS),
  asking for confirmation for each one; options `--yes`, `--dry-run`, `--only`. Tools
  without an available package are listed with the link for manual installation.

## [0.1.2] - 2026-12-21

Commit: ce76a6f

### In short

Findings are reviewed only once: the verdict holds until the code changes.

- **Review**: `review.md` lists every finding with the code around it, ready to be judged.
- **Review**: false positives stay suppressed with the reason, confirmed ones show the proposed fix.
- **Report**: it says how many findings are left to review.

### Added
- Assisted review: `tcv scan --format review` produces `review.md` with every finding
  to review, its id and the code around it; `tcv review apply <verdetti.json>` saves the
  verdicts (`false_positive`, `confirmed`, `uncertain`, reason required, severity and
  fix optional) in `.tcv-reviews.json`.
- Later scans apply the verdicts until the reported code changes;
  HTML, JSON and SARIF reports show the verdict, the summary shows the findings to review.

## [0.1.1] - 2026-12-21

Commit: 8c6094b

### In short

From a collector of scanners to a complete tool: faster, with eight new tools and the comparison between scans.

- **Engine**: tools run in parallel; comparison with a previous scan, even if the code has moved.
- **Tools**: added shellcheck, hadolint, checkov, osv-scanner, pip-audit, eslint, cppcheck and golangci-lint.
- **Security**: bundled rules that follow external data to shell, `eval`, SQL and files.
- **Report**: SARIF and Markdown formats, code around every finding.
- **Configuration**: suppressions in the code with a required reason, thresholds in `.tcv.toml`, command `tcv init`.
- **Fixed**: clippy left a `Cargo.lock` in the analyzed project.

### Added
- Tools run in parallel (`--jobs`, default up to 4).
- Suppressions in the code: `# tcv: ignore[regola] motivo`, reason required.
- Comparison with a previous scan (`--baseline`): new / already present / resolved,
  not affected by moved lines; `--only-new` to block only new problems.
- SARIF 2.1.0 output and Markdown summary (`--format json,html,sarif,md`).
- Code around every finding in the report (never for secrets).
- Bundled Opengrep/Semgrep rules: taint on Python to shell, eval/exec/pickle/yaml,
  SQL text, file paths; requests without a timeout; TLS disabled.
- Cyclomatic complexity of Python functions (built-in tool).
- New tools: shellcheck, hadolint, checkov, osv-scanner, pip-audit, eslint,
  cppcheck, golangci-lint.
- Merging of the same vulnerabilities found by trivy, osv-scanner and pip-audit.
- Sections `[gate]` and `[complexity]` in `.tcv.toml`; command `tcv init`.
- Automatic releases from this file and script `scripts/bump_version.py`.

### Fixed
- clippy no longer leaves a `Cargo.lock` in the analyzed project.
- Tools that are not relevant are skipped before checking whether they are installed.

## [0.1.0] - 2026-12-21

Commit: 843aa2a

### In short

First version: it runs several scanners, removes the noise by looking at the project and gives a score weighted by severity.

- **Engine**: opengrep or semgrep, pysa, bandit, ruff, clippy, gitleaks, trivy and built-in checks.
- **Engine**: suppressed with the reason: rules for libraries not used, asserts in tests and hashes not used for security.
- **Report**: HTML and JSON, without duplicates between tools.

### Added
- First version: orchestrator of opengrep/semgrep, pysa, bandit, ruff, clippy,
  gitleaks, trivy and built-in supply chain checks.
- Context filters (rules for libraries not used, asserts in tests, weak hashes),
  deduplication between tools, score weighted by severity, JSON and HTML reports.
- CI on Linux, Windows and macOS.
