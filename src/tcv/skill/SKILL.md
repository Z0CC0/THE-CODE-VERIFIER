---
name: the-code-verifier
description: THE CODE VERIFIER (tcv), the user's code analyzer. Use it when the user asks, in any language, to verify, check or analyze a project's code (security, vulnerabilities, secrets, dependencies, probable defects), to fix what it finds, to review the findings, to check all their projects with the dashboard, to check a program's command system, or when they mention THE CODE VERIFIER, TCV or "il verifier".
---

# THE CODE VERIFIER

THE CODE VERIFIER (TCV) runs many analysis tools (Opengrep, bandit, gitleaks, trivy, mypy...), removes the
noise with the project's context and gives two scores: security and probable defects. The state of each project is
in its files (`tcv-report/`, `.tcv-reviews.json`, `.tcv.toml`); it is driven from the terminal.

Always answer in the user's language, whatever language this page and the output of `tcv` are in.

## Where it is

- TCV's folder on this computer: `{RADICE}`
- Command: {COMANDO}
- If that command no longer works: try `tcv` (installed with pip), then the folders `Desktop\THE-CODE-VERIFIER` and
  `source\repos\THE-CODE-VERIFIER` of the user profile. If it is not there, suggest (asking first) downloading it:
  `git clone https://github.com/Z0CC0/THE-CODE-VERIFIER` onto the Desktop (public repository: it can be cloned
  without signing in), then `tcv.cmd claude installa` from the downloaded folder to update this file.
- It needs Python 3.11 or later; the core has no dependencies. The full manual of the commands:
  `{MANUALE}` (read it when you need a command not listed here).

Below, `tcv` stands for the command above. `<project>` is the folder of the project to verify (absolute).

## The actions

### «Verify the project»

```
tcv verifica <project> --no-installa
```

**Time**: a full verification often takes longer than the 2 minutes Claude Code's terminal gives a command (on a
large project even 5-10 minutes): run it in the background (`run_in_background`) and wait for the notification, or with a
longer timeout (up to 600000 ms). To check again only what you have changed,
`tcv scan <project> --changed` (the changes not yet committed) or `tcv scan <project> --files a.py,b.py`
are enough, and much faster.

Report in a few lines: the two scores (the security one with its word, if there is one: «partial» = it holds only for
a part of the code, «cannot be rated» = nobody looked at it, it is not «all good»; and the reason), how many new and resolved compared with the previous time, the 3-5 problems to
look at first (file:line and what), the useful tools that are missing, and the path of `tcv-report/report.html`.
If useful tools are missing, ask whether to install them (`tcv setup --dry-run` shows what it would do; then
`tcv setup --yes --only <names>`): it downloads programs, so only with the user's yes.

### «Verify and fix» / «fix it»

1. `tcv verifica <project> --no-installa`.
2. Safe automatic fixes: `tcv fix <project> --dry-run`, show the diff, then `tcv fix <project> --yes`
   (GitHub actions pinned to the SHA, `persist-credentials: false` in the checkouts without push, requirement versions,
   Docker image digests, vulnerable dependencies within the same major version). The «Not fixed» lines
   say what is left to do by hand: for a major version jump they also say which direct dependency the
   package comes from («fixed by updating svgo»). Report them to the user; do not update by hand without their yes.
3. Review: **you are the reviewer**, without API and without cost. Take the findings to review, most urgent first:
   ```
   tcv findings.list pending_review=true --limit 20 --data <project>
   tcv findings.read finding=<id> --data <project>
   ```
   Open the file and the surrounding code, follow where the data comes from, then record the verdict (reason required):
   ```
   tcv verdicts.add finding=<id> verdict=confirmed reason="..." reviewer=claude-code --data <project>
   ```
   `false_positive` only if the code proves that it is not a problem; `uncertain` if the context is missing. For many
   verdicts use a `run` script (one JSON per line, see AGENTS.md): if a step fails nothing is saved.
4. Fix in the code the `confirmed` ones, one at a time, with small changes.
5. Verify again: `tcv verifica <project> --no-installa` must show them as resolved, with no new problems.
6. Do not suppress a real problem to make it disappear: a suppression (`suppressions.add`) only for a false
   positive, with the real reason. No commits unless the user asks for them.

### «Check all my projects»

```
tcv progetti elenco
tcv progetti verifica --apri
```

`tcv progetti aggiungi <folder>` or `tcv progetti aggiungi github:Z0CC0/<name>` to add one. Report the
riskiest projects (first row of the dashboard) and the path of the dashboard. For one project,
`tcv projects.read project=<name> --json` gives in `data.commands` what to do (safe fixes, direct dependencies to
update by hand in `aggiornare_a_mano`, old TCV workflow in `ci_vecchia`, tools to install); for
GitHub projects the commands must be run on the user's copy, not on TCV's.

### «Put TCV in this project's CI»

```
tcv ci installa <project>
```

It writes `.github/workflows/tcv.yml`; then ask whether to commit and push (those are the user's steps). In private
repositories every run uses GitHub Actions minutes: say so.

### «Check the code while you work» / «install the Claude Code hook»

```
tcv claude hook install <project>
```

Only if the user asks for it, never on your own initiative. It adds to `<project>/.claude/settings.local.json` (with
`--scope user` to `~/.claude/settings.json`, all the projects) the hooks that after each of your edits check the
file with the fast tools and send back to you only the new flaws; at the end, once, the serious security ones
that remain. The other hooks and settings stay. When they arrive, fix them with small changes; a false alarm
is marked on the line (`tcv: ignore[<rule>] <reason>`), never to silence a real problem. `tcv claude hook status
<project>` says whether they are there, `tcv claude hook uninstall <project>` removes them.

### «Does it follow the command system?»

```
tcv scan <project> --only guida --format json,md --no-history
```

Then read the problems in `tcv-report/report.md`: each one cites the section of the guide (THE COMMAND v8, or the v7 GUIDA
for programs in Italian). With `TCV_COMMAND_CHECK=<path of conformance/check.py>` it uses THE COMMAND's official
check. For programs with an engine TCV never touches the person's running one: it uses a port of its own and, if
`conformance.json` describes it, a test engine on temporary data.

### What it can read

Besides source code (Python, JS/TS, Rust, Go, C/C++, Java, Kotlin, Swift, C#, PHP, Ruby, shell, the MQL of Expert
Advisors) TCV reads the compiled programs in the project (`binari`: protections, signature, dangerous functions; `capa`: the
machine code, files up to 10 MB), including the macOS ones (Mach-O), the archives in the repository (`archivi`: zip, jar,
tar.gz opened in memory; app manifests of `.apk` files and `Info.plist` of `.ipa` files), Kubernetes manifests and Helm charts
(`kube-linter`) and GitHub Actions workflows (`zizmor`). Generated or minified code and
known false alarms drop to info with the reason in the notes: read the notes before judging a finding.

### Questions about the findings

For questions about many findings («which files have the most security problems?») write a script and run it with
`tcv py question.py --data <project>`: it already has `sql(...)`, `conteggi(...)`, `peggiori(n)`, `mostra(righe)` and the
views `risultati`, `percorsi`, `verdetti`, `scansioni`, read-only (details in AGENTS.md).

### «Prepare the prompt» / «pass it to another chat»

`tcv prompt.list` lists the requests in four groups, with their fields; `tcv prompt.build activity=<id> --data
<project>` (or `project=<name>`) prints the ready prompt with the choices, paths, reports, commands and problems in compact form:
understand (`results`, `review`, `start`, `explain findings=<id>`, `question question="..."`), check (`recheck`,
`security`, `release`), fix (`fix`, `deps`, `simplify`, `fix_one findings=<id>`), improve (`tests`,
`ci_setup`, `handover`). Fields: `scope=all|security|bugs|deps|complexity`, `count=5|10|all`,
`mode=ask_first|proceed|list_only`, `after=recheck|commit|nothing`, `notes="..."`. The project in one sentence, with the
four numbers and the three worst problems: `tcv summary.read project=<name>`. The whole report to read or attach
is `tcv-report/report.pdf` (or `report.txt`).

## Rules

- A project that was downloaded or belongs to others: add `--untrusted` (it does not run its code).
- `tcv verifica --claude`, `tcv review auto` and `verdicts.auto` send the code to Anthropic and cost money: they are not
  needed here (you are the reviewer); use them only if the user asks for it.
- `--verifica-segreti` (trufflehog asks the services whether the secrets still work, so it sends them there),
  `tcv dast` (ZAP on a site, needs Docker) and `tcv fuzz` (runs the project's code, not on Windows): only if
  the user asks for it.
- Long outputs: `--json`, `--fields a,b`, `--limit n`.
- In PowerShell `$last` goes in single quotes; lists and objects are better with `--params-file`.
