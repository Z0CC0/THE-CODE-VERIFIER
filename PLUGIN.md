# Adding a tool to THE CODE VERIFIER

A tool can be added without touching TCV's code, in two ways:

| Way | For whom | What is needed |
|---|---|---|
| **TOML declaration** (this guide) | any program that writes its findings in SARIF or in a simple JSON | a `.toml` file of a few lines |
| Python package with the `tcv.tools` entry point | those who want to write the adapter in Python (a subclass of `tcv.tools.Tool`) | a package installed in the same environment as TCV, see `plugin_tools` in `src/tcv/tools/__init__.py` |

The added tool behaves like the built-in ones: it appears in `tcv tools`, it is chosen with `--only` or turned off with `[scan] disable`, its findings go into the report, the scores, the comparison with the previous scan, the review and the suppressions (`# tcv: ignore[regola] motivo`).

## Where the declaration goes

- **In TCV's plugins folder**: it applies to all projects. It is `plugin` inside TCV's folder: `%USERPROFILE%\.the-code-verifier\plugin` on Windows, `~/Library/Application Support/THE-CODE-VERIFIER/plugin` on macOS, `~/.local/share/the-code-verifier/plugin` on Linux (with `TCV_HOME` set: `$TCV_HOME/plugin`; `TCV_PLUGIN_DIR` moves it wherever you want). One `.toml` file per tool, next to any scripts. It is like installing a program: put there only what you trust.
- **In the project**, in `.tcv.toml`, as `[[plugin]]`: it applies only to that project. Since it runs a command chosen by the project, **with `--untrusted` the declaration is ignored** (the tool appears as skipped) and it always counts as "runs project code".

## The working example

In `esempi/plugin/` there is a complete plugin: it reports forgotten debug statements (`breakpoint()`, `pdb.set_trace()`, `debugger;`, `console.log`). To try it:

```bash
# Windows (PowerShell): the plugins folder
mkdir "$env:USERPROFILE\.the-code-verifier\plugin"
copy esempi\plugin\* "$env:USERPROFILE\.the-code-verifier\plugin\"
tcv tools                                  # debug-rimasti appears
tcv scan C:\percorso\progetto --only debug-rimasti
```

The declaration (`esempi/plugin/debug-rimasti.toml`):

```toml
nome = "debug-rimasti"
descrizione = "Debug statements left in the code (breakpoint, pdb, debugger, console.log)"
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

The script (`esempi/plugin/debug_rimasti.py`, standard library only) reads the list of files, searches the lines and writes the findings in the simple JSON; with `--sarif` it writes SARIF 2.1.0.

## The keys

| Key | Required | What it means |
|---|---|---|
| `nome` | yes | name of the tool: lowercase letters, digits and hyphens, at most 40 (e.g. `todo-check`). It cannot be the name of a tool that already exists |
| `comando` | yes | the program and its arguments, as a list. It is run in the project's folder, without a shell |
| `formato` | | `sarif` (default) or `json` |
| `uscita` | | `stdout` (default: the findings are what the command prints) or `file` (the command writes them to `{uscita}`) |
| `quando` | | globs of the files it concerns (`["*.go"]`): if the project has none of them the tool is skipped, and `{elenco}` contains only those. Empty = always |
| `descrizione` | | one line for `tcv tools` |
| `categoria` | | for the findings that do not state it: `security`, `secret`, `dependency`, `supply-chain`, `bug` (default), `quality` |
| `gravita` | | for the findings that do not state it: `critical`, `high`, `medium` (default), `low`, `info` |
| `timeout` | | maximum seconds (default 600; the limit of `[scan] timeout` also applies) |
| `codici_ok` | | exit codes that mean "it finished" (default `[0, 1]`: many tools exit with 1 when they find something). Any other code = failed tool, never "no problems" |
| `esegue_codice_del_progetto` | | `true` if the command loads or runs project code (build scripts, plugins, tests): with `--untrusted` it is skipped. For the `[[plugin]]` entries of `.tcv.toml` it is always true |
| `cache` | | `true` if with the same files the result is the same (no network, no database that changes): TCV can reuse it |
| `installa` | | the hint shown when the program is not there (e.g. `go install github.com/securego/gosec/v2/cmd/gosec@latest`) |

Placeholders in the arguments of `comando`:

| Placeholder | Becomes |
|---|---|
| `{cartella}` | the project's folder |
| `{uscita}` | a temporary file to write the findings to (with `uscita = "file"`) |
| `{elenco}` | a text file with the paths to look at, one per line, relative to the project (only those of `quando`; with `--changed` only the changed ones) |
| `{plugin}` | the folder of the `.toml` file (only in TCV's plugins folder) |
| `{python}` | the Python interpreter that runs TCV |

An error in the declaration does not break the scans: the tool appears as failed (`plugin-<file name>`) with the error to fix. An error in a `[[plugin]]` of `.tcv.toml` instead makes the configuration invalid, like any other wrong key (`tcv config .` says what to fix).

## The formats

**SARIF 2.1.0**: TCV reads `runs[].results[]`: `ruleId`, `level` (`error` = high, `warning` = medium, `note` = low, `none` = info; or the `severity` property of the finding or of the rule, which wins), `message.text`, the first `locations[].physicalLocation` (`artifactLocation.uri` relative to the project or `file://`, `region.startLine`). The CWEs are taken from the rule's id, from the `tags` (`external/cwe/cwe-79`) and from the rule's `relationships`; the category from the `category` property.

**Simple JSON**: a list of findings, or `{"results": [...]}`:

```json
{"results": [
  {"path": "src/app.py", "line": 12, "rule": "pdb", "message": "pdb.set_trace() stops the program",
   "severity": "medium", "category": "bug", "cwe": "CWE-489"}
]}
```

`path` (relative to the project, or absolute inside the project) and `message` are needed; `line`, `rule`, `severity`, `category`, `cwe` (text or list) and `confidence` can be left out. A finding without a message is skipped. The Italian names work too (`percorso`, `riga`, `regola`, `messaggio`, `gravita`, `categoria`).

## A real program in SARIF

Many tools already write SARIF. For example gosec (Go), in TCV's plugins folder (`gosec.toml`):

```toml
nome = "gosec-sarif"
descrizione = "gosec with its own rules, in SARIF"
comando = ["gosec", "-fmt", "sarif", "-out", "{uscita}", "-quiet", "./..."]
formato = "sarif"
uscita = "file"
quando = ["*.go"]
categoria = "security"
codici_ok = [0, 1]
installa = "go install github.com/securego/gosec/v2/cmd/gosec@latest"
```

(This is an example to adapt: TCV already has gosec inside golangci-lint.)

## In the project

```toml
# .tcv.toml
[[plugin]]
nome = "regole-interne"
descrizione = "The team's checks"
comando = ["python", "strumenti/controlli.py", "--sarif", "{cartella}"]
formato = "sarif"
quando = ["*.py"]
```

The command runs only if the project is trusted; `tcv config .` shows the declared plugins.
