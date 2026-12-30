# THE CODE VERIFIER for VS Code

Shows THE CODE VERIFIER's (`tcv`) warnings in the editor: underlines and the Problems panel.
Each warning carries the code `<tool>/<rule>` and, when TCV knows it, the data path
from the input to the dangerous spot (in the related information).

The extension speaks English, or Italian if your VS Code is in Italian. The text of the warnings is in the
language chosen in TCV.

## What it needs

TCV, in one of these ways:

- `tcv` on the PATH (installed with pip): there is nothing to set;
- the TCV repository, downloaded and used with `tcv.cmd`: the extension finds `tcv.cmd` by itself on the PATH, in
  `Desktop\THE-CODE-VERIFIER`, in `source\repos\THE-CODE-VERIFIER` or in the folder written in the Claude Code
  skill (`tcv claude installa`); elsewhere, `tcv.comando` = the full path of `tcv.cmd`;
- a Python environment where TCV is installed: `tcv.comando` = its python, `tcv.argomenti` = `["-m", "tcv"]`.

The extension starts programs without a shell, on purpose, so a file name can never become a command.
That is why `tcv.cmd` is not executed: the extension does what it does (the python of the `.venv` next to it, then `TCV_PYTHON`,
then python from the PATH, with `-P -m tcv.cli` and `PYTHONPATH` pointing to its `src` folder). Other `.cmd`,
`.bat` and `.ps1` scripts do not start. If TCV is not found, the message says where it looked and what to set; the
*THE CODE VERIFIER* channel writes which TCV it uses.

## Manual installation

1. In the Extensions view: `...` menu → *Install from VSIX...* → choose `the-code-verifier-0.1.0.vsix`.
2. Or from the terminal: `code --install-extension the-code-verifier-0.1.0.vsix`.

## Commands

- **TCV: verify the open file**: with all the tools (or `tcv.strumenti`)
- **TCV: verify the changed files**: the files not yet committed (`--changed`), in every open folder
- **TCV: verify the whole project**: the full verification, it can take minutes
- **TCV: clear the warnings**

With `tcv.alSalvataggio` on, every saved file is verified by itself: only that file (`--files`) and only
the fast tools, the same as the commit hook, with the Opengrep rules bundled with TCV (no
downloads): a few seconds. A new save cancels the previous verification of the same file if it is still running. The *THE CODE VERIFIER* output channel shows
the command that was run and TCV's errors.

## Settings

- `tcv.alSalvataggio` (yes): verification on save.
- `tcv.comando` (`tcv`): the program to run, the path of `tcv.cmd` or that of a python.
- `tcv.argomenti` (`[]`): arguments before `scan`, e.g. `["-m", "tcv"]`.
- `tcv.strumenti` (empty = all): the tools of the commands, passed to `--only`.
- `tcv.strumentiAlSalvataggio` (empty = the fast ones): the tools of the verification on save.
- `tcv.nonFidato` (no): adds `--untrusted`, that is, no tool runs project code.
- `tcv.gravitaMinima` (`low`): `critical` and `high` become errors, `medium` warnings, `low` information,
  `info` hints.
- `tcv.barraDiStato` (yes): number of warnings in the status bar.

In a workspace that VS Code considers untrusted, TCV always runs with `--untrusted` and the values
of `tcv.comando`, `tcv.argomenti` and `tcv.nonFidato` written in the folder are ignored.

`tcv` is looked for only in the absolute folders of the PATH and in the places listed above (never in the open folder) and starts
from a temporary folder, not from the project's: a `tcv.exe` placed in the project does not start, and with
`python -m tcv` the project's modules are not imported.

## Building it again

```
npm ci --ignore-scripts
npm run collaudo
npm run pacchetto
```
