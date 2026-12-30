# Precision

Italiano: [PRECISION.it.md](PRECISION.it.md)

How many real dangers THE CODE VERIFIER finds, and how many false alarms it gives, on 374 pieces of code whose answer is already known: 187 have a real danger, 187 are safe. Measured on version 1.2.1, 29 December 2026.

The numbers can be redone with one command, from the repository folder:

```
python tests/misura/misura.py                   # built-in checks only, nothing to install
python tests/misura/misura.py --con opengrep    # also Opengrep, bandit and the JavaScript reader
```

The cases are in `tests/misura/casi/`, the right answer of each one in `tests/misura/verita.json`, the expected numbers in `tests/misura/attesi.json`. At every change the count is redone on GitHub, and if even a single case gets worse the check fails.

## How it is counted

- A case is reported if it has at least one active security finding of medium severity or higher. Informational ones do not count: they stay in the report with the note that says why they were lowered.
- **Dangers found**: the dangerous cases that are reported. **False alarms**: the safe cases that are reported anyway.
- **Score**: the percentage of dangers found minus the percentage of false alarms. 100 is perfect; a tool that reports everything, or nothing, gets 0.
- `server-aperti` (a server listening on the whole network) only counts in the cases about that: it is right, but it says nothing about the query or the file of the case.

## With Opengrep, bandit and the JavaScript reader

| Cases | Dangers found | False alarms | Score |
|---|---|---|---|
| the first 40 cases | 22 of 25 | 0 of 15 | 88 |
| the added cases | 44 of 44 | 0 of 47 | 100 |
| the blind cases | 97 of 115 | 2 of 125 | 83 |
| other languages | 3 of 3 | - | - |
| **all together** | 166 of 187 | 2 of 187 | 88 |

| Kind of danger | Dangers found | False alarms |
|---|---|---|
| access | 3 of 4 | 0 of 2 |
| encryption | 3 of 3 | 0 of 4 |
| code | 17 of 17 | 1 of 18 |
| commands | 28 of 30 | 0 of 25 |
| addresses | 18 of 22 | 1 of 21 |
| objects | 1 of 2 | 0 of 1 |
| pages | 18 of 22 | 0 of 25 |
| paths | 27 of 31 | 0 of 34 |
| redirects | 14 of 16 | 0 of 17 |
| sql | 37 of 40 | 0 of 40 |

| Tool | Dangers found | Found only by it | False alarms |
|---|---|---|---|
| `bandit` | 46 | 2 | 0 |
| `crittografia` | 3 | 1 | 0 |
| `flow` | 63 | 20 | 1 |
| `flow-js` | 65 | 20 | 1 |
| `opengrep` | 114 | 20 | 1 |
| `web` | 9 | 0 | 0 |

A case can be found by more than one tool: the rows of the last table do not add up.

Version 1.2.0, on the same 374 cases and with the same tools: the same 166 dangers, 83 false alarms of 187, score 44.

## Built-in checks only

Without installing anything. JavaScript and TypeScript are hardly read here: they need `flow-js` or Opengrep.

| Cases | Dangers found | False alarms | Score |
|---|---|---|---|
| the first 40 cases | 12 of 25 | 0 of 15 | 48 |
| the added cases | 23 of 44 | 1 of 47 | 50 |
| the blind cases | 40 of 115 | 1 of 125 | 34 |
| other languages | 0 of 3 | - | - |
| **all together** | 75 of 187 | 2 of 187 | 39 |

| Kind of danger | Dangers found | False alarms |
|---|---|---|
| access | 2 of 4 | 0 of 2 |
| encryption | 3 of 3 | 0 of 4 |
| code | 6 of 17 | 0 of 18 |
| commands | 12 of 30 | 0 of 25 |
| addresses | 4 of 22 | 1 of 21 |
| objects | 0 of 2 | 0 of 1 |
| pages | 6 of 22 | 0 of 25 |
| paths | 13 of 31 | 0 of 34 |
| redirects | 11 of 16 | 1 of 17 |
| sql | 18 of 40 | 0 of 40 |

| Tool | Dangers found | Found only by it | False alarms |
|---|---|---|---|
| `crittografia` | 3 | 3 | 0 |
| `flow` | 63 | 63 | 1 |
| `web` | 9 | 9 | 1 |

## The number closest to reality

The numbers above are better than what you see on code never seen before, because the false alarms that were found were then fixed. The "blind" cases were written, in three rounds, by an AI that had not seen TCV's checks. The numbers of the **first** time, before any fix, count more:

| Group | Dangers found, 1.2.0 and after | False alarms, 1.2.0 | False alarms, the first time |
|---|---|---|---|
| first, 70 cases | 33 of 35 | 19 of 35 | 7 of 35 |
| second, 90 cases | 31 of 40 | 17 of 50 | 6 of 50 |
| third, 80 cases | 33 of 40 | 18 of 40 | 8 of 40 |
| fourth, 80 cases kept closed | 25 of 40 | 18 of 40 | 9 of 40 |
| **together** | 122 of 155 | 72 of 165 | 30 of 165 |

The fourth group is the hardest: whoever fixed TCV never saw it, 28 of its 40 dangers have a check that looks enough and is not, and its cases are not in the repository, so they can be used again.

On new code, then, expect about one false alarm every five or six safe spots, not one every hundred, and more than one in three of the dangers written to deceive is missed.

## What this measure does not say

- The cases are small, almost always a single file. In a large program data travels further and TCV misses more.
- We wrote them, and many were looked at while fixing. The blind ones are blind only the first time.
- Half dangerous and half safe is not the proportion of a real project, where safe spots are many more: there false alarms weigh more than here.
- They cover Python and JavaScript/TypeScript; for other languages there are only three cases, all dangerous. They do not measure secrets, dependencies, configurations or quality.
- Three dangers of the first 40 are still not found: a record read without checking whose it is (`idor.py`), a search in a document database (`nosql.js`), two objects merged deeply (`unione_profonda.js`). The other missed ones are listed in `attesi.json`.
- Opengrep's rules come from its catalogue and change over time: with another version the numbers can move by a few cases. These were made with Semgrep's engine, which TCV uses when Opengrep is not there.
- A site checked against a list is considered safe even if the address is then used just as it arrived. Some programs read a badly written address (with a backslash) differently from the code that checks it: rebuilding it from the checked site is safer.
