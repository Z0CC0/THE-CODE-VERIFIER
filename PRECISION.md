# Precision

Italiano: [PRECISION.it.md](PRECISION.it.md)

How many real dangers THE CODE VERIFIER finds, and how many false alarms it gives, on 494 pieces of code whose answer is already known: 247 have a real danger, 247 are safe. Measured on version 1.2.2, 30 December 2026.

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
| the first 40 cases | 24 of 25 | 0 of 15 | 96 |
| the added cases | 44 of 44 | 0 of 47 | 100 |
| the blind cases | 173 of 175 | 0 of 185 | 99 |
| other languages | 3 of 3 | - | - |
| **all together** | 244 of 247 | 0 of 247 | 99 |

| Kind of danger | Dangers found | False alarms |
|---|---|---|
| access | 3 of 4 | 0 of 2 |
| encryption | 3 of 3 | 0 of 4 |
| code | 23 of 23 | 0 of 24 |
| commands | 36 of 36 | 0 of 31 |
| regular expressions | 6 of 6 | 0 of 6 |
| addresses | 28 of 28 | 0 of 27 |
| templates | 6 of 6 | 0 of 6 |
| objects | 2 of 2 | 0 of 1 |
| pages | 28 of 28 | 0 of 31 |
| paths | 37 of 37 | 0 of 40 |
| redirects | 20 of 22 | 0 of 23 |
| deserialization | 6 of 6 | 0 of 6 |
| sql | 46 of 46 | 0 of 46 |

| Tool | Dangers found | Found only by it | False alarms |
|---|---|---|---|
| `bandit` | 53 | 1 | 0 |
| `crittografia` | 3 | 1 | 0 |
| `flow` | 116 | 46 | 0 |
| `flow-js` | 106 | 48 | 0 |
| `opengrep` | 134 | 9 | 0 |
| `redos` | 2 | 2 | 0 |
| `web` | 12 | 2 | 0 |

A case can be found by more than one tool: the rows of the last table do not add up.

Earlier versions, on the same 494 cases and with the same tools:

| Version | Dangers found | False alarms | Score |
|---|---|---|---|
| 1.2.0 | 203 of 247 | 110 of 247 | 38 |
| 1.2.1 | 203 of 247 | 19 of 247 | 74 |
| 1.2.2 | 244 of 247 | 0 of 247 | 99 |

And on the 374 cases that were already there before this version:

| Version | Dangers found | False alarms | Score |
|---|---|---|---|
| 1.2.0 | 166 of 187 | 83 of 187 | 44 |
| 1.2.1 | 166 of 187 | 2 of 187 | 88 |
| 1.2.2 | 186 of 187 | 0 of 187 | 99 |

## Built-in checks only

Without installing anything. JavaScript and TypeScript are hardly read here: they need `flow-js` or Opengrep.

| Cases | Dangers found | False alarms | Score |
|---|---|---|---|
| the first 40 cases | 12 of 25 | 0 of 15 | 48 |
| the added cases | 28 of 44 | 1 of 47 | 62 |
| the blind cases | 92 of 175 | 0 of 185 | 53 |
| other languages | 0 of 3 | - | - |
| **all together** | 132 of 247 | 1 of 247 | 53 |

| Kind of danger | Dangers found | False alarms |
|---|---|---|
| access | 2 of 4 | 0 of 2 |
| encryption | 3 of 3 | 0 of 4 |
| code | 12 of 23 | 0 of 24 |
| commands | 19 of 36 | 0 of 31 |
| regular expressions | 4 of 6 | 0 of 6 |
| addresses | 13 of 28 | 0 of 27 |
| templates | 4 of 6 | 0 of 6 |
| objects | 0 of 2 | 0 of 1 |
| pages | 13 of 28 | 0 of 31 |
| paths | 20 of 37 | 0 of 40 |
| redirects | 16 of 22 | 1 of 23 |
| deserialization | 3 of 6 | 0 of 6 |
| sql | 23 of 46 | 0 of 46 |

| Tool | Dangers found | Found only by it | False alarms |
|---|---|---|---|
| `crittografia` | 3 | 3 | 0 |
| `flow` | 115 | 115 | 0 |
| `redos` | 2 | 2 | 0 |
| `web` | 12 | 12 | 1 |

## The number closest to reality

The numbers above are better than what you see on code never seen before, because the mistakes that were found were then fixed, while looking at these cases. The "blind" cases were written, in several rounds, by an AI that had not seen TCV's checks. The numbers of the **first** time, before any fix, count more. Up to 1.2.1:

| Group | Dangers found, 1.2.0 and after | False alarms, 1.2.0 | False alarms, the first time |
|---|---|---|---|
| first, 70 cases | 33 of 35 | 19 of 35 | 7 of 35 |
| second, 90 cases | 31 of 40 | 17 of 50 | 6 of 50 |
| third, 80 cases | 33 of 40 | 18 of 40 | 8 of 40 |
| fourth, 80 cases kept closed | 25 of 40 | 18 of 40 | 9 of 40 |
| **together** | 122 of 155 | 72 of 165 | 30 of 165 |

The fourth group is the hardest: whoever fixed TCV never saw it, 28 of its 40 dangers have a check that looks enough and is not, and its cases are not in the repository, so they can be used again.

For 1.2.2 two more groups were written, half in Python and half in JavaScript and TypeScript: 43 of their 60 dangers have a check that looks enough and is not. The fifth was used to fix TCV. The sixth stayed closed until the fixes were finished, and was opened only once:

| Group | Dangers found, 1.2.1 | False alarms, 1.2.1 | Dangers found, 1.2.2 the first time | False alarms, 1.2.2 the first time |
|---|---|---|---|---|
| fifth, 60 cases used for fixing | 20 of 30 | 9 of 30 | - | - |
| sixth, 60 cases kept closed | 17 of 30 | 7 of 30 | 27 of 30 | 4 of 30 |

After that first time the causes of the seven mistakes in the sixth group were fixed too: that is why its numbers in the tables above are better.

The fourth group, which is still closed, was counted again when 1.2.2 was finished: 36 of 40 dangers found (they were 25) and 4 of 40 false alarms (they were 9).

On new code, then, expect about one false alarm every nine safe spots, not zero, and at least one in ten of the dangers written to deceive is missed. They are small groups: with 70 dangers and 70 safe spots, a few cases more or less are normal.

## What this measure does not say

- The cases are small, almost always a single file. In a large program data travels further and TCV misses more.
- We wrote them, and many were looked at while fixing. The blind ones are blind only the first time.
- Half dangerous and half safe is not the proportion of a real project, where safe spots are many more: there false alarms weigh more than here.
- They cover Python and JavaScript/TypeScript; for other languages there are only three cases, all dangerous. They do not measure secrets, dependencies, configurations or quality.
- Three dangers are still not found: a record read without checking whose it is (`idor.py`), an open redirect in a server that only answers this computer (`uscite.py`: it is in the report, but with low severity), an address with a backslash (`campagne.py`, see the last point). With the built-in checks only, more are missed: the list is in `attesi.json`.
- Opengrep's rules come from its catalogue and change over time: with another version the numbers can move by a few cases. These were made with Semgrep's engine, which TCV uses when Opengrep is not there.
- A site checked against a list is considered safe even if the address is then used just as it arrived. Some programs read a badly written address (with a backslash) differently from the code that checks it: rebuilding it from the checked site is safer.
