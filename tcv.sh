#!/bin/sh
# THE CODE VERIFIER from the command line, without a window:  ./tcv.sh commands
DIR="$(cd "$(dirname "$0")" && pwd)"
# Same order as the window: the .venv next to this file, then TCV_PYTHON, then python3 or python.
if [ -x "$DIR/.venv/bin/python" ]; then
  PY="$DIR/.venv/bin/python"
elif [ -n "$TCV_PYTHON" ]; then
  PY="$TCV_PYTHON"
else
  PY="$(command -v python3 || command -v python)"
fi
if [ -z "$PY" ] || ! "$PY" -I -S -c 'import sys; sys.exit(0 if sys.version_info[:2] >= (3, 11) else 3)' >/dev/null 2>&1; then
  echo "tcv: serve Python 3.11 o piu' (\"${PY:-python3}\" manca o e' troppo vecchio): https://www.python.org/downloads/ oppure TCV_PYTHON=percorso/python" >&2
  echo "tcv: needs Python 3.11 or newer (\"${PY:-python3}\" is missing or too old): https://www.python.org/downloads/ or TCV_PYTHON=path/python" >&2
  exit 127
fi
# -P: the current folder does not go into sys.path (a json.py of the project would be imported instead of json).
PYTHONPATH="$DIR/src${PYTHONPATH:+:$PYTHONPATH}" PYTHONUTF8=1 TCV_TERMINALE=1 exec "$PY" -P -m tcv.cli "$@"
