#!/bin/sh
# THE CODE VERIFIER dalla riga di comando, senza finestra:  ./tcv.sh commands
DIR="$(cd "$(dirname "$0")" && pwd)"
PY="${TCV_PYTHON:-$(command -v python3 || command -v python)}"
PYTHONPATH="$DIR/src${PYTHONPATH:+:$PYTHONPATH}" PYTHONUTF8=1 exec "$PY" -m tcv.cli "$@"
