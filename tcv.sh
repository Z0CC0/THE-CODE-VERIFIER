#!/bin/sh
# THE CODE VERIFIER from the command line, without a window:  ./tcv.sh commands
DIR="$(cd "$(dirname "$0")" && pwd)"
PY="${TCV_PYTHON:-$(command -v python3 || command -v python)}"
PYTHONPATH="$DIR/src${PYTHONPATH:+:$PYTHONPATH}" PYTHONUTF8=1 TCV_TERMINALE=1 exec "$PY" -m tcv.cli "$@"
