"""Il lanciatore degli hook di Claude Code: `python -P <questo file> pre|post|stop [--seconds N]`.

Claude Code lo avvia in forma exec (command = python.exe, args = questo file e l'evento): niente shell, quindi niente
PYTHONPATH. Il file mette in sys.path la cartella che contiene il pacchetto `tcv` (come fa tcv.cmd) e passa a
`tcv claude hook run`. Con -P la cartella corrente, il progetto, non entra in sys.path: un `tcv/` o un `json.py` del
progetto non vengono importati al posto di quelli veri. Solo la libreria standard prima di quella riga.
"""

import sys
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from tcv.cli import main

    raise SystemExit(main(["claude", "hook", "run", *sys.argv[1:]]))
