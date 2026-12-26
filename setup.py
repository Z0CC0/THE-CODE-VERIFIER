"""Solo per una cosa: mettere AGENTS.md (il manuale dei comandi, che THE COMMAND vuole nella radice del repository)
anche dentro il pacchetto installato con pip, come `tcv/AGENTS.md`: cosi' `tcv --help`, la skill di Claude Code e
`prompt.build` lo indicano anche senza la cartella del repository. Tutto il resto della configurazione e' in
pyproject.toml. Con `pip install -e .` (consigliato) non serve: TCV legge quello della radice."""

import shutil
from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py

RADICE = Path(__file__).resolve().parent


class BuildPy(build_py):
    def run(self):
        super().run()
        if getattr(self, "editable_mode", False):
            return
        dest = Path(self.build_lib) / "tcv" / "AGENTS.md"
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(RADICE / "AGENTS.md", dest)


setup(cmdclass={"build_py": BuildPy})
