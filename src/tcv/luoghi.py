"""Dove THE CODE VERIFIER tiene i suoi file: strumenti scaricati, progetti seguiti, cache.

Una sola variabile, TCV_HOME, sposta tutto in una cartella scelta (utile per esempio dentro
l'app di Claude, che su Windows tiene AppData in una copia privata: con TCV_HOME su una
cartella normale i file si vedono anche dal terminale). Le variabili piu' precise
(TCV_TOOLS_DIR, TCV_PROGETTI_DIR, TCV_CACHE_DIR) vincono su TCV_HOME.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path


def _dati_di_sistema() -> Path:
    if sys.platform.startswith("win"):
        return Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / "THE-CODE-VERIFIER"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "THE-CODE-VERIFIER"
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "the-code-verifier"


def base() -> Path:
    """La cartella di THE CODE VERIFIER: TCV_HOME se impostata, altrimenti quella del sistema."""
    if os.environ.get("TCV_HOME"):
        return Path(os.environ["TCV_HOME"]).expanduser()
    return _dati_di_sistema()


def strumenti() -> Path:
    if os.environ.get("TCV_TOOLS_DIR"):
        return Path(os.environ["TCV_TOOLS_DIR"]).expanduser()
    return base() / "strumenti"


def progetti() -> Path:
    if os.environ.get("TCV_PROGETTI_DIR"):
        return Path(os.environ["TCV_PROGETTI_DIR"]).expanduser()
    return base() / "progetti"


def cache() -> Path:
    if os.environ.get("TCV_CACHE_DIR"):
        return Path(os.environ["TCV_CACHE_DIR"]).expanduser()
    if os.environ.get("TCV_HOME"):
        return base() / "cache"
    if sys.platform.startswith("win"):
        return _dati_di_sistema() / "cache"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "THE-CODE-VERIFIER"
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "the-code-verifier"
