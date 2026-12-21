from tcv.tools.bandit import Bandit
from tcv.tools.base import Tool, ToolFailure
from tcv.tools.clippy import Clippy
from tcv.tools.gitleaks import Gitleaks
from tcv.tools.pysa import Pysa
from tcv.tools.ruff import Ruff
from tcv.tools.semgrep import Opengrep
from tcv.tools.supplychain import SupplyChain
from tcv.tools.trivy import Trivy


def all_tools() -> list[Tool]:
    return [Opengrep(), Pysa(), Bandit(), Ruff(), Clippy(), Gitleaks(), Trivy(), SupplyChain()]


__all__ = ["Tool", "ToolFailure", "all_tools"]
