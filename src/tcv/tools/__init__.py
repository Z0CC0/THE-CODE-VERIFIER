from tcv.tools.bandit import Bandit
from tcv.tools.base import Tool, ToolFailure
from tcv.tools.clippy import Clippy
from tcv.tools.complexity import Complexity
from tcv.tools.dependencies import Dependencies
from tcv.tools.extra import (Checkov, Cppcheck, ESLint, GolangciLint, Hadolint, OsvScanner,
                             PipAudit, ShellCheck)
from tcv.tools.gitleaks import Gitleaks
from tcv.tools.flow import Flow
from tcv.tools.logic import Logic
from tcv.tools.tests_runner import Tests
from tcv.tools.pysa import Pysa
from tcv.tools.pytypes import Mypy, Vulture
from tcv.tools.ruff import Ruff
from tcv.tools.secrets import Secrets
from tcv.tools.semgrep import Opengrep
from tcv.tools.supplychain import SupplyChain
from tcv.tools.trivy import Trivy


def all_tools() -> list[Tool]:
    return [
        # code (SAST)
        Opengrep(), Pysa(), Bandit(), Ruff(), Mypy(), Vulture(), Clippy(), ESLint(), Cppcheck(), GolangciLint(),
        ShellCheck(),
        # secrets, dependencies, infrastructure
        Gitleaks(), Trivy(), OsvScanner(), PipAudit(), Checkov(), Hadolint(),
        # built-in
        Secrets(), Flow(), SupplyChain(), Dependencies(), Complexity(), Logic(),
        # project test suite (opt-in)
        Tests(),
    ]


__all__ = ["Tool", "ToolFailure", "all_tools"]
