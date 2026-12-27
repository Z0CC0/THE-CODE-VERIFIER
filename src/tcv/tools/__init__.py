import re
from importlib.metadata import entry_points

from tcv.tools.actionlint import Actionlint
from tcv.tools.agenti import Agenti
from tcv.tools.compose import Compose
from tcv.tools.archivi import Archivi
from tcv.tools.bandit import Bandit
from tcv.tools.binari import Binari
from tcv.tools.capa import Capa
from tcv.tools.base import Tool, ToolFailure
from tcv.tools.clippy import Clippy
from tcv.tools.complexity import Complexity
from tcv.tools.configurazioni import Configurazioni
from tcv.tools.copertura import Copertura
from tcv.tools.crittografia import Crittografia
from tcv.tools.csharp import CSharp
from tcv.tools.electron import Electron
from tcv.tools.dependencies import Dependencies
from tcv.tools.discord import Discord
from tcv.tools.extra import (Checkov, Cppcheck, ESLint, GolangciLint, Hadolint, OsvScanner,
                             PipAudit, ShellCheck)
from tcv.tools.flow import Flow
from tcv.tools.flow_js import FlowJS
from tcv.tools.gitleaks import Gitleaks
from tcv.tools.guida import Guida
from tcv.tools.jscpd import Jscpd
from tcv.tools.kubelinter import KubeLinter
from tcv.tools.languages import (PMD, Brakeman, Dotnet, Flawfinder, PHPStan, Psalm, RuboCop,
                                 SpotBugs)
from tcv.tools.log import Log
from tcv.tools.logic import Logic
from tcv.tools.lychee import Lychee
from tcv.tools.mobile import Detekt, SwiftLint
from tcv.tools.mql import Mql
from tcv.tools.mutazioni import Mutazioni
from tcv.tools.powershell import PowerShell, PSScriptAnalyzer
from tcv.tools.pysa import Pysa
from tcv.tools.redos import Redos
from tcv.tools.pytypes import Mypy, Pyright, Vulture
from tcv.tools.ruff import Ruff
from tcv.tools.rust import Rust
from tcv.tools.server import ServerAperti
from tcv.tools.secrets import Secrets
from tcv.tools.semgrep import Opengrep
from tcv.tools.semplifica import Semplifica
from tcv.tools.squawk import Squawk
from tcv.tools.supabase import Supabase
from tcv.tools.supplychain import SupplyChain
from tcv.tools.tauri import Tauri
from tcv.tools.tests_runner import Tests
from tcv.tools.testo import Testo
from tcv.tools.workflow import Workflow
from tcv.tools.todo import Todo
from tcv.tools.trading import Trading
from tcv.tools.trivy import Trivy, TrivyImmagini
from tcv.tools.trufflehog import Trufflehog
from tcv.tools.typescript import Tsc
from tcv.tools.web import Web
from tcv.tools.zizmor import Zizmor

PLUGIN_GROUP = "tcv.tools"
_NAME = re.compile(r"[a-z][a-z0-9-]{0,39}")


class PluginError(Exception):
    """An installed plugin does not provide a valid tool."""


def builtin_tools() -> list[Tool]:
    return [
        # code (SAST)
        Opengrep(), Pysa(), Bandit(), Ruff(), Mypy(), Pyright(), Vulture(), Clippy(), ESLint(), Cppcheck(),
        Flawfinder(), GolangciLint(), ShellCheck(), PMD(), SpotBugs(), PHPStan(), Psalm(), RuboCop(),
        Brakeman(), Dotnet(), SwiftLint(), Detekt(), Tsc(), Jscpd(), Actionlint(), PSScriptAnalyzer(), Squawk(),
        Lychee(),
        # secrets, dependencies, infrastructure
        Gitleaks(), Trivy(), OsvScanner(), PipAudit(), Checkov(), Hadolint(), Capa(), Zizmor(), KubeLinter(),
        # on request: they contact services (secrets sent to be verified) or need Docker
        Trufflehog(), TrivyImmagini(),
        # built-in
        Secrets(), Flow(), FlowJS(), SupplyChain(), Dependencies(), Complexity(), Logic(), Mql(), Binari(), Redos(),
        Configurazioni(), Electron(), PowerShell(), CSharp(), Trading(), Rust(), ServerAperti(), Supabase(), Tauri(),
        Discord(), Web(), Crittografia(), Guida(), Archivi(), Todo(), Copertura(), Agenti(), Testo(),
        Compose(), Workflow(), Log(), Semplifica(),
        # project test suite (opt-in)
        Tests(), Mutazioni(),
    ]


def plugin_tools(taken: set[str]) -> list[Tool]:
    """Tools from installed packages that declare the `tcv.tools` entry point.

    A plugin is Python code that runs inside THE CODE VERIFIER: install only
    plugins you trust. In pyproject.toml of the plugin:

        [project.entry-points."tcv.tools"]
        mytool = "my_package.module:MyTool"
    """
    out = []
    for point in sorted(entry_points(group=PLUGIN_GROUP), key=lambda p: p.name):
        try:
            loaded = point.load()
            tool = loaded() if isinstance(loaded, type) else loaded
        except Exception as exc:
            raise PluginError(f"plugin {point.name!r}: non caricabile ({exc})") from exc
        if not isinstance(tool, Tool):
            raise PluginError(f"plugin {point.name!r}: deve fornire una sottoclasse di tcv.tools.Tool")
        if not _NAME.fullmatch(tool.name or ""):
            raise PluginError(f"plugin {point.name!r}: nome non valido {tool.name!r} "
                              "(minuscole, cifre e trattini)")
        if tool.name in taken:
            raise PluginError(f"plugin {point.name!r}: il nome {tool.name!r} e' gia' usato")
        taken.add(tool.name)
        out.append(tool)
    return out


def all_tools() -> list[Tool]:
    """Gli strumenti interni, quelli dei pacchetti installati (entry point) e quelli dichiarati in TOML
    (cartella dei plugin di TCV e [[plugin]] del progetto di cui si e' appena letta la configurazione)."""
    from tcv.tools.esterni import strumenti as esterni

    tools = builtin_tools()
    presi = {t.name for t in tools}
    tools += plugin_tools(presi)
    return tools + esterni(presi)


__all__ = ["PluginError", "Tool", "ToolFailure", "all_tools", "builtin_tools"]
