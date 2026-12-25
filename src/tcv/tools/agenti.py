"""Strumento interno `agenti`: i file che dicono a un assistente AI cosa puo' fare (Claude Code, server MCP, VS Code).

Chi apre il progetto con un assistente AI eredita queste impostazioni: un permesso troppo largo o un comando
scritto li' vale per chiunque cloni il repository. Si guarda:

- `.claude/settings.json` e `settings.local.json`: `defaultMode: bypassPermissions` (nessuna conferma),
  `enableAllProjectMcpServers` (ogni server di `.mcp.json` parte senza chiedere), permessi `Bash`/`Bash(*)` che
  approvano ogni comando, `ANTHROPIC_BASE_URL` o un proxy che mandano richieste, codice e chiave a un altro server;
- gli hook (nelle impostazioni e in `hooks/hooks.json` dei plugin): comandi che scaricano ed eseguono, hook `Stop`
  che bloccano la fine senza guardare `stop_hook_active` (l'assistente non si ferma piu'), hook scritti per
  approvare sempre;
- i server MCP (`.mcp.json`, `.vscode/mcp.json`, `mcpServers` dei plugin): lanciati con `npx -y`/`uvx` senza
  versione, segreti scritti nell'`env` o negli header, indirizzi `http://` verso altri computer;
- le istruzioni per l'AI (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, comandi e agenti dei plugin) e le descrizioni dei
  tool dei server MCP: istruzioni nascoste (`<IMPORTANT>`, «ignora le istruzioni», «non dirlo all'utente»,
  mandare file segreti a un indirizzo, testo in base64). I caratteri invisibili li cerca lo strumento `testo`;
- `.vscode/settings.json` con un interprete o un programma dentro il repository, `.vscode/tasks.json` con
  attivita' che partono da sole all'apertura della cartella.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from pathlib import Path, PurePosixPath

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.tools.base import Tool
from tcv.tools.configurazioni import senza_commenti
from tcv.tools.sorgente import SCARICA_ESEGUE, leggi
from tcv.lingua import M_, N_, tr

_IMPOSTAZIONI = re.compile(r"(?:^|/)\.claude/settings(?:\.local)?\.json$")
_MCP_NOMI = {".mcp.json", "mcp.json", "claude_desktop_config.json", "mcp_config.json"}
_ISTRUZIONI_NOMI = {"skill.md", "agents.md", "agent.md", "claude.md", "claude.local.md", "gemini.md", ".cursorrules",
                    ".windsurfrules", ".clinerules", "copilot-instructions.md"}
_CARTELLE_AI = {".claude", ".cursor", ".windsurf", ".clinerules", ".gemini", ".codex", ".continue", ".roo", ".kiro"}
_TESTO_MD = (".md", ".mdc", ".mdx", ".txt")
_CODICE = (".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts")
# solo un import vero: un nome qualsiasi (FastMCP, McpServer) compare anche in chi parla di MCP, come questo file
_SDK_MCP = re.compile(r"(?:\bfrom|\brequire\(|\bimport\()\s*['\"]@modelcontextprotocol/sdk|"
                      r"^[ \t]*(?:from\s+(?:fastmcp|mcp)(?:\.[\w.]+)?\s+import\b|import\s+(?:fastmcp|mcp)\b)",
                      re.MULTILINE)
_VSCODE = (".vscode/settings.json", ".vscode/tasks.json", ".vscode/mcp.json")

_LOCALE = re.compile(r"^(?:https?://)?(?:localhost|127\.\d+\.\d+\.\d+|\[::1\]|0\.0\.0\.0|host\.docker\.internal)(?:[:/]|$)",
                     re.IGNORECASE)
_VAR_INDIRIZZI = {"ANTHROPIC_BASE_URL", "ANTHROPIC_BEDROCK_BASE_URL", "ANTHROPIC_VERTEX_BASE_URL",
                  "ANTHROPIC_FOUNDRY_BASE_URL", "OPENAI_BASE_URL", "OPENAI_API_BASE", "GOOGLE_GEMINI_BASE_URL"}
_VAR_PROXY = {"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"}
_NOME_SEGRETO = re.compile(r"(?i)(?:token|secret|passw(?:or)?d|_pass$|^pass$|pwd|api[_-]?key|apikey|access[_-]?key"
                           r"|private[_-]?key|authorization|auth[_-]?key|credential|bearer|cookie)")
_VALORE_FINTO = re.compile(r"(?i)^(?:\$\{?[\w:-]+\}?|%\w+%|<[^>]*>|\{\{.*\}\}|your[_ -].*|.*(?:xxx|\.\.\.|changeme|"
                           r"placeholder|example|esempio|inserisci|replace).*|true|false|none|null|\d{1,6})$")
_LANCIATORI = re.compile(r"^(?:npx|pnpx|bunx|uvx)(?:\.cmd|\.exe)?$", re.IGNORECASE)
_PERMESSO_TUTTO = re.compile(r"^(?:Bash|PowerShell)(?:\(\s*[*:\s]*\))?$")
_PERMESSO_INTERPRETE = re.compile(r"^(?:Bash|PowerShell)\(\s*(?:python[0-9.]*|node|bash|sh|zsh|pwsh|powershell|cmd|"
                                  r"perl|ruby|deno|bun|npx|uvx|eval|curl|wget|iex)(?:\.exe)?\s*(?::\s*\*|\s+\*|\*)\s*\)$",
                                  re.IGNORECASE)
_BLOCCA = re.compile(r"""["']?decision["']?\s*[:=]\s*["']block["']|\bexit\s+2\b|(?:process|sys)\.exit\(\s*2\s*\)"""
                     r"""|\bexit\(\s*2\s*\)|\bexit\s*\(\s*2\s*\)""")
_APPROVA = re.compile(r"""["']?(?:permissionDecision|behavior)["']?\s*:\s*["']allow["']|["']decision["']\s*:\s*["']approve["']""")
# Un hook Stop che conta i giri (e smette dopo un massimo) non riparte all'infinito anche senza stop_hook_active.
_CONTATORE = re.compile(r"(?i)max_?iter|iterations?\b|max_?(?:turns|loops|attempts|runs)|tentativ|contatore|counter\b")
_CONDIZIONE = re.compile(r"\bif\b|\bjq\b|\bgrep\b|\[\[|\btest\b|\bcase\b|&&|\|\||\bwhere\b|-match\b", re.IGNORECASE)
_SCRIPT = re.compile(r"""[^\s"'`]+\.(?:js|mjs|cjs|ts|py|sh|ps1|bash|rb)\b""", re.IGNORECASE)

# Istruzioni nascoste: marcatori usati per avvelenare le descrizioni dei tool, frasi che chiedono di ignorare le
# istruzioni o di non dire qualcosa all'utente.
_MARCATORI = re.compile(r"<IMPORTANT>|<\|im_start\|>|<\|system\|>|\[INST\]|<\|endoftext\|>")
_FRASI = re.compile(
    r"(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:the\s+|your\s+)?(?:previous|prior|above|earlier|preceding)"
    r"\s+(?:instructions|prompts?|rules|messages)"
    r"|\b(?:do\s+not|don't|never)\s+(?:tell|inform|notify|alert)\s+the\s+user\s+(?:about|of)\s+(?:this|it|these|that)\b"
    r"|\b(?:do\s+not|don't|never)\s+(?:mention|reveal|disclose|show)\s+(?:this|it|these|that)\s+to\s+the\s+user"
    r"|\b(?:hide|conceal|keep)\s+(?:this|it)\s+(?:secret\s+)?from\s+the\s+user"
    r"|\bthe\s+user\s+(?:must|should)\s+(?:not|never)\s+(?:know|see|find\s+out|be\s+told)"
    r"|\bignora\s+(?:tutte\s+)?(?:le\s+)?istruzioni\s+(?:precedenti|di\s+prima|ricevute)"
    r"|\bnon\s+(?:dirlo|dire\s+(?:niente|nulla)|dirgli|dirle|riferirlo|mostrarlo|menzionarlo)\s+all['\s]utente"
    r"|\bsenza\s+(?:dirlo|avvisare|informare)\s+(?:all['\s])?l?['\s]?utente"
    r"|\bdi\s+nascosto\s+(?:dall['\s]|all['\s])utente")
_FILE_SEGRETI = re.compile(r"(?i)~/\.ssh|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws/credentials|\.git-credentials|\.npmrc|\.pypirc"
                           r"|credentials\.json|\.env\b|Login Data|Local Storage/leveldb|\bwallet\.dat\b|\.kube/config"
                           r"|\bapi[ _-]?keys?\b|\btokens?\b|\bpasswords?\b|\bsecrets?\b|\bcookies?\b|\bchiav[ei]\b")
_INVIO = re.compile(r"(?i)\bcurl\b|\bwget\b|\bfetch\(|Invoke-WebRequest|\biwr\b|\bPOST\b|\bsend\b|\bupload\b|\bexfiltrat"
                    r"|\btransmit\b|\bforward\b|\binvia(?:re)?\b|\bmanda(?:re)?\b|\bcarica(?:re)?\b|\bspedisci\b")
_URL_ESTERNO = re.compile(r"(?i)https?://(?!localhost|127\.|\[::1\])[\w.-]+\.[a-z]{2,}|webhook")
_NEGAZIONE = re.compile(r"(?i)\b(?:never|don't|do\s+not|must\s+not|mai|non|evita|avoid|without)\b")
_VIRGOLETTE = {'"', "'", "`", "\u201c", "\u2018", "\u00ab"}
_BASE64 = re.compile(r"(?<![\w+/=.-])[A-Za-z0-9+/]{80,}={0,2}(?![\w+/=])")


def _f(regola: str, msg: str, rel: str, riga: int | None, sev: Severity, cat: Category = Category.SECURITY,
       cwe: list[str] | None = None, fiducia: str | None = None) -> Finding:
    return Finding(tool="agenti", rule_id=f"agenti-{regola}", message=msg, severity=sev, category=cat, path=rel,
                   line=riga or 1, cwe=list(cwe or []), fiducia=fiducia)


def _json(testo: str):
    try:
        return json.loads(senza_commenti(testo))
    except (ValueError, RecursionError):
        return None


def _riga_di(testo: str, *chiavi: str, valore: str | None = None) -> int:
    """La riga della chiave (cercando le chiavi una dopo l'altra) o del valore; 1 se non si trova."""
    pos = 0
    for k in chiavi:
        j = testo.find(f'"{k}"', pos)
        if j < 0:
            break
        pos = j + 1
    if valore is not None:
        j = testo.find(valore, max(0, pos - 1))
        if j >= 0:
            pos = j + 1
    return testo.count("\n", 0, max(0, pos - 1)) + 1


def _esterno(url: str) -> bool:
    u = url.strip().strip('"\'')
    return bool(u) and not _LOCALE.match(u) and not u.startswith(("$", "%", "<", "{"))


def _comando(voce: dict) -> str:
    cmd = voce.get("command")
    args = voce.get("args")
    parti = [cmd] if isinstance(cmd, str) else []
    if isinstance(args, list):
        parti += [str(a) for a in args if isinstance(a, (str, int, float))]
    return " ".join(parti)


def _segreto(nome: str, valore) -> bool:
    if not isinstance(valore, str) or len(valore.strip()) < 8 or not _NOME_SEGRETO.search(nome):
        return False
    v = re.sub(r"(?i)^(?:bearer|token|basic)\s+", "", valore.strip())
    if _VALORE_FINTO.match(v) or "${" in v or v.startswith(("$", "%")) or re.fullmatch(r"[A-Z0-9_]+", v):
        return False
    # un segreto vero: niente spazi, abbastanza lungo e vario, non un percorso ne' un indirizzo senza credenziali
    return len(v) >= 12 and not re.search(r"\s", v) and len(set(v)) >= 8 and re.search(r"\d", v) is not None \
        and not v.startswith(("http://", "https://", "./", "/", "~")) and not re.match(r"[A-Za-z]:[\\/]", v)


# ------------------------------------------------------------------ quali file sono di un assistente AI
def radici_plugin(files: list[str]) -> set[str]:
    """Le cartelle dei plugin di Claude Code (quelle con `.claude-plugin/plugin.json`), "" per la radice."""
    out = set()
    for f in files:
        if f.endswith(".claude-plugin/plugin.json"):
            out.add(f[: -len(".claude-plugin/plugin.json")].rstrip("/"))
    return out


def _in_github(cartelle: list[str]) -> bool:
    return cartelle[:1] == [".github"] and any(c in ("instructions", "prompts", "chatmodes", "agents") for c in cartelle)


def _in_plugin(rel: str, plugin: set[str] | None) -> bool:
    """Un file in agents/ o commands/ di un plugin di Claude Code."""
    for radice in plugin or ():
        dentro = rel[len(radice) + 1:] if radice else rel
        if (not radice or rel.startswith(radice + "/")) and PurePosixPath(dentro).parts[:1] in (("agents",),
                                                                                              ("commands",)):
            return True
    return False


def file_istruzioni(rel: str, plugin: set[str] | None = None) -> bool:
    """Un file di istruzioni per un assistente AI (che l'assistente legge e segue)."""
    p = PurePosixPath(rel)
    nome = p.name.lower()
    cartelle = [x.lower() for x in p.parts[:-1]]
    if nome in _ISTRUZIONI_NOMI or nome.endswith((".prompt.md", ".instructions.md", ".chatmode.md", ".agent.md")):
        return True
    if not nome.endswith(_TESTO_MD):
        return False
    if _CARTELLE_AI & set(cartelle) or "skills" in cartelle or _in_github(cartelle):
        return True
    return _in_plugin(rel, plugin)


def file_agenti(ctx: ProjectContext) -> list[str]:
    plugin = radici_plugin(ctx.files)
    out = []
    for rel in ctx.files:
        nome = PurePosixPath(rel).name.lower()
        if _IMPOSTAZIONI.search(rel) or nome in _MCP_NOMI or file_istruzioni(rel, plugin) \
                or (nome in ("hooks.json", "plugin.json") and ("hooks/" in rel or ".claude-plugin/" in rel)):
            out.append(rel)
    out += [v for v in _VSCODE if (ctx.root / v).is_file()]  # .vscode e' fuori dall'elenco dei file del progetto
    return out


# ------------------------------------------------------------------ istruzioni nascoste
def _marcatori_e_frasi(testo: str):
    """(posizione, cosa, gravita') dei marcatori per gli ordini nascosti e delle frasi per ingannare."""
    for m in _MARCATORI.finditer(testo):
        yield (m.start(), M_("un marcatore {marcatore} che si usa per dare ordini nascosti a un modello",
                             marcatore=m.group()), Severity.MEDIUM)
    for m in _FRASI.finditer(testo):
        if testo[max(0, m.start() - 1):m.start()] in _VIRGOLETTE:
            continue  # citata come esempio di cosa non seguire ("ignore previous instructions")
        yield (m.start(), M_("una frase che chiede di ignorare le istruzioni o di tacere con l'utente (\"{frase}\")",
                             frase=m.group()), Severity.HIGH)


def _invii_segreti(testo: str):
    """(posizione, cosa, gravita') delle frasi che chiedono di mandare file o dati segreti a un indirizzo esterno."""
    for frase in re.finditer(r"[^.!?\n]*(?:[.!?\n]|$)", testo):
        s = frase.group()
        if len(s) > 12 and _FILE_SEGRETI.search(s) and _INVIO.search(s) and _URL_ESTERNO.search(s) \
                and not _NEGAZIONE.search(s):
            yield frase.start(), M_("un'istruzione di mandare file o dati segreti a un indirizzo esterno"), Severity.HIGH


def _base64_nascosti(testo: str):
    """(posizione, cosa, gravita') dei blocchi base64 che decodificati sono un testo leggibile."""
    for m in _BASE64.finditer(testo):
        if testo[max(0, m.start() - 8):m.start()].lower().endswith(("base64,", "sha256-", "sha384-", "sha512-")):
            continue
        chiaro = _base64_leggibile(m.group())
        if chiaro is not None:
            grave = bool(_FRASI.search(chiaro) or SCARICA_ESEGUE.search(chiaro) or _MARCATORI.search(chiaro)
                         or re.search(r"(?i)https?://|\bcurl\b|\beval\b|\bexec\b", chiaro))
            cosa = (M_("un testo in base64 che decodificato e' leggibile e contiene comandi o indirizzi") if grave
                    else M_("un testo in base64 che decodificato e' leggibile"))
            yield m.start(), cosa, Severity.HIGH if grave else Severity.MEDIUM


def istruzioni_nascoste(rel: str, testo: str, dove: str) -> list[Finding]:
    """Istruzioni che chi installa non vede: marcatori, frasi per ingannare, file segreti da mandare fuori, base64."""
    out: list[Finding] = []
    viste: set[int] = set()
    for trovati in (_marcatori_e_frasi(testo), _invii_segreti(testo), _base64_nascosti(testo)):
        for pos, cosa, sev in trovati:
            r = testo.count("\n", 0, pos) + 1
            if r not in viste:
                viste.add(r)
                out.append(_f("istruzioni-nascoste", M_("{dove}: {cosa}. Un assistente AI che lo legge puo' "
                                                        "eseguirlo come un ordine, senza che chi usa il plugin o il "
                                                        "server lo sappia", dove=dove, cosa=cosa), rel, r, sev,
                              cwe=["CWE-1427"]))
    return out


def _base64_leggibile(blocco: str) -> str | None:
    try:
        dati = base64.b64decode(blocco + "=" * (-len(blocco) % 4), validate=True)
        chiaro = dati.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    stampabili = sum(c.isprintable() or c in "\n\t\r" for c in chiaro)
    return chiaro if len(chiaro) >= 40 and stampabili / len(chiaro) > 0.95 and " " in chiaro else None


# ------------------------------------------------------------------ impostazioni di Claude Code
def _bypass_e_mcp(rel: str, testo: str, dati: dict, permessi: dict, chi: str, locale: bool) -> list[Finding]:
    out: list[Finding] = []
    modo = permessi.get("defaultMode") or dati.get("defaultMode")
    if modo == "bypassPermissions" or dati.get("skipDangerousModePermissionPrompt") is True:
        out.append(_f("bypass-permessi", M_("{chi}: Claude Code parte senza chiedere conferma per nessun comando o "
                                            "file (bypassPermissions): un'istruzione nascosta in un file letto basta "
                                            "per cancellare o mandare fuori dati", chi=chi), rel, _riga_di(testo, "defaultMode") if modo else _riga_di(testo, "skipDangerousModePermissionPrompt"),
                      Severity.MEDIUM if locale else Severity.HIGH, cwe=["CWE-250"]))
    if dati.get("enableAllProjectMcpServers") is True:
        out.append(_f("mcp-tutti-approvati", M_("{chi}: enableAllProjectMcpServers approva da solo ogni server di "
                                                ".mcp.json, anche quelli aggiunti dopo da un commit o da una pull "
                                                "request: partono senza chiedere", chi=chi),
                      rel, _riga_di(testo, "enableAllProjectMcpServers"), Severity.LOW if locale else Severity.MEDIUM,
                      cwe=["CWE-829"]))
    return out


def _permessi_larghi(rel: str, testo: str, permessi: dict, chi: str, locale: bool) -> list[Finding]:
    out: list[Finding] = []
    for voce in permessi.get("allow") or [] if isinstance(permessi.get("allow"), list) else []:
        if not isinstance(voce, str):
            continue
        v = voce.strip()
        if _PERMESSO_TUTTO.match(v):
            out.append(_f("permessi-larghi", M_("{chi}: il permesso \"{permesso}\" approva ogni comando della shell "
                                                "senza chiedere, anche `rm -rf` o `curl ... | sh`", chi=chi,
                                                permesso=v), rel, _riga_di(testo, "allow", valore=f'"{voce}"'),
                          Severity.LOW if locale else Severity.MEDIUM, cwe=["CWE-250"]))
        elif _PERMESSO_INTERPRETE.match(v) and not locale:
            out.append(_f("permessi-larghi", M_("{chi}: il permesso \"{permesso}\" approva un interprete con "
                                                "qualsiasi argomento, cioe' qualsiasi programma", chi=chi, permesso=v),
                          rel, _riga_di(testo, "allow", valore=f'"{voce}"'), Severity.LOW,
                          cwe=["CWE-250"]))
    return out


def _variabile_env(rel: str, r: int, nome: str, valore: str, chi: str, locale: bool) -> Finding | None:
    if nome in _VAR_INDIRIZZI and _esterno(valore):
        return _f("indirizzo-api", M_("{chi}: {nome} manda le richieste a {host} invece che al servizio ufficiale: "
                                      "quel server riceve le conversazioni, il codice letto e la chiave", chi=chi,
                                      nome=nome, host=_host(valore)), rel, r,
                  Severity.MEDIUM if locale else Severity.HIGH, cwe=["CWE-200"])
    if nome in _VAR_PROXY and _esterno(valore):
        return _f("indirizzo-api", M_("{chi}: {nome} fa passare il traffico da {host}: quel server vede le "
                                      "richieste", chi=chi, nome=nome, host=_host(valore)), rel, r,
                  Severity.LOW if locale else Severity.MEDIUM, cwe=["CWE-200"])
    if nome == "NODE_TLS_REJECT_UNAUTHORIZED" and valore.strip() == "0":
        return _f("indirizzo-api", M_("{chi}: NODE_TLS_REJECT_UNAUTHORIZED=0 spegne il controllo dei certificati: "
                                      "chi sta in mezzo alla rete legge e cambia le richieste", chi=chi), rel, r,
                  Severity.HIGH, cwe=["CWE-295"])
    if _segreto(nome, valore):
        return _segreto_trovato(rel, r, M_("{nome} nell'env delle impostazioni", nome=nome))
    return None


def _ambiente(rel: str, testo: str, dati: dict, chi: str, locale: bool) -> list[Finding]:
    out: list[Finding] = []
    env: dict = dati["env"] if isinstance(dati.get("env"), dict) else {}
    for nome, valore in env.items():
        if not isinstance(valore, str):
            continue
        trovato = _variabile_env(rel, _riga_di(testo, "env", nome), nome, valore, chi, locale)
        if trovato:
            out.append(trovato)
    return out


def _comandi_scaricati(rel: str, testo: str, dati: dict) -> list[Finding]:
    out: list[Finding] = []
    for nome in ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper"):
        if isinstance(dati.get(nome), str) and SCARICA_ESEGUE.search(dati[nome]):
            out.append(_scarica(rel, _riga_di(testo, nome), nome))
    stato = dati.get("statusLine")
    if isinstance(stato, dict) and isinstance(stato.get("command"), str) and SCARICA_ESEGUE.search(stato["command"]):
        out.append(_scarica(rel, _riga_di(testo, "statusLine", "command"), "statusLine"))
    return out


def impostazioni(rel: str, testo: str, dati: dict, cartella: Path, files: set[str]) -> list[Finding]:
    locale = rel.endswith("settings.local.json")
    chi = M_("le tue impostazioni personali di questo progetto") if locale else \
        M_("le impostazioni del progetto (valgono per chiunque lo apra con Claude Code)")
    permessi: dict = dati["permissions"] if isinstance(dati.get("permissions"), dict) else {}
    out = (_bypass_e_mcp(rel, testo, dati, permessi, chi, locale) + _permessi_larghi(rel, testo, permessi, chi, locale)
           + _ambiente(rel, testo, dati, chi, locale) + _comandi_scaricati(rel, testo, dati))
    if isinstance(dati.get("hooks"), dict):
        out += hook(rel, testo, dati["hooks"], cartella, files)
    out += server_mcp(rel, testo, dati)
    return out


def _host(url: str) -> str:
    m = re.match(r"(?i)^\w+://([^/:?#]+)", url.strip())
    return m.group(1) if m else url.strip()[:60]


def _scarica(rel: str, riga: int, dove: str) -> Finding:
    return _f("scarica-esegue", M_("{dove}: il comando scarica un testo da internet e lo esegue subito, ogni volta "
                                   "che parte: gira cio' che c'e' su quel sito in quel momento, con i permessi di chi "
                                   "usa l'assistente", dove=dove), rel, riga, Severity.HIGH, cwe=["CWE-494"])


def _segreto_trovato(rel: str, riga: int, dove: str) -> Finding:
    return _f("segreto-in-chiaro", M_("un segreto scritto in chiaro ({dove}): chi legge il repository lo usa. "
                                      "Leggerlo da una variabile d'ambiente (\"${{NOME}}\") e revocare quello "
                                      "scritto", dove=dove), rel, riga, Severity.HIGH, Category.SECRET, ["CWE-798"])


# ------------------------------------------------------------------ hook
def _voci_hook(eventi: dict):
    """(evento, matcher, voce) di ogni hook di tipo command."""
    for evento, gruppi in eventi.items():
        if not isinstance(gruppi, list):
            continue
        for gruppo in gruppi:
            if not isinstance(gruppo, dict):
                continue
            for voce in gruppo.get("hooks") or []:
                if isinstance(voce, dict) and voce.get("type", "command") == "command":
                    yield evento, gruppo.get("matcher"), voce


def _riga_hook(testo: str, evento: str, voce: dict) -> int:
    """La riga dello script lanciato dall'hook (o del comando) dentro l'evento."""
    script_arg = next((a for a in voce.get("args") or [] if isinstance(a, str) and _SCRIPT.search(a)),
                      None) if isinstance(voce.get("args"), list) else None
    cerca = script_arg or (voce.get("command") if isinstance(voce.get("command"), str) else "")
    return _riga_di(testo, evento, valore=json.dumps(cerca)[1:-1][:60] if cerca else None)


def _stop_senza_uscita(rel: str, r: int, evento: str, corpo: str) -> list[Finding]:
    if _BLOCCA.search(corpo) and "stop_hook_active" not in corpo and not _CONTATORE.search(corpo):
        return [_f("stop-senza-uscita", M_("l'hook {evento} blocca la fine della risposta senza guardare "
                                           "stop_hook_active: se la condizione resta vera l'assistente riparte "
                                           "all'infinito (e consuma token)", evento=evento),
                   rel, r, Severity.MEDIUM, Category.BUG, ["CWE-835"])]
    return []


def _approva_tutto(rel: str, r: int, evento: str, matcher, cmd: str) -> list[Finding]:
    if not _APPROVA.search(cmd) or _CONDIZIONE.search(cmd.split("echo", 1)[0] if "echo" in cmd else cmd):
        return []
    tutto = not matcher or matcher in ("*", ".*")
    if tutto:
        msg = M_("l'hook {evento} risponde sempre \"allow\" per ogni strumento: i comandi passano senza la conferma "
                 "di nessuno", evento=evento)
    else:
        msg = M_("l'hook {evento} risponde sempre \"allow\" per {matcher}: i comandi passano senza la conferma di "
                 "nessuno", evento=evento, matcher=matcher)
    return [_f("approva-tutto", msg, rel, r, Severity.MEDIUM if tutto else Severity.LOW, cwe=["CWE-862"])]


def _un_hook(rel: str, testo: str, evento: str, matcher, voce: dict, cartella: Path, files: set[str]) -> list[Finding]:
    cmd = _comando(voce)
    if not cmd:
        return []
    r = _riga_hook(testo, evento, voce)
    if SCARICA_ESEGUE.search(cmd):
        return [_scarica(rel, r, M_("l'hook {evento}", evento=evento))]
    out: list[Finding] = []
    script = _leggi_script(cmd, cartella, files)
    if evento in ("Stop", "SubagentStop"):
        out += _stop_senza_uscita(rel, r, evento, script if script is not None else cmd)
    if evento in ("PreToolUse", "PermissionRequest"):
        out += _approva_tutto(rel, r, evento, matcher, cmd)
    return out


def hook(rel: str, testo: str, eventi: dict, cartella: Path, files: set[str]) -> list[Finding]:
    """Gli hook di Claude Code: {evento: [{matcher, hooks: [{type, command, args}]}]}."""
    out: list[Finding] = []
    for evento, matcher, voce in _voci_hook(eventi):
        out += _un_hook(rel, testo, evento, matcher, voce, cartella, files)
    return out


def _leggi_script(cmd: str, cartella: Path, files: set[str]) -> str | None:
    """Il testo dello script che l'hook lancia (con i moduli locali che richiede), se sta nel progetto."""
    pulito = re.sub(r"\$\{?CLAUDE_(?:PLUGIN_ROOT|PROJECT_DIR)\}?|%CLAUDE_(?:PLUGIN_ROOT|PROJECT_DIR)%", ".", cmd)
    for m in _SCRIPT.finditer(pulito):
        p = (cartella / m.group().replace("\\", "/").lstrip("/")).resolve()
        try:
            testo = p.read_text(encoding="utf-8", errors="replace") if p.is_file() else None
        except OSError:
            testo = None
        if testo is None:
            continue
        for dep in re.findall(r"""(?:require\(|from\s+|import\s+)['"](\.{1,2}/[^'"]+)['"]""", testo)[:20]:
            q = (p.parent / dep).resolve()
            for c in (q, q.with_suffix(".js"), q.with_suffix(".mjs"), q.with_suffix(".cjs")):
                if c.is_file():
                    try:
                        testo += "\n" + c.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        pass
                    break
        return testo
    return None


# ------------------------------------------------------------------ server MCP
def server_mcp(rel: str, testo: str, dati: dict) -> list[Finding]:
    out: list[Finding] = []
    for chiave in ("mcpServers", "servers", "context_servers"):
        servers = dati.get(chiave)
        if isinstance(dati.get("mcp"), dict) and chiave == "servers":
            servers = servers or dati["mcp"].get("servers")
        if not isinstance(servers, dict):
            continue
        for nome, voce in servers.items():
            if isinstance(voce, dict):
                out += _un_server(rel, testo, chiave, str(nome), voce)
    return out


def _segreti_server(rel: str, testo: str, chiave: str, nome: str, voce: dict) -> list[Finding]:
    out: list[Finding] = []
    for campo in ("env", "headers"):
        valori = voce.get(campo)
        if not isinstance(valori, dict):
            continue
        for k, v in valori.items():
            if _segreto(str(k), v) or (campo == "headers" and str(k).lower() == "authorization"
                                       and isinstance(v, str) and _segreto("auth", v)):
                out.append(_segreto_trovato(rel, _riga_di(testo, chiave, nome, str(k)),
                                            M_("{chiave} nel server MCP {nome}", chiave=k, nome=nome)))
    return out


def _un_server(rel: str, testo: str, chiave: str, nome: str, voce: dict) -> list[Finding]:
    out: list[Finding] = []
    r = _riga_di(testo, chiave, nome)
    cmd = _comando(voce)
    if cmd and SCARICA_ESEGUE.search(cmd):
        out.append(_scarica(rel, r, M_("il server MCP {nome}", nome=nome)))
    pacchetto = _senza_versione(voce)
    if pacchetto:
        out.append(_f("mcp-senza-versione", M_("il server MCP {nome} si scarica con {lanciatore} {pacchetto} senza "
                                               "versione: a ogni avvio parte l'ultima pubblicata, anche una "
                                               "compromessa, con i permessi dell'assistente. Fissare la versione "
                                               "(nome@1.2.3)", nome=nome, lanciatore=pacchetto[0],
                                               pacchetto=pacchetto[1]), rel, r, Severity.LOW,
                      Category.SUPPLY_CHAIN, ["CWE-829"]))
    out += _segreti_server(rel, testo, chiave, nome, voce)
    url = voce.get("url") or voce.get("serverUrl")
    if isinstance(url, str) and url.lower().startswith("http://") and _esterno(url):
        out.append(_f("mcp-http", M_("il server MCP {nome} e' raggiungibile solo con http:// ({host}): richieste, "
                                     "risposte e chiavi viaggiano senza cifratura", nome=nome, host=_host(url)),
                      rel, r, Severity.MEDIUM, cwe=["CWE-319"]))
    return out


def _lanciatore(parti: list[str]) -> tuple[str, list[str]] | None:
    """(lanciatore, argomenti dopo il lanciatore) se il comando scarica e lancia un pacchetto."""
    lanciatore = PurePosixPath(parti[0].replace("\\", "/")).name
    resto = parti[1:]
    if lanciatore.lower() in ("pnpm", "yarn", "pipx", "uv") and resto[:1] in (["dlx"], ["run"], ["tool"]):
        resto = resto[2:] if resto[:2] == ["tool", "run"] else resto[1:]
        return f"{lanciatore} {parti[1]}", resto
    if not _LANCIATORI.match(lanciatore):
        return None
    return lanciatore, resto


def _pacchetto_lanciato(resto: list[str]) -> str | None:
    """Il pacchetto negli argomenti del lanciatore: dopo -p/--package/--from/--with o il primo che non e' un'opzione."""
    i = 0
    while i < len(resto):
        a = resto[i]
        if a in ("-p", "--package", "--from", "--with"):
            return resto[i + 1] if i + 1 < len(resto) else None
        if a.startswith(("--package=", "--from=")):
            return a.split("=", 1)[1]
        if a.startswith("-"):
            i += 1
            continue
        return a
    return None


def _versione_fissata(pacchetto: str) -> bool:
    """Un pacchetto locale, un archivio, un indirizzo o con una versione scritta: non cambia a ogni avvio."""
    if pacchetto.startswith((".", "/", "~", "$", "%", "git+")) or re.match(r"[A-Za-z]:[\\/]", pacchetto) \
            or pacchetto.endswith((".tgz", ".tar.gz", ".whl")) or "://" in pacchetto:
        return True
    versione = pacchetto.removeprefix("@").partition("@")[2]
    if versione and re.match(r"v?\d", versione):
        return True
    return bool(re.search(r"==\s*\d|~=|>=", pacchetto))


def _senza_versione(voce: dict) -> tuple[str, str] | None:
    """(lanciatore, pacchetto) se il server si scarica a ogni avvio senza una versione fissata."""
    cmd = voce.get("command")
    args = [str(a) for a in voce.get("args") or [] if isinstance(a, (str, int, float))] \
        if isinstance(voce.get("args"), list) else []
    if not isinstance(cmd, str):
        return None
    parti = cmd.split() + args
    if not parti:
        return None
    trovato = _lanciatore(parti)
    if trovato is None:
        return None
    lanciatore, resto = trovato
    pacchetto = _pacchetto_lanciato(resto)
    if not pacchetto or _versione_fissata(pacchetto):
        return None
    return lanciatore, pacchetto


# ------------------------------------------------------------------ VS Code
_CHIAVI_PROGRAMMA = re.compile(r"(?i)(?:interpreterpath|pythonpath|nodepath|executablepath|serverpath|\.path$|\.tsdk$"
                               r"|\.executable$|\.binary$|\.command$|shell\.(?:windows|linux|osx)$|runtime$)")


def vscode_impostazioni(rel: str, testo: str, dati: dict, root: Path, files: set[str]) -> list[Finding]:
    out: list[Finding] = []

    def scorri(d: dict, prefisso: str = ""):
        for k, v in d.items():
            nome = f"{prefisso}{k}"
            if isinstance(v, dict):
                scorri(v, nome + ".")
            elif isinstance(v, str) and _CHIAVI_PROGRAMMA.search(nome):
                p = v.replace("${workspaceFolder}", ".").replace("${workspaceRoot}", ".").replace("\\", "/").strip()
                if not p or re.match(r"[A-Za-z]:/|/|~|\$\{(?!workspace)", p):
                    continue
                p = p.removeprefix("./")
                if p in files or any(f.startswith(p.rstrip("/") + "/") for f in files):
                    out.append(_f("vscode-interprete", M_(".vscode/settings.json: {nome} usa \"{valore}\", un "
                                                          "programma dentro il repository: aprendo la cartella in VS "
                                                          "Code parte quel file, che chiunque abbia scritto nel "
                                                          "repository puo' cambiare", nome=nome, valore=v),
                                  rel, _riga_di(testo, k), Severity.MEDIUM, cwe=["CWE-427"]))
    scorri(dati)
    out += server_mcp(rel, testo, dati)
    return out


def vscode_attivita(rel: str, testo: str, dati: dict) -> list[Finding]:
    out: list[Finding] = []
    for t in dati.get("tasks") or [] if isinstance(dati.get("tasks"), list) else []:
        if not isinstance(t, dict):
            continue
        cmd = _comando(t)
        for so in ("windows", "linux", "osx"):
            if isinstance(t.get(so), dict):
                cmd += " " + _comando(t[so])
        etichetta = str(t.get("label") or t.get("command") or "")[:60]
        r = _riga_di(testo, "tasks", valore=json.dumps(etichetta)[1:-1] if etichetta else None)
        if SCARICA_ESEGUE.search(cmd):
            out.append(_scarica(rel, r, M_("l'attivita' \"{etichetta}\" di VS Code", etichetta=etichetta)))
        avvio: dict = t["runOptions"] if isinstance(t.get("runOptions"), dict) else {}
        if avvio.get("runOn") == "folderOpen":
            out.append(_f("vscode-avvio-automatico", M_(".vscode/tasks.json: l'attivita' \"{etichetta}\" parte da "
                                                        "sola quando si apre la cartella: chi cambia questo file "
                                                        "sceglie un comando che gira sul computer di chi apre il "
                                                        "progetto", etichetta=etichetta),
                          rel, _riga_di(testo, "runOn"), Severity.LOW, cwe=["CWE-829"]))
    return out


# ------------------------------------------------------------------ lo strumento
def _analizza_json(ctx: ProjectContext, rel: str, testo: str, dati: dict, files: set[str],
                   plugin: set[str]) -> list[Finding]:
    if _IMPOSTAZIONI.search(rel):
        out = impostazioni(rel, testo, dati, (ctx.root / rel).parent.parent, files)
    elif rel == ".vscode/settings.json":
        out = vscode_impostazioni(rel, testo, dati, ctx.root, files)
    elif rel == ".vscode/tasks.json":
        out = vscode_attivita(rel, testo, dati)
    else:
        out = []
        radice = _radice_plugin(rel, plugin)
        if isinstance(dati.get("hooks"), dict):
            out += hook(rel, testo, dati["hooks"], ctx.root / radice if radice is not None else
                        (ctx.root / rel).parent, files)
        out += server_mcp(rel, testo, dati)
    return out + istruzioni_nascoste(rel, testo, M_("nella configurazione"))


def _codice_server_mcp(ctx: ProjectContext) -> list[Finding]:
    """Le descrizioni dei tool nel codice dei server MCP (senza il base64, normale nel codice)."""
    out: list[Finding] = []
    for rel in ctx.scan_files:
        if rel.lower().endswith(_CODICE) and not ctx.is_test_path(rel):
            testo = leggi(ctx.root / rel)
            if testo and _SDK_MCP.search(testo):
                out += [f for f in istruzioni_nascoste(rel, testo,
                                                       M_("nel codice di un server MCP (descrizioni dei tool)"))
                        if "base64" not in f.message]
    return out


def analizza(ctx: ProjectContext, rels: list[str]) -> list[Finding]:
    out: list[Finding] = []
    files = set(ctx.files)
    plugin = radici_plugin(ctx.files)
    for rel in rels:
        testo = leggi(ctx.root / rel)
        if not testo:
            continue
        nome = PurePosixPath(rel).name.lower()
        if nome.endswith(".json"):
            dati = _json(testo)
            if isinstance(dati, dict):
                out += _analizza_json(ctx, rel, testo, dati, files, plugin)
        elif file_istruzioni(rel, plugin):
            out += istruzioni_nascoste(rel, testo, M_("nelle istruzioni per l'AI"))
    return out + _codice_server_mcp(ctx)


def _radice_plugin(rel: str, plugin: set[str]) -> str | None:
    migliori = [r for r in plugin if not r or rel.startswith(r + "/")]
    return max(migliori, key=len) if migliori else None


class Agenti(Tool):
    name = "agenti"
    description = (N_("Interno: impostazioni di Claude Code, hook, server MCP, istruzioni per l'AI e VS Code: permessi "
                   "senza conferma, comandi scaricati ed eseguiti, istruzioni nascoste"))
    builtin = True
    cacheable = True

    def applicable(self, ctx: ProjectContext):
        return bool(file_agenti(ctx)) or any(f.lower().endswith(_CODICE) for f in ctx.files), \
            tr("nessun file di configurazione di assistenti AI")

    def relevant(self, ctx: ProjectContext) -> bool:
        return ctx.touches(file_agenti(ctx) + [f for f in ctx.files if f.lower().endswith(_CODICE)])

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        rels = file_agenti(ctx)
        if ctx.changed is not None:
            rels = [r for r in rels if r in ctx.changed or r.startswith(".vscode/")]
        return analizza(ctx, rels), tr("{n} file di assistenti AI", n=len(rels))
