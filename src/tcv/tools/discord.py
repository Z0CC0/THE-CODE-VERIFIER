"""Strumento interno `discord`: i plugin dei client mod di Discord (Vencord, Equicord, BetterDiscord...).

Un plugin gira dentro Discord con l'account dell'utente: puo' leggere il token, che da' accesso
completo all'account, e parlare con qualsiasi server. Contattare altri siti e' normale (traduzioni,
musica, GIF, aggiornamenti), quindi non si segnala ogni richiesta, ma solo cio' che va guardato:

- il token (o i cookie) dentro una richiesta verso un server che non e' Discord, o passato al lato
  Node del plugin: e' come regalare l'account;
- il token letto in un file che contatta anche altri server (da controllare) o letto e basta;
- le firme dei programmi che rubano account: espressioni regolari che cercano token di Discord,
  la cartella `Local Storage/leveldb` di Discord;
- indirizzi di servizi usati per raccogliere dati rubati (webhook di Discord o Telegram scritti
  nel codice, webhook.site, requestbin, ngrok...);
- codice scaricato ed eseguito: `eval`, `new Function`, `vm`, `executeJavaScript` con il testo di
  una risposta di rete, `import()` di un indirizzo remoto, script di altri siti aggiunti alla pagina.
  L'`eval` del motore (le patch di webpack) non conta: non viene dalla rete.
"""

from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.tools.base import Tool
from tcv.tools.sorgente import JS_EXT, argomenti, costanti_js, js_senza_commenti, leggi, riga
from tcv.lingua import M_, N_, tr, tr_n

_DISCORD = re.compile(r"(?:^|\.)(?:discord\.com|discordapp\.com|discord\.gg|discordapp\.net|discord\.media"
                      r"|discordcdn\.com|discord\.new)$", re.I)
_WEBHOOK = re.compile(r"https?://(?:[\w-]+\.)?discord(?:app)?\.com/api(?:/v\d+)?/webhooks/\d", re.I)
_RACCOLTA = re.compile(r"https?://[^\s'\"`]*?(?:webhook\.site|requestbin|pipedream\.net|ngrok(?:-free)?\.(?:io|app|dev)"
                       r"|interact\.sh|burpcollaborator\.net|api\.telegram\.org/bot|hooks\.slack\.com/services"
                       r"|beeceptor\.com|hookbin\.com|requestcatcher\.com|discord(?:app)?\.com/api(?:/v\d+)?/webhooks/\d)",
                       re.I)
# Lettura del token: chiamate (non definizioni) di getToken, findByProps("getToken"), localStorage.token.
_TOKEN = re.compile(r"\.\s*getToken\s*\(\s*\)(?!\s*[:{])|[\"']getToken[\"']"
                    r"|localStorage\s*(?:\.\s*token\b|\[\s*[\"']token[\"']\s*\]|\.\s*getItem\(\s*[\"']token[\"']\s*\))")
_COOKIE = re.compile(r"\bdocument\.cookie\b(?!\s*=[^=])")
_SENSIBILE = re.compile(_TOKEN.pattern + "|" + _COOKIE.pattern)
_GETTOKEN_NUDO = re.compile(r"(?<![\w$.])getToken\s*\(\s*\)(?!\s*[:{])")
# Firme dei ladri di account: l'espressione regolare del formato del token, il token cifrato del client,
# la cartella dove Discord tiene i dati di accesso.
_FIRMA = re.compile(r"\{2[3-6](?:,\d{0,3})?\}[^\n{}]{0,25}\{6(?:,\d{0,2})?\}[^\n{}]{0,25}\{(?:2[5-9]|3\d|8[0-9]|1\d\d)"
                    r"(?:,\d{0,3})?\}|mfa\\?\.\[[^\]\n]{1,12}\]\{84\}|dQw4w9WgXcQ:"
                    r"|discord(?:canary|ptb|development)?[\\/]{1,2}Local Storage[\\/]{1,2}leveldb", re.I)
_RICHIESTA = re.compile(r"(?<![\w$.])(?:fetch|axios|got|needle|superagent)\s*\("
                        r"|(?<![\w$])(?:axios|got|superagent|https?|net|request)\s*\.\s*(?:get|post|put|patch|delete|request)\s*\("
                        r"|navigator\s*\.\s*sendBeacon\s*\(|\$\s*\.\s*(?:ajax|post|get)\s*\(")
_NATIVO = re.compile(r"(?<![\w$])(?:Native|VencordNative\.pluginHelpers\.\w+)\s*\.\s*(\w+)\s*\(")
_ESEGUE = re.compile(r"(?<![\w$.])eval\s*\(|\(\s*0\s*,\s*eval\s*\)\s*\(|(?<![\w$.])(?:new\s+)?Function\s*\("
                     r"|\.executeJavaScript\s*\(|\brunIn(?:This|New)?Context\s*\(|new\s+(?:vm\s*\.\s*)?Script\s*\("
                     r"|(?<![\w$.])import\s*\(")
_RETE = re.compile(r"(?<![\w$.])(?:fetch|axios|got|needle)\s*\(|\bresponseText\b|\b(?:axios|got)\s*\.\s*(?:get|post)\s*\("
                   r"|\bhttps?\s*\.\s*get\s*\(|\.\s*(?:text|json|arrayBuffer)\s*\(\s*\)")
_DICHIARA = re.compile(r"\b(?:const|let|var)\s+(?:([A-Za-z_$][\w$]*)|\{([^}]*)\})\s*(?::[^=;\n]+)?=\s*")


def _fine_istruzione(codice: str, i: int, massimo: int = 600) -> int:
    livello, j, fine = 0, i, min(len(codice), i + massimo)
    while j < fine:
        c = codice[j]
        if c in "([{":
            livello += 1
        elif c in ")]}":
            livello -= 1
            if livello < 0:
                return j
        elif c in ";\n" and livello <= 0:
            if c == ";" or not re.match(r"\s*[.?:+\-*/|&,]", codice[j + 1:j + 40]):
                return j
        j += 1
    return fine


def _variabili(codice: str, schema: re.Pattern, extra: set[str] | None = None) -> set[str]:
    """I nomi dichiarati con un valore che contiene `schema` (o un nome gia' trovato), in due passate."""
    nomi = set(extra or ())
    for _ in range(2):
        for m in _DICHIARA.finditer(codice):
            valore = codice[m.end():_fine_istruzione(codice, m.end())]
            if schema.search(valore) or (nomi and re.search(rf"(?<![\w$.])(?:{'|'.join(map(re.escape, nomi))})(?![\w$])",
                                                            valore)):
                if m.group(1):
                    nomi.add(m.group(1))
                else:
                    nomi.update(n.split("=")[0].split(":")[-1].strip() for n in m.group(2).split(",") if n.strip())
    nomi.discard("")
    return nomi


def _usa(testo: str, nomi: set[str]) -> bool:
    return bool(nomi) and bool(re.search(rf"(?<![\w$.])(?:{'|'.join(map(re.escape, nomi))})(?![\w$])", testo))


def _destinazione(arg: str, costanti: dict[str, str]) -> str | None:
    """L'indirizzo a cui va una richiesta, se e' scritto nel codice (anche in una costante o all'inizio di un
    testo con ${})."""
    a = arg.strip()
    m = re.match(r"(['\"`])(https?://[^'\"`$\s]*)", a)
    if m:
        return m.group(2)
    m = re.match(r"new\s+URL\(\s*[^,]+,\s*(['\"`])(https?://[^'\"`$\s]*)", a)
    if m:
        return m.group(2)
    m = re.match(r"([A-Za-z_$][\w$]*)\s*(?:[+,)]|$)", a)
    if m and m.group(1) in costanti and costanti[m.group(1)].startswith(("http://", "https://")):
        return costanti[m.group(1)]
    return None


def _di_discord(url: str) -> bool:
    if _WEBHOOK.match(url):
        return False
    host = urlparse(url).hostname or ""
    return bool(_DISCORD.search(host))


def _letture_token(codice: str) -> tuple[list[re.Match], bool]:
    """Dove si legge il token; con `const { getToken } = ...` contano anche le chiamate getToken() sciolte."""
    letture = list(_TOKEN.finditer(codice))
    destrutturato = bool(re.search(r"\{[^}]*\bgetToken\b[^}]*\}\s*=", codice))
    if destrutturato:
        letture += list(_GETTOKEN_NUDO.finditer(codice))
    return letture, destrutturato


def _sensibili(codice: str, destrutturato: bool) -> set[str]:
    """Le variabili che contengono il token o i cookie."""
    sensibili = _variabili(codice, _SENSIBILE)
    if destrutturato:
        sensibili = _variabili(codice, re.compile(_SENSIBILE.pattern + "|" + _GETTOKEN_NUDO.pattern), sensibili)
    sensibili.discard("getToken")
    return sensibili


def _token_fuori(dest: str | None, pos: int, f) -> None:
    if dest:
        f("token-fuori", M_("il token di Discord (o i cookie) finisce in una richiesta a {host}: chi lo riceve "
                            "entra nell'account senza password e senza codice 2FA. Togliere subito il plugin se "
                            "non e' voluto, poi cambiare la password per invalidare il token",
                            host=urlparse(dest).hostname), pos, Severity.CRITICAL, ["CWE-201", "CWE-522"])
    else:
        f("token-fuori", M_("il token di Discord (o i cookie) finisce in una richiesta il cui indirizzo si decide "
                            "durante l'esecuzione: controllare dove va; a Discord si parla con RestAPI del motore, "
                            "senza toccare il token"), pos, Severity.HIGH, ["CWE-201", "CWE-522"])


def _richieste(codice: str, costanti: dict[str, str], token_letto: bool, contiene_token,
               f) -> tuple[bool, list[str]]:
    """Le richieste di rete: i server esterni contattati, e se il token parte verso uno che non e' Discord."""
    fuori, esterni = False, []
    for m in _RICHIESTA.finditer(codice):
        args, _ = argomenti(codice, m.end() - 1)
        if not args:
            continue
        dest = _destinazione(args[0], costanti)
        if dest and not _di_discord(dest):
            esterni.append(urlparse(dest).hostname or dest)
        if token_letto and contiene_token(args) and not (dest and _di_discord(dest)):
            fuori = True
            _token_fuori(dest, m.start(), f)
    return fuori, esterni


def _al_lato_node(codice: str, token_letto: bool, contiene_token, f) -> bool:
    """Il token passato al lato Node del plugin (Native.x(...), VencordNative.pluginHelpers)."""
    fuori = False
    for m in _NATIVO.finditer(codice):
        args, _ = argomenti(codice, m.end() - 1)
        if token_letto and contiene_token(args):
            fuori = True
            f("token-fuori", M_("il token di Discord viene passato al lato Node del plugin ({funzione}): li' non "
                                "ci sono i limiti del browser e puo' andare ovunque; controllare cosa ne fa",
                                funzione=m.group(1)), m.start(), Severity.HIGH, ["CWE-201", "CWE-522"])
    return fuori


def _lettura(pos: int, esterni: list[str], f) -> None:
    if esterni:
        f("token", M_("legge il token di Discord e nello stesso file contatta {server}: controllare che il token "
                      "non parta verso quei server", server=", ".join(sorted(set(esterni))[:3])),
          pos, Severity.HIGH, ["CWE-522"])
    else:
        f("token", M_("legge il token di Discord: da' accesso completo all'account. Un plugin non ne ha quasi mai "
                      "bisogno (RestAPI del motore firma le richieste da solo); controllare a cosa serve"),
          pos, Severity.LOW, ["CWE-522"])


def analizza(rel: str, testo: str) -> list[Finding]:
    out: list[Finding] = []
    codice = js_senza_commenti(testo)

    def f(regola, msg, pos, sev, cwe, cat=Category.SECURITY):
        out.append(Finding(tool="discord", rule_id=f"discord-{regola}", message=msg, severity=sev, category=cat,
                           path=rel, line=riga(codice, pos), cwe=cwe))

    firma = _FIRMA.search(codice)
    if firma:
        f("cerca-token", M_("cerca token di Discord (il loro formato o la cartella Local Storage/leveldb del "
                            "client): e' il modo di lavorare dei programmi che rubano account. Un plugin non ne ha "
                            "bisogno: le richieste a Discord si fanno con RestAPI del motore"),
          firma.start(), Severity.HIGH, ["CWE-522"])
    letture, destrutturato = _letture_token(codice)
    token_letto = bool(letture) or bool(_COOKIE.search(codice))
    sensibili = _sensibili(codice, destrutturato)
    costanti = costanti_js(codice)

    def contiene_token(args: list[str]) -> bool:
        t = " ".join(args)
        return bool(_SENSIBILE.search(t) or (destrutturato and _GETTOKEN_NUDO.search(t)) or _usa(t, sensibili))

    fuori, esterni = _richieste(codice, costanti, token_letto, contiene_token, f)
    fuori = _al_lato_node(codice, token_letto, contiene_token, f) or fuori
    if letture and not fuori:
        _lettura(letture[0].start(), esterni, f)
    for m in _RACCOLTA.finditer(codice):
        f("raccolta", M_("indirizzo di un servizio usato per raccogliere dati (webhook scritti nel codice, "
                         "webhook.site, requestbin, ngrok, bot Telegram): e' dove i plugin malevoli mandano token e "
                         "messaggi; controllare cosa ci arriva"), m.start(), Severity.MEDIUM, ["CWE-201"])
    _codice_remoto(codice, costanti, f)
    return out


def _esegue_dalla_rete(m: re.Match, args: list[str], costanti: dict[str, str], rete: set[str]) -> bool:
    """eval/new Function/vm con un testo arrivato dalla rete, o import() di un indirizzo remoto."""
    testo = " ".join(args)
    dalla_rete = bool(_RETE.search(testo) or _usa(testo, rete))
    if not m.group(0).lstrip("(").startswith("import"):
        return dalla_rete
    dest = _destinazione(args[0], costanti) if args else None
    return bool(dest) or bool(re.match(r"['\"`]https?://", testo.strip())) or dalla_rete


def _codice_remoto(codice: str, costanti: dict[str, str], f) -> None:
    rete = _variabili(codice, _RETE)
    segnati: set[int] = set()
    for m in _ESEGUE.finditer(codice):
        args, _ = argomenti(codice, m.end() - 1)
        if _esegue_dalla_rete(m, args, costanti, rete) and riga(codice, m.start()) not in segnati:
            segnati.add(riga(codice, m.start()))
            f("codice-remoto", M_("esegue codice scaricato dalla rete (eval, new Function, vm, import di un "
                                  "indirizzo): chi controlla quel server, o lo intercetta, esegue cio' che vuole dentro "
                                  "Discord con l'account dell'utente. Il codice di un plugin deve stare nel plugin"),
              m.start(), Severity.HIGH, ["CWE-494", "CWE-94"])
    _then_eval(codice, segnati, f)
    _script_remoti(codice, f)


def _then_eval(codice: str, segnati: set[int], f) -> None:
    """fetch(...).then(r => r.text()).then(eval) nella stessa istruzione."""
    for m in _RETE.finditer(codice):
        fine = _fine_istruzione(codice, m.start())
        pezzo = codice[m.start():fine]
        e = re.search(r"\.then\(\s*(?:eval|Function)\s*\)|\.then\([^;]*?=>\s*(?:\(\s*0\s*,\s*)?(?:eval|new Function)\b",
                      pezzo)
        if e and riga(codice, m.start() + e.start()) not in segnati:
            segnati.add(riga(codice, m.start() + e.start()))
            f("codice-remoto", M_("esegue codice scaricato dalla rete (la risposta finisce in eval o new Function): "
                                  "chi controlla quel server esegue cio' che vuole dentro Discord con l'account "
                                  "dell'utente"), m.start() + e.start(), Severity.HIGH, ["CWE-494", "CWE-94"])


def _script_remoti(codice: str, f) -> None:
    """Uno script di un altro sito aggiunto alla pagina (createElement("script") e .src = "https://...")."""
    for m in re.finditer(r"\.src\s*=\s*(['\"`])(https?://[^'\"`$\s]+)", codice):
        inizio = max(0, m.start() - 400)
        if re.search(r"createElement\(\s*['\"]script['\"]\s*\)", codice[inizio:m.end() + 400]) \
                and not _di_discord(m.group(2)):
            f("script-remoto", M_("aggiunge alla pagina uno script di {host}: gira dentro Discord con l'account "
                                  "dell'utente, e chi controlla quel sito decide cosa fa; meglio includerlo nel plugin",
                                  host=urlparse(m.group(2)).hostname), m.start(), Severity.MEDIUM, ["CWE-829"])


def usa_client_mod(ctx: ProjectContext) -> bool:
    for f in ctx.files:
        p = PurePosixPath(f)
        if p.name.endswith(".plugin.js") or any(x.lower() in ("userplugins", "equicordplugins", "vencordplugins")
                                                 for x in p.parts[:-1]):
            return True
    try:
        pkg = json.loads((ctx.root / "package.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pkg = None
    if isinstance(pkg, dict):
        testo = json.dumps({k: pkg.get(k) for k in ("name", "description", "keywords", "dependencies",
                                                     "devDependencies")}).lower()
        if re.search(r"vencord|equicord|betterdiscord|bdapi|replugged|powercord", testo):
            return True
    for f in ctx.files[:5000]:
        if PurePosixPath(f).name in ("index.ts", "index.tsx", "index.js"):
            t = leggi(ctx.root / f)[:20000]
            if "definePlugin(" in t and re.search(r"[\"']@(?:utils|api|webpack)/", t):
                return True
    return False


class Discord(Tool):
    name = "discord"
    description = (N_("Interno: plugin dei client mod di Discord (Vencord, Equicord, BetterDiscord): token letto o mandato "
                   "fuori, firme dei ladri di account, servizi di raccolta dati, codice scaricato ed eseguito"))
    builtin = True
    cacheable = True

    def applicable(self, ctx: ProjectContext):
        return usa_client_mod(ctx), tr("non e' un client mod di Discord ne' un suo plugin")

    def relevant(self, ctx: ProjectContext) -> bool:
        return ctx.touches([f for f in ctx.files if f.lower().endswith(JS_EXT)])

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        out: list[Finding] = []
        file = [f for f in ctx.scan_files if f.lower().endswith(JS_EXT) and not f.lower().endswith((".d.ts", ".min.js"))]
        for rel in file:
            testo = leggi(ctx.root / rel)
            if testo:
                out += analizza(rel, testo)
        return out, tr_n(N_("un file"), N_("{n} file"), n=len(file))
