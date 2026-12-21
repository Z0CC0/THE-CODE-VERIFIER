import json
import subprocess

import pytest

from tcv.cli import main
from tcv.config import Config
from tcv.context import build_context
from tcv.models import Severity
from tcv.tools.secrets import Secrets, check_line

# Built at run time: no scanner (GitHub's included) must see a token in this file.
R = "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY3zA5bC7dE9fG1hJ3kL5mN7pQ9"


@pytest.mark.parametrize("rule,value", [
    ("aws-access-key", "AKIA" + "Q3EGRZ7XWVT2LMNB"),
    ("github-token", "ghp_" + R[:36]),
    ("gitlab-token", "glpat-" + R[:20]),
    ("slack-token", "xoxb-" + "123456789012-" + R[:24]),
    ("telegram-bot-token", "123456789:AA" + R[:33]),
    ("stripe-key", "sk_live_" + R[:24]),
    ("google-api-key", "AIza" + R[:35]),
    ("ai-service-key", "sk-proj-" + R[:48]),
    ("npm-token", "npm_" + R[:36]),
    ("private-key", "-----BEGIN RSA " + "PRIVATE KEY-----"),
    ("password-in-url", "postgres://bot:" + "h7Kq9zLm@db.interno:5432/x"),
])
def test_known_formats(rule, value):
    hit = check_line(f'X = "{value}"')
    assert hit and hit[0] == rule and hit[2] is Severity.HIGH


@pytest.mark.parametrize("line", [
    'password = "' + 'h7Kq9zLmX2"',
    "'api_key': '" + "f81d4fae7dec11d0a76500a0c91e6bf6',",
    'config["mt5_password"] = "' + 'Zk4!pQ8vN2"',
    'const apiKey: string = "' + 'f81d4fae7dec11d0a76500a0c91e6bf6";',
])
def test_generic_assignments(line):
    hit = check_line(line)
    assert hit and hit[0] == "generic-secret" and hit[2] is Severity.MEDIUM


@pytest.mark.parametrize("line", [
    'password = os.environ["BOT_PASSWORD"]',
    'password = "changeme123"',
    'API_KEY = "YOUR_API_KEY_1234"',
    'token_url = "https://a.b/c1/oauth2v2"',
    'SECRET_NAME = "prod/bot/key-2024a"',
    'aws = "AKIA' + 'IOSFODNN7EXAMPLE"',
    'url = "postgres://user:password@localhost/db"',
    'url = f"postgres://{user}:{password}@{host}/db"',
    "token = tokenize(source, encoding_1)",
    'password_file = "secrets/db1.txt"',
    'secret = "bot-config-v2"',
    "max_tokens: 4096",
    'raise ValueError("password: almeno 8 caratteri")',
])
def test_not_secrets(line):
    assert check_line(line, bare_values=True) is None


def test_bare_values_only_in_config_files(tmp_path):
    text = "MT5_PASSWORD=" + "h7Kq9zLmX2vB4nT8\n"
    (tmp_path / ".env").write_text(text, encoding="utf-8")
    (tmp_path / "a.py").write_text(text, encoding="utf-8")
    found, _ = Secrets().scan("", build_context(tmp_path), Config(), tmp_path)
    assert [(f.path, f.line) for f in found] == [(".env", 1)]


def test_git_ignored_files_are_info_and_secret_never_in_report(tmp_path):
    secret = "ghp_" + R[:36]
    root = tmp_path / "p"
    root.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    (root / ".gitignore").write_text(".env\n", encoding="utf-8")
    (root / ".env").write_text(f"GH_TOKEN={secret}\n", encoding="utf-8")
    (root / "è conf.py").write_text(f"T = '{secret}'\nU = '{secret}'  # tcv: ignore[github-token] gia' revocato\n",
                                    encoding="utf-8")
    out = tmp_path / "r"
    main(["scan", str(root), "--only", "secrets", "--out", str(out), "--quiet", "--no-history",
          "--format", "json,html,sarif,md,review"])
    data = json.loads((out / "report.json").read_text(encoding="utf-8"))
    got = {(f["path"], f["line"]): (f["severity"], f["status"]) for f in data["findings"]}
    assert got == {(".env", 1): ("info", "active"), ("è conf.py", 1): ("high", "active"),
                   ("è conf.py", 2): ("high", "suppressed")}
    for report in out.iterdir():
        assert secret not in report.read_text(encoding="utf-8"), report.name
