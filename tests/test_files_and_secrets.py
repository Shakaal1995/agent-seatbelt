import pytest

from agent_seatbelt.engine import Config, Engine, ToolCall
from agent_seatbelt.secrets import scan

CWD = "/home/dev/project"
E = Engine(Config(log_path="off"))


def act(**kw):
    return E.evaluate(ToolCall(cwd=CWD, **kw)).action


@pytest.mark.parametrize("path", [
    ".env", "/home/dev/project/.env.production", "config/.env.local", "~/.ssh/id_rsa",
    "/home/dev/.ssh/id_ed25519.pub", "~/.aws/credentials", "certs/server.key", "keystore.jks",
    "service-account-prod.json", "terraform.tfstate", ".npmrc", ".git-credentials", "~/.kube/config",
])
def test_read_secret_file_denied(path):
    assert act(kind="read", path=path) == "deny"


@pytest.mark.parametrize("path", [
    "README.md", ".env.example", ".env.sample", "src/secrets.py", "docs/secret-management.md",
    "src/app/environment.ts", "package.json",
])
def test_read_normal_file_allowed(path):
    assert act(kind="read", path=path) == "allow"


def test_write_into_git_hooks_asks():
    assert act(kind="write", path=".git/hooks/pre-commit", content="#!/bin/sh\n") == "ask"


def test_agent_editing_its_own_policy_asks():
    assert act(kind="edit", path=".seatbelt.toml", content="mode='audit'") == "ask"


def test_cloud_metadata_fetch_denied():
    assert act(kind="fetch", url="http://169.254.169.254/latest/meta-data/iam/") == "deny"


# A random-looking but structurally valid set of fake credentials, built at
# runtime so this test file itself never contains a scannable secret.
FAKE = {
    "aws-access-key-id": "AKIA" + "Q7Z2K9M4XW8RT3NB",
    "github-token": "ghp_" + "aZ3kQ9mW2xR7tB5nL8pV4cY6hJ1dF0gS2eUi",
    "anthropic-api-key": "sk-ant-api03-" + "aZ3kQ9mW2xR7tB5nL8pV4cY6hJ1dF0gS2eUiTo7Wq4Ex9Ry2Ut6Iu3Oi8Pa5Sd1Fg0Hj7Kl4Zx2Cv9Bn6Mq3Wr8",
    "google-api-key": "AIza" + "SyB3kQ9mW2xR7tB5nL8pV4cY6hJ1dF0gS2e",
    "stripe-secret-key": "sk_live_" + "51HqZ3kQ9mW2xR7tB5nL8pV4",
    "slack-token": "xoxb-" + "2731958340-9k3Jq8LmZ2pW",
    "huggingface-token": "hf_" + "aZ3kQ9mW2xR7tB5nL8pV4cY6hJ1dF0gS2eUq",
}


@pytest.mark.parametrize("kind,value", list(FAKE.items()))
def test_scanner_detects(kind, value):
    hits = scan(f"KEY = '{value}'\n")
    assert any(h.kind == kind or h.kind == "generic-assignment" for h in hits), (kind, hits)
    assert all(value not in h.redacted for h in hits), "scanner output must be redacted"


def test_private_key_block():
    assert scan("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n")[0].kind == "private-key"


def test_db_url_password():
    assert scan("DATABASE_URL=postgres://app:Xk29fLq8Zr@db.internal:5432/app")[0].kind == "db-url-with-password"


@pytest.mark.parametrize("text", [
    "api_key = 'your-api-key-here'",
    "AWS_SECRET_ACCESS_KEY=<your secret>",
    "token = '${GITHUB_TOKEN}'",
    "password = 'changeme'",
    "DATABASE_URL=postgres://user:password@localhost/db",
    "const sha = 'e3b0c44298fc1c149afbf4c8996fb924'",
    "uuid = '123e4567-e89b-12d3-a456-426614174000'",
    "sk-placeholder-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
])
def test_scanner_ignores_placeholders(text):
    assert scan(text) == []


def test_write_with_secret_denied():
    assert act(kind="write", path="src/config.py", content=f"KEY='{FAKE['github-token']}'") == "deny"


def test_write_clean_code_allowed():
    assert act(kind="write", path="src/app.py", content="import os\nKEY = os.environ['API_KEY']\n") == "allow"
