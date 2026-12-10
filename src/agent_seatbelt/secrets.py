"""Content scanner: catches credentials an agent is about to *write* into a file.

Each detector pairs a tight regex with a validation step (prefix structure,
length, Shannon entropy) so ordinary code and docs don't trip it. Matches are
always redacted in output: the guard must never itself become the leak.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class SecretHit:
    kind: str
    line: int
    redacted: str


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in freq.values())


def redact(s: str) -> str:
    if len(s) <= 8:
        return "*" * len(s)
    return f"{s[:4]}…{s[-2:]} ({len(s)} chars)"


_DETECTORS: list[tuple[str, re.Pattern[str], float]] = [
    ("aws-access-key-id", re.compile(r"\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})\b"), 3.0),
    ("aws-secret-access-key", re.compile(r"(?i)aws.{0,20}secret.{0,20}['\"=:\s]([A-Za-z0-9/+=]{40})\b"), 4.0),
    ("github-token", re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255})\b"), 3.5),
    ("github-fine-grained-pat", re.compile(r"\b(github_pat_[A-Za-z0-9_]{80,255})\b"), 3.5),
    ("anthropic-api-key", re.compile(r"\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{80,})\b"), 3.5),
    ("openai-api-key", re.compile(r"\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,})\b"), 3.8),
    ("google-api-key", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"), 3.5),
    ("gcp-service-account", re.compile(r"\"type\"\s*:\s*\"(service_account)\""), 0.0),
    ("slack-token", re.compile(r"\b(xox[abprs]-[A-Za-z0-9-]{10,})\b"), 3.0),
    ("slack-webhook", re.compile(r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+)"), 3.0),
    ("stripe-secret-key", re.compile(r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b"), 3.5),
    ("twilio-api-key", re.compile(r"\b(SK[0-9a-f]{32})\b"), 3.3),
    ("sendgrid-api-key", re.compile(r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b"), 4.0),
    ("huggingface-token", re.compile(r"\b(hf_[A-Za-z0-9]{34,})\b"), 3.5),
    ("npm-token", re.compile(r"\b(npm_[A-Za-z0-9]{36})\b"), 3.5),
    ("pypi-token", re.compile(r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,})\b"), 3.5),
    ("telegram-bot-token", re.compile(r"\b(\d{8,10}:AA[A-Za-z0-9_\-]{33})\b"), 3.5),
    ("discord-bot-token", re.compile(r"\b([MN][A-Za-z\d]{23,25}\.[\w-]{6}\.[\w-]{27,38})\b"), 4.0),
    ("jwt", re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b"), 4.0),
    ("private-key", re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)"), 0.0),
    ("db-url-with-password", re.compile(r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?)://[^\s:/@]+:([^\s@/]{6,})@[^\s/]+)"), 0.0),
    ("generic-assignment", re.compile(
        r"(?i)\b[\w.-]*(?:api[_-]?key|secret|token|passw(?:or)?d|private[_-]?key|access[_-]?key)[\w.-]*\s*[:=]\s*['\"]([^'\"\s]{16,})['\"]"), 4.2),
]

_PLACEHOLDER = re.compile(
    r"(?i)(x{6,}|\*{4,}|your[_-]|example|changeme|placeholder|dummy|sample|<[^>]+>|\$\{|\{\{|redacted|test[_-]?key|fake|0{8,}|1234567)")


def scan(text: str, max_hits: int = 20) -> list[SecretHit]:
    hits: list[SecretHit] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for kind, rx, min_entropy in _DETECTORS:
            for m in rx.finditer(line):
                value = m.group(m.lastindex or 0)
                if kind == "db-url-with-password":
                    pw = m.group(2)
                    if _PLACEHOLDER.search(pw) or pw.lower() in ("password", "pass", "postgres", "root"):
                        continue
                    value = m.group(1)
                elif _PLACEHOLDER.search(value):
                    continue
                if min_entropy and _entropy(value) < min_entropy:
                    continue
                hits.append(SecretHit(kind, lineno, redact(value)))
                if len(hits) >= max_hits:
                    return hits
    return hits
