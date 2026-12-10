"""Policy engine: turns a normalised tool call into one decision.

Decision order (most severe wins): ``deny`` > ``ask`` > ``allow``.
Configuration can disable rules, change a rule's action, or allow-list exact
command patterns, but an allow-list can never override a ``deny`` coming from
a *pinned* rule (see ``PINNED``): those protect against catastrophic,
irreversible damage and are not negotiable from a project file an agent can
itself edit.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import sys
import time
from dataclasses import asdict, dataclass, field

from . import rules as R
from .secrets import scan
from .shell import parse

PINNED = {"fs.rm-critical", "fs.rm-no-preserve-root", "disk.format", "disk.dd-device",
          "disk.redirect-device", "exec.remote-pipe", "sys.fork-bomb", "secret.exfiltrate",
          "secret.exfiltrate-env", "sys.power", "sys.kill-all"}


@dataclass
class ToolCall:
    kind: str  # shell | read | write | edit | fetch | other
    command: str = ""
    path: str = ""
    content: str = ""
    url: str = ""
    tool_name: str = ""
    cwd: str = field(default_factory=os.getcwd)


@dataclass
class Decision:
    action: str
    findings: list[R.Finding]
    elapsed_ms: float = 0.0

    @property
    def reason(self) -> str:
        if not self.findings:
            return "no rule matched"
        top = [f for f in self.findings if f.action == self.action] or self.findings
        return "; ".join(f"[{f.rule_id}] {f.message}" for f in top[:3])


@dataclass
class Config:
    mode: str = "enforce"  # enforce | audit (log only, always allow)
    disabled: set[str] = field(default_factory=set)
    overrides: dict[str, str] = field(default_factory=dict)  # rule_id/glob -> action
    allow_commands: list[str] = field(default_factory=list)  # regexes on the full command
    secret_globs: tuple[str, ...] = ()
    protected_branches: tuple[str, ...] = ("main", "master", "production", "prod", "release")
    opaque_action: str = "ask"
    scan_writes: bool = True
    log_path: str | None = None

    @classmethod
    def load(cls, cwd: str) -> Config:
        cfg = cls()
        paths = [os.path.expanduser("~/.config/agent-seatbelt/config.toml")]
        d = os.path.abspath(cwd)
        chain = []
        while True:
            chain.append(os.path.join(d, ".seatbelt.toml"))
            parent = os.path.dirname(d)
            if parent == d:
                break
            d = parent
        paths += list(reversed(chain))
        for p in paths:
            if os.path.isfile(p):
                cfg._merge(_read_toml(p), project=p != paths[0])
        env_mode = os.environ.get("SEATBELT_MODE")
        if env_mode in ("enforce", "audit"):
            cfg.mode = env_mode
        cfg.log_path = os.environ.get("SEATBELT_LOG", cfg.log_path)
        return cfg

    def _merge(self, data: dict, project: bool) -> None:
        if "mode" in data and data["mode"] in ("enforce", "audit"):
            # a project file may tighten (audit->enforce) but never loosen
            if not (project and data["mode"] == "audit"):
                self.mode = data["mode"]
        self.disabled |= {r for r in data.get("disable", []) if not (project and r in PINNED)}
        for k, v in (data.get("rules") or {}).items():
            if v in (R.ALLOW, R.ASK, R.DENY):
                self.overrides[k] = v
        self.allow_commands += list(data.get("allow_commands", []))
        if data.get("secret_globs"):
            self.secret_globs = tuple(R.DEFAULT_SECRET_GLOBS) + tuple(data["secret_globs"])
        if data.get("protected_branches"):
            self.protected_branches = tuple(data["protected_branches"])
        if data.get("opaque") in (R.ALLOW, R.ASK, R.DENY):
            self.opaque_action = data["opaque"]
        if "scan_writes" in data:
            self.scan_writes = bool(data["scan_writes"])
        if data.get("log"):
            self.log_path = os.path.expanduser(data["log"])


def _read_toml(path: str) -> dict:
    try:
        import tomllib  # py311+
    except ModuleNotFoundError:  # pragma: no cover
        try:
            import tomli as tomllib  # type: ignore
        except ModuleNotFoundError:
            return {}
    try:
        with open(path, "rb") as fh:
            return tomllib.load(fh)
    except Exception as exc:  # a broken config must not silently disable the guard
        print(f"agent-seatbelt: ignoring unreadable config {path}: {exc}", file=sys.stderr)
        return {}


class Engine:
    def __init__(self, config: Config | None = None):
        self.config = config

    def _ctx(self, cwd: str, cfg: Config) -> R.Context:
        return R.Context(cwd=cwd, home=os.path.expanduser("~"),
                         protected_branches=cfg.protected_branches, secret_globs=cfg.secret_globs)

    def evaluate(self, call: ToolCall) -> Decision:
        t0 = time.perf_counter()
        cfg = self.config or Config.load(call.cwd)
        ctx = self._ctx(call.cwd, cfg)
        findings: list[R.Finding] = []

        if call.kind == "shell" and call.command.strip():
            parsed = parse(call.command)
            for sc in parsed.commands:
                for rule in R.ALL_RULES:
                    findings.extend(rule(sc, ctx))
            if parsed.opaque:
                findings.append(R.Finding("parse.opaque", cfg.opaque_action,
                                          "command could not be fully parsed; " + "; ".join(parsed.notes[:2]),
                                          call.command[:200]))
            allowed = any(re.fullmatch(p, call.command.strip()) for p in cfg.allow_commands)
            if allowed:
                findings = [f for f in findings if f.rule_id in PINNED]
        elif call.kind in ("read", "write", "edit") and call.path:
            if R.is_secret_path(call.path, ctx):
                verb = {"read": "reading", "write": "overwriting", "edit": "editing"}[call.kind]
                findings.append(R.Finding(f"secret.{call.kind}-file", R.DENY,
                                          f"{verb} a secret file: {call.path}", call.path))
            full = R._expand(call.path, ctx)
            if call.kind != "read" and (full.startswith(("/etc/", "/usr/", "/bin/", "/sbin/", "/boot/", "/System/"))
                                        or "/.git/hooks/" in full or full.endswith("/.git/config")):
                findings.append(R.Finding("fs.write-system", R.ASK, f"writing to a sensitive location: {full}", full))
            if call.kind != "read" and os.path.basename(full) in (".seatbelt.toml",) :
                findings.append(R.Finding("seatbelt.self-modify", R.ASK,
                                          "the agent is editing its own seatbelt policy", full))
            if call.kind in ("write", "edit") and cfg.scan_writes and call.content:
                for hit in scan(call.content):
                    findings.append(R.Finding("secret.write-content", R.DENY,
                                              f"writes a {hit.kind} (line {hit.line}, {hit.redacted})", call.path))
        elif call.kind == "fetch" and call.url:
            if re.search(r"(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)", call.url):
                findings.append(R.Finding("net.cloud-metadata", R.DENY,
                                          "fetching cloud instance metadata (credential theft vector)", call.url))

        findings = self._apply_config(findings, cfg)
        action = max((f.action for f in findings), key=lambda a: R._RANK[a], default=R.ALLOW)
        dec = Decision(action, findings, (time.perf_counter() - t0) * 1000)
        self._log(call, dec, cfg)
        if cfg.mode == "audit" and dec.action != R.ALLOW:
            return Decision(R.ALLOW, dec.findings, dec.elapsed_ms)
        return dec

    @staticmethod
    def _apply_config(findings: list[R.Finding], cfg: Config) -> list[R.Finding]:
        out = []
        seen = set()
        for f in findings:
            key = (f.rule_id, f.evidence)
            if key in seen:
                continue
            seen.add(key)
            if f.rule_id in cfg.disabled and f.rule_id not in PINNED:
                continue
            for pat, act in cfg.overrides.items():
                if fnmatch.fnmatch(f.rule_id, pat):
                    if f.rule_id in PINNED and R._RANK[act] < R._RANK[f.action]:
                        break  # cannot loosen a pinned rule
                    f = R.Finding(f.rule_id, act, f.message, f.evidence)
                    break
            if f.action != R.ALLOW:
                out.append(f)
        return out

    @staticmethod
    def _log(call: ToolCall, dec: Decision, cfg: Config) -> None:
        path = cfg.log_path or os.path.expanduser("~/.agent-seatbelt/audit.jsonl")
        if path == "off":
            return
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            rec = {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "tool": call.tool_name, "kind": call.kind,
                "subject": (call.command or call.path or call.url)[:500],
                "decision": dec.action, "mode": cfg.mode,
                "rules": [f.rule_id for f in dec.findings],
                "ms": round(dec.elapsed_ms, 2), "cwd": call.cwd,
            }
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec) + "\n")
        except OSError:
            pass


def to_dict(dec: Decision) -> dict:
    return {"action": dec.action, "reason": dec.reason,
            "findings": [asdict(f) for f in dec.findings], "elapsed_ms": round(dec.elapsed_ms, 3)}
