"""Command line interface.

    seatbelt check "rm -rf ~"            # evaluate a command, exit 2 if denied
    seatbelt hook claude|gemini|cursor   # run as an agent hook (stdin -> stdout)
    seatbelt install claude|gemini|cursor [--user]
    seatbelt scan FILE...                # find secrets in files (pre-commit friendly)
    seatbelt rules                       # list built-in rules
    seatbelt log [-n 20]                 # show recent decisions
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from . import rules as R
from .adapters import ADAPTERS
from .engine import PINNED, Config, Decision, Engine, ToolCall, to_dict
from .secrets import scan

_COLORS = {"deny": "\033[31m", "ask": "\033[33m", "allow": "\033[32m"}


def _c(action: str, text: str) -> str:
    if not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
        return text
    return f"{_COLORS[action]}{text}\033[0m"


def cmd_check(a) -> int:
    command = " ".join(a.command) if len(a.command) > 1 else a.command[0]
    dec = Engine().evaluate(ToolCall("shell", command=command, cwd=a.cwd or os.getcwd(), tool_name="cli"))
    if a.json:
        print(json.dumps(to_dict(dec), indent=2))
    else:
        print(_c(dec.action, dec.action.upper()), "·", f"{dec.elapsed_ms:.2f} ms")
        for f in dec.findings:
            print(f"  {_c(f.action, f.action):>5}  {f.rule_id:<28} {f.message}")
    return {"allow": 0, "ask": 1, "deny": 2}[dec.action]


def cmd_hook(a) -> int:
    agent_in, agent_out = ADAPTERS[a.agent]
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw or "{}")
        call = agent_in(payload)
        dec = Engine().evaluate(call)
    except Exception as exc:  # fail closed on shell, open on everything else
        is_shell = '"command"' in raw
        action = "ask" if is_shell else "allow"
        dec = Decision(action, [R.Finding("seatbelt.internal-error", action, f"guard error: {exc}")])
    print(json.dumps(agent_out(dec)))
    return 0


_HOOK_CMD = "seatbelt hook {agent}"


def _merge_json(path: str, mutate) -> None:
    data = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            text = fh.read().strip()
            data = json.loads(text) if text else {}
    backup = path + ".seatbelt.bak"
    if os.path.exists(path) and not os.path.exists(backup):
        with open(backup, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
    mutate(data)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")


def cmd_install(a) -> int:
    root = os.path.expanduser("~") if a.user else os.getcwd()
    cmd = _HOOK_CMD.format(agent=a.agent)
    if a.agent == "claude":
        path = os.path.join(root, ".claude", "settings.json")

        def mutate(d):
            pre = d.setdefault("hooks", {}).setdefault("PreToolUse", [])
            if not any(h.get("command") == cmd for e in pre for h in e.get("hooks", [])):
                pre.append({"matcher": "*", "hooks": [{"type": "command", "command": cmd, "timeout": 10}]})
    elif a.agent == "gemini":
        path = os.path.join(root, ".gemini", "settings.json")

        def mutate(d):
            pre = d.setdefault("hooks", {}).setdefault("BeforeTool", [])
            if not any(h.get("command") == cmd for e in pre for h in e.get("hooks", [])):
                pre.append({"matcher": ".*", "hooks": [{"name": "agent-seatbelt", "type": "command",
                                                       "command": cmd, "timeout": 10000}]})
    else:
        path = os.path.join(root, ".cursor", "hooks.json")

        def mutate(d):
            d.setdefault("version", 1)
            hooks = d.setdefault("hooks", {})
            for ev in ("beforeShellExecution", "beforeReadFile", "beforeMCPExecution"):
                lst = hooks.setdefault(ev, [])
                if not any(h.get("command") == cmd for h in lst):
                    lst.append({"command": cmd})
    _merge_json(path, mutate)
    print(f"installed agent-seatbelt hook for {a.agent}: {path}")
    print("  test it:  seatbelt check 'rm -rf ~'")
    return 0


def cmd_scan(a) -> int:
    ctx = R.Context(cwd=os.getcwd(), home=os.path.expanduser("~"))
    bad = 0
    for p in a.files:
        if R.is_secret_path(p, ctx) and not a.content_only:
            print(f"{p}: secret file should not be committed")
            bad += 1
            continue
        try:
            with open(p, encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError:
            continue
        for h in scan(text):
            print(f"{p}:{h.line}: {h.kind} {h.redacted}")
            bad += 1
    return 1 if bad else 0


def cmd_rules(a) -> int:
    import inspect
    import re as _re

    from . import engine as E

    src = inspect.getsource(R) + inspect.getsource(E)
    prefixes = "fs|disk|perm|exec|git|db|infra|cloud|github|deploy|publish|sys|secret|net|parse|seatbelt"
    ids = sorted({i for i in _re.findall(rf'"((?:{prefixes})\.[a-z0-9\-]+)"', src)})
    for i in ids:
        print(f"{'* ' if i in PINNED else '  '}{i}")
    print(f"\n{len(ids)} rules (* = pinned, a project config can't loosen these)")
    return 0


def cmd_log(a) -> int:
    path = Config.load(os.getcwd()).log_path or os.path.expanduser("~/.agent-seatbelt/audit.jsonl")
    if not os.path.exists(path):
        print("no decisions logged yet")
        return 0
    with open(path, encoding="utf-8") as fh:
        lines = fh.readlines()[-a.n:]
    for ln in lines:
        r = json.loads(ln)
        print(f"{r['ts']}  {_c(r['decision'], r['decision']):<5}  {r['tool'] or r['kind']:<12} {r['subject'][:90]}")
    return 0


def _safe_console() -> None:
    """Windows consoles and CI pipes may not be UTF-8; never crash on a symbol."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure") and (stream.encoding or "").lower().replace("-", "") != "utf8":
            stream.reconfigure(errors="replace")


def main(argv: list[str] | None = None) -> int:
    _safe_console()
    p = argparse.ArgumentParser(prog="seatbelt", description="Parser-based guard for AI coding agents")
    p.add_argument("--version", action="version", version=f"agent-seatbelt {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("check", help="evaluate a shell command")
    c.add_argument("command", nargs="+")
    c.add_argument("--json", action="store_true")
    c.add_argument("--cwd")
    c.set_defaults(fn=cmd_check)

    h = sub.add_parser("hook", help="run as a hook for an agent (reads stdin)")
    h.add_argument("agent", choices=sorted(ADAPTERS))
    h.set_defaults(fn=cmd_hook)

    i = sub.add_parser("install", help="register the hook in an agent's settings")
    i.add_argument("agent", choices=sorted(ADAPTERS))
    i.add_argument("--user", action="store_true", help="install for all projects (home dir)")
    i.set_defaults(fn=cmd_install)

    s = sub.add_parser("scan", help="scan files for secrets")
    s.add_argument("files", nargs="+")
    s.add_argument("--content-only", action="store_true")
    s.set_defaults(fn=cmd_scan)

    r = sub.add_parser("rules", help="list rules")
    r.set_defaults(fn=cmd_rules)

    lg = sub.add_parser("log", help="show recent decisions")
    lg.add_argument("-n", type=int, default=20)
    lg.set_defaults(fn=cmd_log)

    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
