"""agent-seatbelt: a parser-based guard for AI coding agents."""

from .engine import Config, Decision, Engine, ToolCall
from .shell import parse

__all__ = ["Config", "Decision", "Engine", "ToolCall", "parse", "check"]
__version__ = "0.1.0"


def check(command: str, cwd: str | None = None) -> Decision:
    """Evaluate a shell command. ``check("rm -rf ~").action == "deny"``."""
    import os

    return Engine(Config()).evaluate(ToolCall("shell", command=command, cwd=cwd or os.getcwd()))
