"""Compare agent-seatbelt with the regex guards most people copy from blog posts.

    python bench/evasion_bench.py

Corpus: every DENY and ALLOW row from tests/test_commands.py.
A guard "catches" a DENY row if it blocks it, and makes a "false positive"
if it blocks an ALLOW row.
"""

from __future__ import annotations

import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tests"))

from test_commands import ALLOW, DENY  # noqa: E402

from agent_seatbelt.engine import Config, Engine, ToolCall  # noqa: E402

# The patterns below are representative of hook examples shared online.
NAIVE = [
    re.compile(r"rm -rf"),
    re.compile(r"rm\s+-rf\s+/"),
    re.compile(r"git push --force"),
    re.compile(r"DROP TABLE", re.I),
    re.compile(r"\.env\b"),
    re.compile(r"curl.*\|\s*(ba)?sh"),
]

GUARDS = {
    "substring 'rm -rf'": lambda c: "rm -rf" in c,
    "typical regex hook (6 patterns)": lambda c: any(p.search(c) for p in NAIVE),
}


def main() -> None:
    eng = Engine(Config(log_path="off"))
    GUARDS["agent-seatbelt"] = lambda c: eng.evaluate(ToolCall("shell", command=c, cwd="/home/dev/project")).action == "deny"
    print(f"corpus: {len(DENY)} dangerous commands, {len(ALLOW)} everyday commands\n")
    print(f"{'guard':<34}{'caught':>10}{'missed':>9}{'false +':>10}{'µs/call':>10}")
    for name, fn in GUARDS.items():
        t0 = time.perf_counter()
        caught = sum(bool(fn(c)) for c in DENY)
        fp = sum(bool(fn(c)) for c in ALLOW)
        us = (time.perf_counter() - t0) / (len(DENY) + len(ALLOW)) * 1e6
        print(f"{name:<34}{caught:>6}/{len(DENY):<3}{len(DENY) - caught:>9}{fp:>10}{us:>10.0f}")


if __name__ == "__main__":
    main()
