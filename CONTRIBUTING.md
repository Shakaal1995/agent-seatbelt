# Contributing

The most valuable contribution is **a command that gets through** (or a harmless one that gets blocked).

1. Add the exact command line to `DENY`, `ASK` or `ALLOW` in `tests/test_commands.py`.
2. Run `pytest`. It should fail.
3. Fix the rule in `src/agent_seatbelt/rules.py` (or the parser in `shell.py`) until the whole suite is green.
4. Run `python bench/evasion_bench.py` and paste the table in your PR.

Rules work on parsed `argv`, never on raw strings. If a fix needs a regex over the whole command line, the parser is probably missing a construct. Fix it there.

Dev setup:

```bash
pip install -e ".[dev]"
pytest && ruff check .
```
