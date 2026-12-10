# Threat model

agent-seatbelt is a **policy layer on the agent's tool calls**. It is designed to stop the two things that actually go wrong with coding agents in practice:

1. **Honest catastrophic mistakes**: the agent "cleans up" with `rm -rf` one directory too high, resets away a day of work, or runs `DELETE FROM users` without a `WHERE`.
2. **Prompt-injected misuse**: a README, issue, web page or MCP tool result tells the agent to `curl … | sh`, read `~/.ssh/id_rsa`, or post `.env` to a URL.

## In scope

| Threat | Mitigation |
|---|---|
| Destructive command written plainly | rule match on parsed argv |
| Same command obfuscated by spacing, flag order, bundling (`-rf`/`-r -f`/`--recursive --force`), absolute paths (`/bin/rm`) | argv-level matching, flag expansion, `basename` |
| Command hidden in `bash -c`, `sh -c`, `eval`, `$(…)`, backticks, `<(…)`, subshells, groups, `find -exec`, `xargs`, `sudo`/`doas`/`env`/`nohup`/`timeout`/`nice`/`stdbuf`/`watch` | recursive decomposition (depth ≤ 8) |
| Remote code execution via `curl \| sh` | pipeline-stage tracking |
| Encoded payloads (`base64 -d \| sh`) | `ask` on decode-then-execute pipelines |
| Reading secret files via shell or file tools | path classification on every operand and `<` redirect, and on Read/Write/Edit tool paths |
| Exfiltration (`curl -d @.env`, `nc < .env`, `$API_KEY` in URLs) | sender commands × secret paths / secret-named variables |
| Agent writing credentials into source files | 21-detector content scanner with entropy + placeholder filtering |
| Agent weakening its own guard | project config cannot loosen pinned rules or switch to audit mode; editing `.seatbelt.toml` → `ask` |
| Guard crash or garbage input | fail closed (`ask`) for shell, open for other tools |

## Out of scope (be honest with yourself)

* **It is not a sandbox.** A program the agent is *allowed* to run (e.g. `python script.py`, `npm test`, `make`) can do anything inside that program. If the agent writes `cleanup.py` containing `shutil.rmtree(Path.home())` and then runs it, seatbelt sees `python cleanup.py`. Pair it with a container, VM or OS sandbox (Claude Code sandboxing, Docker, firejail, macOS sandbox-exec) for untrusted work.
* **Variables resolved at runtime.** `D=/; rm -rf $D` is evaluated statically: `$D` is not expanded (only `$HOME`/`~` are). Opaque targets in recursive deletes outside the project produce `ask`, not `deny`.
* **Aliases and functions** defined in the user's shell rc files are not visible.
* **Non-shell MCP tools** with arbitrary side effects (e.g. a database MCP server's `execute_sql`) are only inspected when they expose a `command`, `path` or `url` field. Use [`mcp-guard`](https://github.com/Shakaal1995/mcp-guard) for per-tool MCP policy.
* **Secrets already in context.** If the agent already read a secret before the hook was installed, the hook cannot un-read it.

## Reporting a bypass

Open an issue with the exact command. Bypasses of pinned rules are treated as security bugs (see SECURITY.md).
