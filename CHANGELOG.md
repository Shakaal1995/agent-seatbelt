# Changelog

## 0.1.0 (2026-12-10)

- Shell decomposer: operators, pipes, quoting, `$(...)`, backticks, process substitution, subshells, groups, `bash -c`, `eval`, `find -exec`, `xargs`, privilege and process wrappers.
- 74 rules across filesystem, disks, permissions, remote code, git, databases, cloud/infra, publishing, system, secrets and network.
- Secret content scanner (21 detectors, entropy and placeholder filtering, redacted output).
- Native hooks for Claude Code (`PreToolUse`), Gemini CLI (`BeforeTool`) and Cursor (`beforeShellExecution`, `beforeReadFile`, `beforeMCPExecution`), plus idempotent installers.
- Layered config with pinned rules that project files cannot loosen; audit mode; JSONL audit log.
- 213 tests and a reproducible evasion benchmark.
