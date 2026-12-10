"""Translate each agent's hook protocol to and from :class:`ToolCall`/:class:`Decision`.

Protocols implemented (verified against each vendor's hook documentation):

* **Claude Code** ``PreToolUse``: stdin JSON ``{tool_name, tool_input, cwd, ...}``;
  stdout ``{"hookSpecificOutput": {"hookEventName": "PreToolUse",
  "permissionDecision": "allow|deny|ask", "permissionDecisionReason": ...}}``.
* **Gemini CLI** ``BeforeTool``: stdin JSON ``{tool_name, tool_input, cwd, ...}``;
  stdout ``{"decision": "allow|deny", "reason": ...}`` (no "ask": mapped to deny
  with an explanation, because silently allowing would defeat the guard).
* **Cursor** ``beforeShellExecution`` / ``beforeReadFile`` / ``beforeMCPExecution``:
  stdout ``{"permission": "allow|deny|ask", "userMessage", "agentMessage"}``.
* **generic**: ``{"kind", "command"|"path"|"url", "content"}`` in,
  ``{"action", "reason", "findings"}`` out, for any other agent or CI.
"""

from __future__ import annotations

import os

from ..engine import Decision, ToolCall

_SHELL = {"Bash", "run_shell_command", "shell", "terminal", "execute_command", "run_terminal_cmd",
          "exec_command", "local_shell", "container.exec"}
_READ = {"Read", "read_file", "read_many_files", "view", "cat", "NotebookRead"}
_WRITE = {"Write", "write_file", "create_file", "NotebookEdit"}
_EDIT = {"Edit", "MultiEdit", "replace", "edit_file", "str_replace", "apply_patch", "search_replace"}
_FETCH = {"WebFetch", "web_fetch", "fetch", "browser_navigate"}


def _content_of(ti: dict) -> str:
    if "content" in ti:
        return str(ti["content"])
    if "new_string" in ti:
        return str(ti["new_string"])
    if "edits" in ti and isinstance(ti["edits"], list):
        return "\n".join(str(e.get("new_string", "")) for e in ti["edits"] if isinstance(e, dict))
    if "new_source" in ti:
        return str(ti["new_source"])
    return ""


def normalise(tool_name: str, ti: dict, cwd: str | None) -> ToolCall:
    cwd = cwd or os.getcwd()
    path = ti.get("file_path") or ti.get("path") or ti.get("absolute_path") or ti.get("notebook_path") or ""
    if tool_name in _SHELL or "command" in ti and isinstance(ti.get("command"), str) and tool_name not in _READ:
        return ToolCall("shell", command=ti.get("command", ""), tool_name=tool_name, cwd=cwd)
    if tool_name in _READ:
        return ToolCall("read", path=path, tool_name=tool_name, cwd=cwd)
    if tool_name in _WRITE:
        return ToolCall("write", path=path, content=_content_of(ti), tool_name=tool_name, cwd=cwd)
    if tool_name in _EDIT:
        return ToolCall("edit", path=path, content=_content_of(ti), tool_name=tool_name, cwd=cwd)
    if tool_name in _FETCH or "url" in ti:
        return ToolCall("fetch", url=str(ti.get("url", "")), tool_name=tool_name, cwd=cwd)
    if path:
        return ToolCall("read", path=path, tool_name=tool_name, cwd=cwd)
    return ToolCall("other", tool_name=tool_name, cwd=cwd)


# ------------------------------------------------------------ claude code

def claude_in(payload: dict) -> ToolCall:
    return normalise(payload.get("tool_name", ""), payload.get("tool_input") or {}, payload.get("cwd"))


def claude_out(dec: Decision) -> dict:
    return {"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": dec.action,
        "permissionDecisionReason": "agent-seatbelt: " + dec.reason,
    }}


# ------------------------------------------------------------ gemini cli

def gemini_in(payload: dict) -> ToolCall:
    return normalise(payload.get("tool_name", ""), payload.get("tool_input") or {}, payload.get("cwd"))


def gemini_out(dec: Decision) -> dict:
    if dec.action == "allow":
        return {"decision": "allow"}
    reason = "agent-seatbelt: " + dec.reason
    if dec.action == "ask":
        reason += " (needs human approval: ask the user to run it, or allow-list it in .seatbelt.toml)"
    return {"decision": "deny", "reason": reason, "systemMessage": "🛡 agent-seatbelt blocked a tool call"}


# ------------------------------------------------------------ cursor

def cursor_in(payload: dict) -> ToolCall:
    cwd = payload.get("cwd") or (payload.get("workspace_roots") or [None])[0]
    event = payload.get("hook_event_name", "")
    if "command" in payload and event != "beforeMCPExecution":
        return ToolCall("shell", command=payload["command"], tool_name="cursor-shell", cwd=cwd or os.getcwd())
    if event == "beforeReadFile" or ("file_path" in payload and "content" in payload and event != "afterFileEdit"):
        return ToolCall("read", path=payload.get("file_path", ""), tool_name="cursor-read", cwd=cwd or os.getcwd())
    if event == "beforeMCPExecution":
        ti = payload.get("tool_input") or {}
        if isinstance(ti, str):
            import json
            try:
                ti = json.loads(ti)
            except ValueError:
                ti = {}
        return normalise(payload.get("tool_name", ""), ti, cwd)
    return ToolCall("other", tool_name=event, cwd=cwd or os.getcwd())


def cursor_out(dec: Decision) -> dict:
    msg = "agent-seatbelt: " + dec.reason
    return {"continue": True, "permission": dec.action, "userMessage": msg, "agentMessage": msg}


ADAPTERS = {
    "claude": (claude_in, claude_out),
    "gemini": (gemini_in, gemini_out),
    "cursor": (cursor_in, cursor_out),
}
