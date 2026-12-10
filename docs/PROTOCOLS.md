# Hook protocols

agent-seatbelt speaks each agent's native hook protocol. All three read one JSON object on stdin and expect one JSON object on stdout. `seatbelt hook <agent>` always exits `0` and expresses the decision in JSON, which is the method every vendor recommends.

## Claude Code: `PreToolUse`

Registered by `seatbelt install claude`:

```json
{ "hooks": { "PreToolUse": [ { "matcher": "*", "hooks": [ { "type": "command", "command": "seatbelt hook claude", "timeout": 10 } ] } ] } }
```

Input fields used: `tool_name`, `tool_input` (`command`, `file_path`, `content`, `new_string`, `edits[]`, `url`), `cwd`.

Output:

```json
{ "hookSpecificOutput": { "hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "agent-seatbelt: [fs.rm-critical] ..." } }
```

`allow`, `ask` and `deny` map one to one. The reason is shown to Claude so it can pick a safer approach.

## Gemini CLI: `BeforeTool`

Registered by `seatbelt install gemini` in `.gemini/settings.json`:

```json
{ "hooks": { "BeforeTool": [ { "matcher": ".*", "hooks": [ { "name": "agent-seatbelt", "type": "command", "command": "seatbelt hook gemini", "timeout": 10000 } ] } ] } }
```

Output is `{"decision": "allow"}` or `{"decision": "deny", "reason": "...", "systemMessage": "..."}`. Gemini CLI's `BeforeTool` has no "ask" decision, so `ask` is mapped to `deny` with a reason telling the model to ask the human. Silently allowing would defeat the point.

Tool names handled: `run_shell_command`, `read_file`, `read_many_files`, `write_file`, `replace`, `web_fetch`.

## Cursor: `beforeShellExecution`, `beforeReadFile`, `beforeMCPExecution`

Registered by `seatbelt install cursor` in `.cursor/hooks.json` (`"version": 1`). Output:

```json
{ "continue": true, "permission": "deny", "userMessage": "agent-seatbelt: ...", "agentMessage": "agent-seatbelt: ..." }
```

## Generic / CI

```bash
seatbelt check --json "terraform destroy"
# exit code: 0 allow · 1 ask · 2 deny
```

```python
from agent_seatbelt import Engine, ToolCall
Engine().evaluate(ToolCall("shell", command="git push -f origin main")).action  # 'deny'
```
