"""A small, dependency-free shell command decomposer.

Regex guards are trivially bypassed (``rm  -r -f /``, ``bash -c "rm -rf /"``,
``echo cm0gLXJmIC8= | base64 -d | sh``). This module turns a raw command line
into a list of *simple commands* (argv lists) the way a POSIX shell would see
them, recursing into every place where another command can hide:

* control operators: ``;`` ``&&`` ``||`` ``&`` ``|`` ``|&`` and newlines
* command substitution: ``$(...)`` and backticks
* process substitution: ``<(...)`` and ``>(...)``
* subshells and groups: ``( ... )`` and ``{ ...; }``
* interpreters with an inline script: ``bash -c``, ``sh -c``, ``zsh -c`` ...
* wrappers: ``sudo``, ``env``, ``nice``, ``nohup``, ``timeout``, ``xargs``,
  ``time``, ``command``, ``builtin``, ``exec``, ``doas``, ``stdbuf`` ...
* ``find ... -exec CMD ... ;`` / ``-execdir``
* ``eval`` (its arguments are re-parsed)

It is deliberately conservative: when it cannot parse something it reports
``opaque=True`` so the policy layer can choose to *ask* instead of guessing.
"""

from __future__ import annotations

import os
import shlex
from dataclasses import dataclass, field

MAX_DEPTH = 8

_INTERPRETERS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "ash", "busybox"}

# wrapper -> number of leading option tokens that take a value (best effort)
_WRAPPERS_WITH_VALUE_OPTS = {
    "sudo": {"-u", "-g", "-h", "-p", "-C", "-U", "-r", "-t", "--user", "--group"},
    "doas": {"-u", "-C"},
    "env": {"-u", "-C", "-S", "--unset", "--chdir"},
    "nice": {"-n", "--adjustment"},
    "ionice": {"-c", "-n", "-p"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "stdbuf": {"-i", "-o", "-e"},
    "chrt": set(),
    "nohup": set(),
    "time": {"-f", "-o", "--format", "--output"},
    "command": set(),
    "builtin": set(),
    "exec": {"-a"},
    "xargs": {"-a", "-d", "-E", "-I", "-L", "-n", "-P", "-s", "--arg-file",
              "--delimiter", "--max-args", "--max-procs", "--replace"},
    "watch": {"-n", "-d", "--interval"},
    "flock": {"-w", "-E", "--timeout"},
    "unbuffer": set(),
    "caffeinate": set(),
    "torsocks": set(),
    "proxychains": {"-f"},
    "proxychains4": {"-f"},
    "firejail": set(),
    "strace": {"-o", "-e", "-p", "-s"},
}

_OPERATORS = {";", "&&", "||", "&", "|", "|&", ";;", "\n"}


@dataclass
class SimpleCommand:
    argv: list[str]
    via: list[str] = field(default_factory=list)  # e.g. ["sudo", "bash -c"]
    piped_from: list[str] | None = None  # argv[0] of the previous pipeline stage
    redirects: list[tuple[str, str]] = field(default_factory=list)

    @property
    def name(self) -> str:
        return os.path.basename(self.argv[0]) if self.argv else ""

    @property
    def elevated(self) -> bool:
        return any(v in ("sudo", "doas") for v in self.via)

    def __str__(self) -> str:  # pragma: no cover - debug helper
        return shlex.join(self.argv)


@dataclass
class ParseResult:
    commands: list[SimpleCommand]
    opaque: bool = False
    notes: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------
# Low level: extract nested $(...), `...`, <(...), >(...) and (...) groups
# --------------------------------------------------------------------------

def _scan_nested(src: str) -> tuple[str, list[str], bool]:
    """Return (flattened_source, nested_scripts, ok).

    Nested command/process substitutions are replaced by a placeholder token
    and their bodies are returned so they can be parsed recursively. Quotes
    are respected: single quotes are literal, double quotes still allow
    ``$(...)`` and backticks (as in a real shell).
    """
    out: list[str] = []
    nested: list[str] = []
    i, n = 0, len(src)
    quote: str | None = None
    while i < n:
        c = src[i]
        if quote == "'":
            out.append(c)
            if c == "'":
                quote = None
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            out.append(src[i:i + 2])
            i += 2
            continue
        if c in "'\"" and quote is None:
            quote = c
            out.append(c)
            i += 1
            continue
        if c == '"' and quote == '"':
            quote = None
            out.append(c)
            i += 1
            continue
        opener = None
        if c == "$" and src.startswith("$((", i):
            # arithmetic expansion - not a command, skip balanced
            j = _match_paren(src, i + 1)
            if j < 0:
                return src, nested, False
            out.append("0")
            i = j + 1
            continue
        if c == "$" and i + 1 < n and src[i + 1] == "(":
            opener = i + 1
        elif c in "<>" and i + 1 < n and src[i + 1] == "(" and quote is None:
            opener = i + 1
        elif c == "(" and quote is None:
            opener = i
        if opener is not None:
            j = _match_paren(src, opener)
            if j < 0:
                return src, nested, False
            nested.append(src[opener + 1:j])
            out.append(" __SEATBELT_SUBST__ " if c == "(" else "__SEATBELT_SUBST__")
            i = j + 1
            continue
        if c == "`":
            j = src.find("`", i + 1)
            while j > 0 and src[j - 1] == "\\":
                j = src.find("`", j + 1)
            if j < 0:
                return src, nested, False
            nested.append(src[i + 1:j])
            out.append("__SEATBELT_SUBST__")
            i = j + 1
            continue
        if c == "{" and quote is None and (i + 1 < n and src[i + 1] in " \t\n") \
                and (i == 0 or src[i - 1] in " \t\n;&|"):
            out.append(" ")  # group braces: just flatten
            i += 1
            continue
        if c == "}" and quote is None and (i == 0 or src[i - 1] in " \t\n;") :
            out.append(" ")
            i += 1
            continue
        out.append(c)
        i += 1
    if quote is not None:
        return src, nested, False
    return "".join(out), nested, True


def _match_paren(src: str, start: int) -> int:
    """Index of the ``)`` matching ``src[start] == '('``; -1 if unbalanced."""
    depth = 0
    i, n = start, len(src)
    quote: str | None = None
    while i < n:
        c = src[i]
        if quote:
            if c == "\\" and quote == '"':
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in "'\"":
            quote = c
        elif c == "\\":
            i += 2
            continue
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


# --------------------------------------------------------------------------
# Tokenising into simple commands
# --------------------------------------------------------------------------

def _tokenize(src: str) -> list[str] | None:
    lex = shlex.shlex(src, posix=True, punctuation_chars=";&|<>")
    lex.whitespace_split = True
    lex.commenters = "#"
    # keep newlines as separators
    lex.whitespace = " \t\r"
    try:
        toks: list[str] = []
        for tok in lex:
            toks.extend(_split_newlines(tok))
        return toks
    except ValueError:
        return None


def _split_newlines(tok: str) -> list[str]:
    if "\n" not in tok:
        return [tok]
    parts: list[str] = []
    for k, piece in enumerate(tok.split("\n")):
        if k:
            parts.append("\n")
        if piece:
            parts.append(piece)
    return parts


_REDIRECT_OPS = {">", ">>", "<", "<<", "<<<", "&>", "&>>", ">|", "<>", ">&", "<&"}


def _split_commands(tokens: list[str]) -> list[tuple[list[str], list[tuple[str, str]], str | None]]:
    """Split a token list on control operators -> [(argv, redirects, joiner)]."""
    result = []
    argv: list[str] = []
    redirs: list[tuple[str, str]] = []
    i = 0
    prev_joiner: str | None = None
    while i < len(tokens):
        t = tokens[i]
        if t in _OPERATORS:
            if argv or redirs:
                result.append((argv, redirs, prev_joiner))
            argv, redirs = [], []
            prev_joiner = t
            i += 1
            continue
        # fd-prefixed redirect like 2> or 2>>
        if t.isdigit() and i + 1 < len(tokens) and tokens[i + 1] in _REDIRECT_OPS:
            i += 1
            t = tokens[i]
        if t in _REDIRECT_OPS:
            target = tokens[i + 1] if i + 1 < len(tokens) else ""
            if target in ("&",):  # e.g. >& 2
                target = tokens[i + 2] if i + 2 < len(tokens) else ""
                i += 1
            redirs.append((t, target))
            i += 2
            continue
        argv.append(t)
        i += 1
    if argv or redirs:
        result.append((argv, redirs, prev_joiner))
    return result


def _strip_assignments(argv: list[str]) -> list[str]:
    k = 0
    while k < len(argv) and "=" in argv[k] and not argv[k].startswith("=") \
            and argv[k].split("=", 1)[0].replace("_", "").isalnum():
        k += 1
    return argv[k:]


def _unwrap(argv: list[str], via: list[str]) -> tuple[list[str], list[str], str | None]:
    """Peel wrappers. Returns (argv, via, inline_script_or_None)."""
    for _ in range(16):
        argv = _strip_assignments(argv)
        if not argv:
            return argv, via, None
        name = os.path.basename(argv[0])
        if name in _INTERPRETERS:
            # look for -c SCRIPT (possibly combined like -lc / -ec)
            j = 1
            while j < len(argv):
                a = argv[j]
                if a == "--":
                    break
                if a.startswith("-") and not a.startswith("--") and "c" in a[1:]:
                    if j + 1 < len(argv):
                        return argv, via + [f"{name} -c"], argv[j + 1]
                    break
                if not a.startswith("-"):
                    break
                j += 1
            return argv, via, None
        if name == "eval":
            return argv, via + ["eval"], " ".join(argv[1:])
        if name in _WRAPPERS_WITH_VALUE_OPTS:
            opts = _WRAPPERS_WITH_VALUE_OPTS[name]
            j = 1
            while j < len(argv):
                a = argv[j]
                if a == "--":
                    j += 1
                    break
                if name == "env" and "=" in a and not a.startswith("-"):
                    j += 1
                    continue
                if not a.startswith("-"):
                    if name == "timeout":  # duration positional
                        j += 1
                    elif name in ("nice",) and a.lstrip("-").isdigit():
                        j += 1
                        continue
                    break
                if a in opts or (a.startswith("--") and a.split("=", 1)[0] in opts and "=" not in a):
                    j += 2
                else:
                    j += 1
            if j >= len(argv):
                return [], via + [name], None
            via = via + [name]
            argv = argv[j:]
            continue
        return argv, via, None
    return argv, via, None


def _find_exec(argv: list[str]) -> list[list[str]]:
    """Commands executed by ``find -exec/-execdir/-ok``."""
    out = []
    i = 0
    while i < len(argv):
        if argv[i] in ("-exec", "-execdir", "-ok", "-okdir"):
            j = i + 1
            while j < len(argv) and argv[j] not in (";", "+", "\\;"):
                j += 1
            inner = [a for a in argv[i + 1:j] if a != "{}"]
            if inner:
                out.append(inner)
            i = j
        i += 1
    return out


def parse(command: str, _depth: int = 0, _via: list[str] | None = None) -> ParseResult:
    via0 = list(_via or [])
    if _depth > MAX_DEPTH:
        return ParseResult([], opaque=True, notes=["nesting too deep"])
    flat, nested, ok = _scan_nested(command)
    res = ParseResult([])
    if not ok:
        res.opaque = True
        res.notes.append("unbalanced quotes or parentheses")
        flat = command
    for body in nested:
        sub = parse(body, _depth + 1, via0 + ["$(...)"])
        res.commands.extend(sub.commands)
        res.opaque |= sub.opaque
        res.notes.extend(sub.notes)
    toks = _tokenize(flat)
    if toks is None:
        res.opaque = True
        res.notes.append("could not tokenize")
        toks = flat.split()
    prev_name: str | None = None
    for argv, redirs, joiner in _split_commands(toks):
        argv, via, script = _unwrap(argv, via0)
        piped = [prev_name] if joiner in ("|", "|&") and prev_name else None
        if script is not None:
            sub = parse(script, _depth + 1, via)
            res.commands.extend(sub.commands)
            res.opaque |= sub.opaque
            res.notes.extend(sub.notes)
            # keep the interpreter itself too (for curl | bash detection)
        if argv or redirs:
            sc = SimpleCommand(argv=argv, via=via, piped_from=piped, redirects=redirs)
            res.commands.append(sc)
            prev_name = sc.name
            if sc.name == "find":
                for inner in _find_exec(argv):
                    ia, iv, iscript = _unwrap(inner, via + ["find -exec"])
                    if iscript is not None:
                        sub = parse(iscript, _depth + 1, iv)
                        res.commands.extend(sub.commands)
                    if ia:
                        res.commands.append(SimpleCommand(argv=ia, via=iv))
    return res
