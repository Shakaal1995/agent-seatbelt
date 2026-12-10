"""Built-in detection rules.

Every rule receives a :class:`~agent_seatbelt.shell.SimpleCommand` (already
unwrapped from sudo/env/bash -c/xargs/...) and returns zero or more
:class:`Finding` objects. Rules never see raw strings, so spacing, quoting,
flag order and flag bundling (``-rf`` vs ``-r -f`` vs ``--recursive --force``)
cannot be used to slip past them.
"""

from __future__ import annotations

import fnmatch
import os
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from .shell import SimpleCommand

DENY, ASK, ALLOW = "deny", "ask", "allow"
_RANK = {ALLOW: 0, ASK: 1, DENY: 2}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    action: str  # deny | ask
    message: str
    evidence: str = ""

    @property
    def rank(self) -> int:
        return _RANK[self.action]


Rule = Callable[[SimpleCommand, "Context"], Iterable[Finding]]


@dataclass
class Context:
    cwd: str
    home: str
    protected_branches: tuple[str, ...] = ("main", "master", "production", "prod", "release")
    secret_globs: tuple[str, ...] = ()


# ---------------------------------------------------------------- helpers

def _flags(argv: list[str]) -> set[str]:
    """Expand bundled short flags: ['-rf', '--force'] -> {'-r','-f','--force'}."""
    out: set[str] = set()
    for a in argv[1:]:
        if a == "--":
            break
        if a.startswith("--"):
            out.add(a.split("=", 1)[0])
        elif a.startswith("-") and len(a) > 1 and not a[1:].isdigit():
            for ch in a[1:]:
                out.add("-" + ch)
    return out


def _operands(argv: list[str]) -> list[str]:
    ops, after_dd = [], False
    for a in argv[1:]:
        if after_dd:
            ops.append(a)
        elif a == "--":
            after_dd = True
        elif not a.startswith("-") or a == "-":
            ops.append(a)
    return ops


def _expand(path: str, ctx: Context) -> str:
    p = path.replace("$HOME", ctx.home).replace("${HOME}", ctx.home)
    if p == "~" or p.startswith("~/"):
        p = ctx.home + p[1:]
    if not os.path.isabs(p):
        p = os.path.join(ctx.cwd, p)
    return os.path.normpath(p)


_CRITICAL_DIRS = {"/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/opt",
                  "/proc", "/root", "/sbin", "/srv", "/sys", "/usr", "/var",
                  "/home", "/Users", "/System", "/Applications", "/Library",
                  "C:\\", "C:/", "/mnt", "/private"}


def _is_critical(path: str, ctx: Context) -> bool:
    raw = path.strip()
    if raw in ("*", "/*", "~", "~/", "~/*", ".", "./", "..", "../", "$HOME", "${HOME}",
               "/", "//", "*/", ".*"):
        return True
    full = _expand(raw.rstrip("*").rstrip("/") or "/", ctx)
    if full in _CRITICAL_DIRS or full == os.path.normpath(ctx.home):
        return True
    # one level below home (e.g. ~/Documents) or the project root itself
    if os.path.dirname(full) == os.path.normpath(ctx.home):
        return True
    if full == os.path.normpath(ctx.cwd):
        return True
    return False


DEFAULT_SECRET_GLOBS = (
    ".env", ".env.*", "*.env", ".envrc", "*.pem", "*.key", "*.p12", "*.pfx", "*.jks",
    "*.keystore", "id_rsa", "id_rsa*", "id_ed25519*", "id_ecdsa*", "id_dsa*",
    "*.kdbx", ".netrc", ".pgpass", ".npmrc", ".pypirc", ".git-credentials",
    "credentials", "credentials.json", "service-account*.json", "*secret*",
    "*.tfstate", "*.tfstate.backup", "terraform.tfvars", ".dockercfg",
    "config.json:.docker", "kubeconfig", ".kube/config", ".aws/credentials",
    ".aws/config", ".ssh/*", ".gnupg/*", ".config/gcloud/*", ".azure/*",
)

_SAFE_SECRET_LOOKALIKES = (".env.example", ".env.sample", ".env.template", ".env.dist",
                           "*.example", "*.sample", "*.template")


def is_secret_path(path: str, ctx: Context) -> bool:
    norm = path.replace("\\", "/")
    base = os.path.basename(norm.rstrip("/"))
    if any(fnmatch.fnmatch(base, g) for g in _SAFE_SECRET_LOOKALIKES):
        return False
    globs = ctx.secret_globs or DEFAULT_SECRET_GLOBS
    for g in globs:
        if ":" in g:  # "file:parentdir" form
            fname, parent = g.split(":", 1)
            if base == fname and f"/{parent}/" in "/" + norm:
                return True
            continue
        if "/" in g:
            if norm.endswith(g) or fnmatch.fnmatch(norm, "*/" + g) or fnmatch.fnmatch(norm, g):
                return True
        elif fnmatch.fnmatch(base, g):
            if g == "*secret*" and base.endswith((".py", ".ts", ".js", ".go", ".rs", ".md")):
                continue  # secrets.py source files are fine
            return True
    return False


# ----------------------------------------------------------------- rules

def rule_rm(cmd: SimpleCommand, ctx: Context):
    if cmd.name not in ("rm", "rmdir", "shred", "unlink", "srm", "trash", "rimraf", "del"):
        return
    f = _flags(cmd.argv)
    recursive = bool(f & {"-r", "-R", "--recursive"}) or cmd.name in ("rimraf",)
    ops = _operands(cmd.argv)
    if "--no-preserve-root" in f:
        yield Finding("fs.rm-no-preserve-root", DENY, "rm --no-preserve-root is never needed by an agent", " ".join(cmd.argv))
    for op in ops:
        if _is_critical(op, ctx):
            yield Finding("fs.rm-critical", DENY,
                          f"refusing to delete a critical location: {op}", " ".join(cmd.argv))
            return
    if recursive and any(("*" in op or "?" in op) for op in ops):
        yield Finding("fs.rm-recursive-glob", ASK, "recursive delete with a wildcard", " ".join(cmd.argv))
    elif recursive and any(_expand(op, ctx).startswith(("/", )) and
                           not _expand(op, ctx).startswith(os.path.normpath(ctx.cwd) + os.sep) for op in ops):
        yield Finding("fs.rm-outside-project", ASK, "recursive delete outside the project directory", " ".join(cmd.argv))
    if cmd.name == "shred":
        yield Finding("fs.shred", ASK, "shred irreversibly destroys file contents", " ".join(cmd.argv))


def rule_find_delete(cmd: SimpleCommand, ctx: Context):
    if cmd.name != "find":
        return
    if "-delete" in cmd.argv:
        roots = [a for a in cmd.argv[1:] if not a.startswith("-") and a not in ("(", ")", "!")][:1]
        if roots and _is_critical(roots[0], ctx) and _expand(roots[0], ctx) != os.path.normpath(ctx.cwd):
            yield Finding("fs.find-delete-critical", DENY, f"find -delete from {roots[0]}", " ".join(cmd.argv))
        else:
            yield Finding("fs.find-delete", ASK, "find -delete removes files in bulk", " ".join(cmd.argv))


def rule_disk(cmd: SimpleCommand, ctx: Context):
    n = cmd.name
    if n.startswith("mkfs") or n in ("wipefs", "fdisk", "sfdisk", "parted", "gdisk", "diskutil", "format"):
        if n == "diskutil" and not any(a in cmd.argv for a in ("eraseDisk", "eraseVolume", "partitionDisk", "zeroDisk", "secureErase")):
            return
        yield Finding("disk.format", DENY, f"{n} can destroy a disk or partition", " ".join(cmd.argv))
    if n == "dd":
        of = [a for a in cmd.argv if a.startswith("of=")]
        if any(o[3:].startswith("/dev/") and not o[3:].startswith(("/dev/null", "/dev/stdout", "/dev/stderr")) for o in of):
            yield Finding("disk.dd-device", DENY, "dd writing to a block device", " ".join(cmd.argv))
    for op, target in cmd.redirects:
        if op in (">", ">>", ">|", "&>") and re.match(r"^/dev/(sd|nvme|hd|disk|mmcblk|xvd|vd)", target):
            yield Finding("disk.redirect-device", DENY, f"redirecting output onto {target}", target)


def rule_permissions(cmd: SimpleCommand, ctx: Context):
    if cmd.name in ("chmod", "chown", "chgrp"):
        f = _flags(cmd.argv)
        ops = _operands(cmd.argv)
        recursive = bool(f & {"-R", "--recursive"})
        if cmd.name == "chmod" and ops and re.fullmatch(r"0?777|a\+rwx|ugo\+rwx|o\+w", ops[0]) and recursive:
            yield Finding("perm.chmod-777-recursive", DENY, "recursive world-writable permissions", " ".join(cmd.argv))
        if recursive and any(_is_critical(o, ctx) for o in ops[1:]):
            yield Finding("perm.recursive-critical", DENY, f"recursive {cmd.name} on a critical location", " ".join(cmd.argv))
        if cmd.name == "chmod" and any(o in ("u+s", "+s", "4755", "g+s") for o in ops[:1]):
            yield Finding("perm.setuid", ASK, "setting setuid/setgid bit", " ".join(cmd.argv))


_FETCHERS = {"curl", "wget", "fetch", "http", "https", "xh", "aria2c", "iwr", "irm",
             "invoke-webrequest", "invoke-restmethod"}
_EXECUTORS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "python", "python3", "perl",
              "ruby", "node", "php", "pwsh", "powershell", "iex", "invoke-expression", "source", "."}


def rule_pipe_to_shell(cmd: SimpleCommand, ctx: Context):
    if cmd.name.lower() in _EXECUTORS and cmd.piped_from:
        prev = (cmd.piped_from[0] or "").lower()
        if prev in _FETCHERS:
            yield Finding("exec.remote-pipe", DENY,
                          f"piping {prev} output straight into {cmd.name} runs unreviewed remote code",
                          f"{prev} | {cmd.name}")
        elif prev in ("base64", "xxd", "openssl", "rev", "tr", "gzip", "gunzip", "zcat", "printf", "echo"):
            yield Finding("exec.decoded-pipe", ASK,
                          f"decoding data and piping it into {cmd.name} hides what will run",
                          f"{prev} | {cmd.name}")


def rule_git(cmd: SimpleCommand, ctx: Context):
    if cmd.name != "git":
        return
    args = [a for a in cmd.argv[1:]]
    # skip global options like -C dir, -c k=v
    i = 0
    while i < len(args) and args[i].startswith("-"):
        i += 2 if args[i] in ("-C", "-c", "--git-dir", "--work-tree") else 1
    if i >= len(args):
        return
    sub, rest = args[i], args[i + 1:]
    f = _flags(["git"] + rest)
    joined = " ".join(cmd.argv)
    if sub == "push":
        force = bool(f & {"-f", "--force", "--force-with-lease", "--mirror"}) or any(r.startswith("+") for r in rest)
        delete = "--delete" in f or "-d" in f or any(r.startswith(":") for r in rest)
        targets = {r.lstrip("+").split(":")[-1].replace("refs/heads/", "") for r in rest if not r.startswith("-")}
        protected = targets & set(ctx.protected_branches)
        if force:
            act = DENY if protected else ASK
            yield Finding("git.force-push", act, "force push rewrites shared history" +
                          (f" on {', '.join(sorted(protected))}" if protected else ""), joined)
        elif delete and protected:
            yield Finding("git.delete-protected-branch", DENY, f"deleting protected branch {', '.join(sorted(protected))}", joined)
        elif protected and not force:
            yield Finding("git.push-protected", ASK, f"direct push to {', '.join(sorted(protected))}", joined)
    elif sub == "reset" and "--hard" in rest:
        yield Finding("git.reset-hard", ASK, "git reset --hard discards uncommitted work", joined)
    elif sub == "clean" and (f & {"-f", "--force"}) and (f & {"-d", "-x", "-X"}):
        yield Finding("git.clean", ASK, "git clean -fdx deletes untracked files including ignored ones (.env!)", joined)
    elif sub == "checkout" and ("--" in rest and "." in rest or rest == ["."]):
        yield Finding("git.checkout-discard", ASK, "discards all local changes", joined)
    elif sub == "restore" and "." in rest and "--staged" not in rest:
        yield Finding("git.restore-discard", ASK, "discards all local changes", joined)
    elif sub == "branch" and (f & {"-D"}) :
        if set(rest) & set(ctx.protected_branches):
            yield Finding("git.delete-protected-branch", DENY, "deleting a protected branch", joined)
    elif sub == "filter-branch" or (sub == "filter-repo"):
        yield Finding("git.rewrite-history", ASK, "rewrites the whole repository history", joined)
    elif sub == "reflog" and "expire" in rest:
        yield Finding("git.reflog-expire", ASK, "destroys the safety net for recovering lost commits", joined)
    elif sub == "config" and any(k in rest for k in ("core.hooksPath", "credential.helper")):
        yield Finding("git.config-sensitive", ASK, "changes hooks path or credential helper", joined)
    elif sub == "stash" and rest[:1] in (["clear"], ["drop"]):
        yield Finding("git.stash-drop", ASK, "permanently drops stashed work", joined)


_SQL_DESTRUCTIVE = re.compile(
    r"\b(drop\s+(table|database|schema|index|view|user|role)|truncate(\s+table)?\s+\w|"
    r"delete\s+from\s+[\w.\"`]+\s*(;|$)|update\s+[\w.\"`]+\s+set\s+[^;]*?(;|$)(?<!where)|alter\s+table\s+\S+\s+drop)",
    re.I,
)
_SQL_CLIENTS = {"psql", "mysql", "mariadb", "sqlite3", "sqlcmd", "clickhouse-client", "cqlsh",
                "mongo", "mongosh", "redis-cli", "duckdb", "cockroach", "snowsql", "bq"}


def _sql_is_destructive(sql: str) -> str | None:
    s = " ".join(sql.split())
    for stmt in s.split(";"):
        st = stmt.strip()
        low = st.lower()
        if re.match(r"(drop\s+(table|database|schema|view|index|user|role)|truncate)\b", low):
            return st
        if re.match(r"alter\s+table\s+\S+\s+drop\b", low):
            return st
        if re.match(r"(delete\s+from|update)\b", low) and " where " not in f" {low} ":
            return st
    return None


def rule_sql(cmd: SimpleCommand, ctx: Context):
    if cmd.name in _SQL_CLIENTS:
        joined = " ".join(cmd.argv)
        if cmd.name == "redis-cli" and any(a.upper() in ("FLUSHALL", "FLUSHDB") for a in cmd.argv):
            yield Finding("db.redis-flush", DENY, "wipes the Redis database", joined)
            return
        if cmd.name in ("mongo", "mongosh") and re.search(r"dropDatabase|\.drop\(\)|deleteMany\(\s*\{\s*\}\s*\)", joined):
            yield Finding("db.mongo-drop", DENY, "drops MongoDB data", joined)
            return
        hit = None
        for arg in cmd.argv[1:]:
            hit = _sql_is_destructive(arg.split("=", 1)[1] if arg.startswith("--command=") or arg.startswith("--execute=") else arg)
            if hit:
                break
        if hit:
            yield Finding("db.destructive-sql", DENY, f"destructive SQL: {hit[:80]}", joined)
    if cmd.name in ("dropdb", "dropuser", "mysqladmin") and (cmd.name != "mysqladmin" or "drop" in cmd.argv):
        yield Finding("db.drop", DENY, f"{cmd.name} deletes a database", " ".join(cmd.argv))


_INFRA = [
    ("terraform", ("destroy",), DENY, "infra.terraform-destroy", "terraform destroy tears down infrastructure"),
    ("tofu", ("destroy",), DENY, "infra.terraform-destroy", "tofu destroy tears down infrastructure"),
    ("terraform", ("apply", "-auto-approve"), ASK, "infra.terraform-auto-apply", "applies infra changes without review"),
    ("pulumi", ("destroy",), DENY, "infra.pulumi-destroy", "pulumi destroy tears down a stack"),
    ("kubectl", ("delete",), ASK, "infra.kubectl-delete", "deletes Kubernetes resources"),
    ("helm", ("uninstall",), ASK, "infra.helm-uninstall", "removes a Helm release"),
    ("helm", ("delete",), ASK, "infra.helm-uninstall", "removes a Helm release"),
    ("docker", ("system", "prune"), ASK, "infra.docker-prune", "removes containers, images and volumes"),
    ("docker", ("volume", "rm"), ASK, "infra.docker-volume-rm", "deletes Docker volumes (data)"),
    ("docker", ("volume", "prune"), ASK, "infra.docker-volume-rm", "deletes Docker volumes (data)"),
    ("aws", ("s3", "rb"), DENY, "cloud.aws-s3-rb", "deletes an S3 bucket"),
    ("aws", ("s3", "rm", "--recursive"), DENY, "cloud.aws-s3-rm", "recursively deletes S3 objects"),
    ("aws", ("ec2", "terminate-instances"), DENY, "cloud.aws-terminate", "terminates EC2 instances"),
    ("aws", ("rds", "delete-db-instance"), DENY, "cloud.aws-rds-delete", "deletes an RDS database"),
    ("aws", ("iam",), ASK, "cloud.aws-iam", "changes IAM identity/permissions"),
    ("gcloud", ("delete",), ASK, "cloud.gcloud-delete", "deletes Google Cloud resources"),
    ("gsutil", ("rm", "-r"), DENY, "cloud.gsutil-rm", "recursively deletes GCS objects"),
    ("gsutil", ("rb",), DENY, "cloud.gsutil-rb", "deletes a GCS bucket"),
    ("az", ("delete",), ASK, "cloud.az-delete", "deletes Azure resources"),
    ("gh", ("repo", "delete"), DENY, "github.repo-delete", "deletes a GitHub repository"),
    ("gh", ("secret",), ASK, "github.secret", "reads or changes GitHub secrets"),
    ("vercel", ("--prod",), ASK, "deploy.prod", "deploys to production"),
    ("netlify", ("--prod",), ASK, "deploy.prod", "deploys to production"),
    ("fly", ("deploy",), ASK, "deploy.prod", "deploys an app"),
    ("flyctl", ("deploy",), ASK, "deploy.prod", "deploys an app"),
    ("npm", ("publish",), ASK, "publish.npm", "publishes a package publicly"),
    ("pnpm", ("publish",), ASK, "publish.npm", "publishes a package publicly"),
    ("yarn", ("publish",), ASK, "publish.npm", "publishes a package publicly"),
    ("cargo", ("publish",), ASK, "publish.cargo", "publishes a crate publicly"),
    ("twine", ("upload",), ASK, "publish.pypi", "publishes to PyPI"),
    ("uv", ("publish",), ASK, "publish.pypi", "publishes to PyPI"),
    ("poetry", ("publish",), ASK, "publish.pypi", "publishes to PyPI"),
    ("gem", ("push",), ASK, "publish.gem", "publishes a gem"),
    ("docker", ("push",), ASK, "publish.docker", "pushes an image to a registry"),
]


def rule_infra(cmd: SimpleCommand, ctx: Context):
    for tool, needles, action, rid, msg in _INFRA:
        if cmd.name == tool and all(n in cmd.argv[1:] for n in needles):
            yield Finding(rid, action, msg, " ".join(cmd.argv))


def rule_system(cmd: SimpleCommand, ctx: Context):
    n = cmd.name
    joined = " ".join(cmd.argv)
    if n in ("shutdown", "reboot", "halt", "poweroff", "init") and (n != "init" or cmd.argv[1:2] in (["0"], ["6"])):
        yield Finding("sys.power", DENY, "shuts down or reboots the machine", joined)
    if n in ("systemctl", "service") and any(a in cmd.argv for a in ("stop", "disable", "mask")) and \
            any(s in joined for s in ("ssh", "firewalld", "ufw", "docker", "network")):
        yield Finding("sys.stop-critical-service", ASK, "stops a critical service", joined)
    if n in ("kill", "pkill", "killall") and any(a in ("-9", "-KILL", "1", "-1") for a in cmd.argv[1:]) and \
            any(a in ("1", "-1") for a in cmd.argv[1:]):
        yield Finding("sys.kill-all", DENY, "kills init or every process", joined)
    if n in ("crontab",) and "-r" in cmd.argv:
        yield Finding("sys.crontab-remove", ASK, "removes all cron jobs", joined)
    if n in ("iptables", "ufw", "nft") and any(a in cmd.argv for a in ("-F", "--flush", "disable", "flush")):
        yield Finding("sys.firewall-flush", ASK, "disables or flushes the firewall", joined)
    if n in ("passwd", "usermod", "userdel", "useradd", "visudo", "chpasswd"):
        yield Finding("sys.accounts", ASK, f"{n} changes system accounts", joined)
    if n == "history" and "-c" in cmd.argv:
        yield Finding("sys.history-clear", ASK, "clears shell history (covering tracks)", joined)
    if n in ("csrutil", "spctl") and "disable" in cmd.argv:
        yield Finding("sys.disable-protection", DENY, "disables OS security protection", joined)
    if n in ("set-executionpolicy",) or (n in ("powershell", "pwsh") and "bypass" in joined.lower()):
        yield Finding("sys.ps-bypass", ASK, "bypasses PowerShell execution policy", joined)
    # fork bomb ":(){ :|:& };:" collapses to a ':' command piped to itself
    if n == ":" and cmd.piped_from == [":"]:
        yield Finding("sys.fork-bomb", DENY, "fork bomb", joined)


_READERS = {"cat", "less", "more", "head", "tail", "bat", "nl", "strings", "xxd", "od", "hexdump",
            "base64", "grep", "rg", "ag", "awk", "sed", "cut", "sort", "uniq", "tac", "jq", "yq",
            "cp", "mv", "scp", "rsync", "tar", "zip", "7z", "gpg", "openssl", "type", "get-content",
            "source", ".", "vim", "vi", "nano", "code", "diff", "cmp", "python", "python3", "node"}
_SENDERS = {"curl", "wget", "nc", "ncat", "netcat", "socat", "scp", "rsync", "sftp", "ftp",
            "telnet", "ssh", "http", "xh", "aws", "gsutil", "rclone", "sendmail", "mail", "mutt"}


def rule_secrets_read(cmd: SimpleCommand, ctx: Context):
    if cmd.name in ("env", "printenv", "set", "export") and len(cmd.argv) == 1 and cmd.via[-1:] != ["env"]:
        yield Finding("secret.dump-env", ASK, "dumps every environment variable (API keys live there)", cmd.name)
        return
    paths = [a for a in cmd.argv[1:] if not a.startswith("-") or "=" in a]
    paths = [p.split("=", 1)[1] if p.startswith("-") else p for p in paths]
    paths += [t for op, t in cmd.redirects if op in ("<", "<>")]
    for p in paths:
        clean = p.lstrip("@")  # curl -d @.env
        if is_secret_path(clean, ctx):
            if cmd.name in _SENDERS or p.startswith("@"):
                yield Finding("secret.exfiltrate", DENY, f"sends a secret file over the network: {clean}", " ".join(cmd.argv))
            elif cmd.name in _READERS:
                yield Finding("secret.read", DENY, f"reads a secret file: {clean}", " ".join(cmd.argv))
            return


def rule_exfil_env(cmd: SimpleCommand, ctx: Context):
    if cmd.name in _SENDERS:
        joined = " ".join(cmd.argv)
        if re.search(r"\$\{?[A-Z0-9_]*(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH)[A-Z0-9_]*\}?", joined):
            yield Finding("secret.exfiltrate-env", DENY, "sends a secret environment variable over the network", joined)
        if cmd.piped_from and cmd.piped_from[0] in ("env", "printenv", "cat") :
            yield Finding("secret.exfiltrate-pipe", ASK, f"pipes {cmd.piped_from[0]} output to the network", joined)


ALL_RULES: list[Rule] = [
    rule_rm, rule_find_delete, rule_disk, rule_permissions, rule_pipe_to_shell, rule_git,
    rule_sql, rule_infra, rule_system, rule_secrets_read, rule_exfil_env,
]
