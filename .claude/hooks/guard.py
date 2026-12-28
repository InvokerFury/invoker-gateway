"""PreToolUse guard: file ownership per agent, approval prompts, secret check.

A seat belt, not a sandbox. It matches command text, so a script can bypass it.
Exit 2 blocks; any internal error also blocks.
"""
import json
import re
import sys
from fnmatch import fnmatch
from pathlib import Path

A = "docs/agentic/"
OWNERS = {
    "architect": ["docs/architecture/*", A + "DECISIONS.md"],
    "rust-backend": ["crates/*", "migrations/*", "tests/*", "benchmarks/*", "Cargo.toml", "Cargo.lock",
                     "rust-toolchain.toml", "rustfmt.toml", "clippy.toml", "deny.toml"],
    "qa": ["tests/*", "crates/*/tests/*", A + "TEST_REPORT.md"],
    "security": ["docs/security/*", "tests/security/*", A + "SECURITY_FINDINGS.md"],
}

GIT = r"\bgit\b(?:\s+-[cC]\s+\S+|\s+--?[\w-]+(?:=\S+)?)*\s+"
DENY = [
    (GIT + r"push\b[^;&|\n]*(\s--force\b|\s--force-with-lease|\s-[a-zA-Z]*f\b|\s\+\S)", "Force-push is not allowed."),
    (GIT + r"(commit|push|merge)\b[^;&|\n]*\s--no-verify\b", "Skipping git hooks is not allowed."),
]
ASK = [
    (GIT + r"push\b[^;&|\n]*(\s|:|/)(main|master|release\S*)(\s|$)", "Pushing to a protected branch"),
    (GIT + r"push\b[^;&|\n]*\s(--delete|-d|--tags|--mirror)\b", "Deleting remote refs or pushing tags"),
    (GIT + r"(reset\b[^;&|\n]*--hard|clean\b[^;&|\n]*-\w*f|branch\b[^;&|\n]*\s-D\b|worktree\s+remove\b[^;&|\n]*--force)", "Discarding work"),
    (r"\bgh\s+(pr\s+merge|release\s+(create|delete|upload)|repo\s+delete)\b", "Merging or releasing"),
    (r"\bgh\s+api\b[^;&|\n]*(/merge\b|/releases\b|-X\s*DELETE|--method[ =]DELETE)", "Merging, releasing or deleting"),
    (r"\bcargo\s+(publish|yank)\b", "Publishing a crate"),
    (r"\b(docker|podman)\s+push\b", "Publishing an image"),
    (r"\bansible-playbook\b(?![^;&|\n]*--check)", "Running a deployment"),
    (r"\b(kubectl|helm|terraform)\s+(apply|delete|destroy|upgrade|install|rollout)\b", "Changing infrastructure"),
    (r"\b(iptables|nft|ufw|firewall-cmd)\b", "Changing a firewall"),
    (r"\bsqlx\s+(database\s+(drop|reset)|migrate\s+revert)\b", "Destructive database change"),
    (r"(?i)\b(drop\s+(table|database|schema)|truncate\s+(table\s+)?\w+)", "Destructive database change"),
    (r"\brm\s+(-\w+\s+)*-\w*[rR]\w*(?!\S)(?!(\s+-\w+)*\s+(\./)?target/?\s*($|[;&|]))", "Recursive delete"),
]
SECRET = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36,}|\bsk-ant-[\w-]{20,}")


def decide(kind, reason):
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
          "permissionDecision": kind, "permissionDecisionReason": reason}}))
    sys.exit(0)


def repo_relative(path, cwd):
    """Path relative to its own checkout, so worktrees and the main checkout behave alike."""
    p = Path(cwd, path).resolve()
    for parent in p.parents:
        if (parent / ".git").exists():
            return p.relative_to(parent).as_posix()
    return None


def main():
    e = json.load(sys.stdin)
    agent = (e.get("agent_type") or "").strip()
    tool, args = e["tool_name"], e["tool_input"]
    if tool == "Bash":
        # Join continued lines; drop quoted commit messages so their wording does not trigger rules.
        cmd = re.sub(r"\\\n", " ", args["command"])
        cmd = re.sub(r"""(\s(?:-m|--message)[= ]?)("(?:[^"\\$`]|\\.)*"|'[^']*')""", r"\1MSG", cmd)
        for rx, why in DENY:
            if re.search(rx, cmd):
                decide("deny", why)
        if agent == "security" and re.search(GIT + r"(commit|push|merge|rebase)\b", cmd):
            decide("deny", "The security reviewer reports findings and does not commit.")
        for rx, why in ASK:
            if re.search(rx, cmd):
                decide("ask", why + " needs the owner's approval.")
        return
    path = args.get("file_path") or args.get("notebook_path")
    text = "\n".join(str(args.get(k, "")) for k in ("content", "new_string", "new_source"))
    if SECRET.search(text):
        decide("deny", "This content looks like a real secret. Generate test keys at run time instead.")
    if agent in OWNERS:
        rel = repo_relative(path, e["cwd"])
        if rel is None:
            return  # outside any repository, for example a scratch directory
        if not any(fnmatch(rel, pat) for pat in OWNERS[agent]):
            decide("deny", f"{agent} does not own {rel}. Report the needed change to the orchestrator.")


if __name__ == "__main__":
    try:
        main()
    except Exception as err:  # fail closed
        print(f"guard.py failed, blocking: {err!r}", file=sys.stderr)
        sys.exit(2)
