"""Tests for guard.py and check_tasks.py. Run: python3 .claude/hooks/test_hooks.py"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True
import check_tasks  # noqa: E402

ROOT = HERE.parents[1]


def guard(tool, args, agent=None, cwd=ROOT):
    event = {"tool_name": tool, "tool_input": args, "cwd": str(cwd)}
    if agent:
        event["agent_type"] = agent
    return raw(json.dumps(event))


def raw(stdin):
    r = subprocess.run([sys.executable, "-I", HERE / "guard.py"], input=stdin, capture_output=True, text=True)
    if r.returncode:
        return f"exit{r.returncode}"
    return json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"] if r.stdout else "pass"


class Guard(unittest.TestCase):
    def table(self, want, cmds, agent=None):
        for c in cmds:
            with self.subTest(c):
                self.assertEqual(guard("Bash", {"command": c}, agent), want)

    def test_deny(self):
        self.table("deny", ["git push --force", "git push -f origin x", "git push origin +x", "git -C /a push --force-with-lease",
                            "git push origin x \\\n --force", "git commit --no-verify -m x", "true && git push -uf origin x"])

    def test_ask(self):
        self.table("ask", ["git push origin main", "git push origin HEAD:main", "git push origin HEAD:refs/heads/main",
                           "git reset --hard HEAD~1", "git clean -fd",
                           "gh pr merge 3", "gh api -X PUT repos/a/b/pulls/3/merge", "cargo publish", "docker push x/y",
                           "ansible-playbook site.yml", "sqlx database drop", 'psql -c "DROP TABLE t"', "rm -rf docs",
                           "rm -r -f crates", "rm -rf target docs", "rm -rf /", "git push origin v1 --tags"])

    def test_pass(self):
        self.table("pass", ["git push -u origin feat/igw-002-main-loop", "cargo test --workspace", "rm -rf target", "rm -rf ./target && cargo build",
                            "rm file.txt", "git status", 'git commit -m "Reject drop table and push --force main"',
                            "ansible-playbook site.yml --check", "grep -rn force src", "git log --format=%H"])

    def test_commit_message_cannot_hide_a_command(self):
        self.table("ask", ['git commit -m "$(rm -rf docs)"'])

    def test_security_cannot_commit(self):
        self.table("deny", ["git commit -m x"], "security")
        self.table("pass", ["git diff main"], "security")

    def test_ownership(self):
        for agent, path, want in [
            ("rust-backend", "crates/a/src/lib.rs", "pass"), ("rust-backend", "docs/agentic/TEST_REPORT.md", "deny"),
            ("rust-backend", ".claude/settings.json", "deny"), ("rust-backend", "crates/../CLAUDE.md", "deny"),
            ("qa", "tests/a.rs", "pass"), ("qa", "crates/a/tests/b.rs", "pass"), ("qa", "crates/a/src/lib.rs", "deny"),
            ("security", "docs/agentic/SECURITY_FINDINGS.md", "pass"), ("security", "crates/a/src/lib.rs", "deny"),
            ("architect", "docs/architecture/adr/0009-x.md", "pass"), ("architect", "docs/agentic/BACKLOG.md", "deny"),
            (None, "docs/agentic/BACKLOG.md", "pass"),
        ]:
            with self.subTest(agent=agent, path=path):
                self.assertEqual(guard("Write", {"file_path": str(ROOT / path), "content": "x"}, agent), want)

    def test_ownership_in_worktree(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / ".git").write_text("gitdir: x")
            for path, want in [("crates/a.rs", "pass"), ("CLAUDE.md", "deny")]:
                self.assertEqual(guard("Edit", {"file_path": f"{d}/{path}", "new_string": "x"}, "rust-backend", d), want)

    def test_secret(self):
        key = "-----BEGIN " + "RSA PRIVATE KEY-----"
        self.assertEqual(guard("Write", {"file_path": str(ROOT / "a"), "content": key}), "deny")

    def test_fails_closed(self):
        self.assertEqual(raw("not json"), "exit2")
        self.assertEqual(raw("{}"), "exit2")


def task(**over):
    f = {k: "x" for k in check_tasks.FIELDS} | {"Status": "TODO", "Dependencies": "none", "Assigned agent": "rust-backend"} | over
    return "### IGW-900: T\n\n" + "\n".join(f"- **{k}:** {v}" for k, v in f.items() if v is not None) + "\n"


class Tasks(unittest.TestCase):
    def errors(self, **over):
        return check_tasks.check(task(**over))[1]

    def test_rules(self):
        self.assertEqual(self.errors(), [])
        self.assertEqual(self.errors(**{"Status": "DONE", "Evidence": "abc123", "Verified by": "qa"}), [])
        for bad in [{"Status": "FINISHED"}, {"Evidence": None}, {"Dependencies": "IGW-999"},
                    {"Status": "DONE", "Evidence": "none", "Verified by": "qa"},
                    {"Status": "DONE", "Evidence": "abc", "Verified by": "rust-backend"},
                    {"Status": "DONE", "Evidence": "abc", "Verified by": "pending"}]:
            with self.subTest(bad):
                self.assertTrue(self.errors(**bad))

    def test_empty_backlog(self):
        self.assertTrue(check_tasks.check("# Backlog\n")[1])


if __name__ == "__main__":
    unittest.main()
