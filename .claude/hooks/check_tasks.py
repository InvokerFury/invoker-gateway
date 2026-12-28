"""Check docs/agentic/BACKLOG.md. Exit 1 on problems; with --hook, exit 2 so Claude keeps working."""
import json
import re
import sys
from pathlib import Path

FIELDS = ["Description", "Priority", "Dependencies", "Assigned agent", "Acceptance criteria", "Security impact",
          "Performance impact", "Test requirements", "Status", "Evidence", "Verified by"]
STATUSES = {"TODO", "IN_PROGRESS", "REVIEW", "BLOCKED", "FAILED", "DONE"}
EMPTY = {"", "none", "-", "tbd", "n/a", "pending"}


def parse(text):
    tasks, errors = {}, []
    for block in re.split(r"^### ", text, flags=re.M)[1:]:
        head = re.match(r"(IGW-\d{3}): \S", block)
        if not head:
            errors.append(f"bad heading: {block.splitlines()[0]!r}")
            continue
        if head[1] in tasks:
            errors.append(f"{head[1]}: duplicate ID")
        body = re.split(r"^#{1,2} ", block, flags=re.M)[0]
        tasks[head[1]] = {k: v.strip() for k, v in
                          re.findall(r"^- \*\*([^*]+):\*\*(.*(?:\n(?!- \*\*|#).*)*)", body, flags=re.M)}
    return tasks, errors


def check(text):
    tasks, errors = parse(text)
    if not tasks:
        errors.append("no tasks found")
    for tid, t in tasks.items():
        for f in FIELDS:
            if f not in t:
                errors.append(f"{tid}: missing field {f}")
        status = t.get("Status", "")
        if status not in STATUSES:
            errors.append(f"{tid}: invalid status {status!r}")
        deps = re.findall(r"IGW-\d{3}", t.get("Dependencies", ""))
        for d in deps:
            if d not in tasks:
                errors.append(f"{tid}: unknown dependency {d}")
        if status == "DONE":
            if t.get("Evidence", "").lower().rstrip(".") in EMPTY:
                errors.append(f"{tid}: DONE without evidence")
            by = t.get("Verified by", "").lower().rstrip(".")
            if by in EMPTY or by == t.get("Assigned agent", "").lower().rstrip("."):
                errors.append(f"{tid}: DONE without independent verification")
            errors += [f"{tid}: DONE but {d} is not" for d in deps if tasks.get(d, {}).get("Status") != "DONE"]
    return tasks, errors


def main():
    hook = "--hook" in sys.argv
    if hook and json.load(sys.stdin).get("stop_hook_active"):
        return 0  # already asked once; do not loop
    backlog = Path(__file__).resolve().parents[2] / "docs/agentic/BACKLOG.md"
    tasks, errors = check(backlog.read_text(encoding="utf-8"))
    if errors:
        print("BACKLOG.md problems:\n" + "\n".join(errors), file=sys.stderr)
        return 2 if hook else 1
    if not hook:
        print(f"{len(tasks)} tasks OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
