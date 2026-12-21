"""Claude Code PostToolUse hook: check a Python file after an AI edit.

Reads the hook event (JSON) from stdin. Exit code 2 sends the text on stderr
back to the Claude Code session. Exit code 0 means nothing to say.
The file is read, never executed. Nothing leaves the computer.
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import flow
from sicurezza import solo_stampabile


def message(path, findings):
    lines = [f"Security check of {solo_stampabile(path)}: {len(findings)} finding(s)."]
    for f in findings:
        lines.append(
            f"- line {f['line']}: {f['rule']} {f['cwe']} ({f['kind']}), "
            f"confidence {f['confidence']}: {solo_stampabile(f['code'])}"
        )
        if not f["path"]:
            lines.append("    No path from user input was found.")
        for step in f["path"]:
            lines.append(
                f"    line {step['line']}: {solo_stampabile(step['code'])}  "
                f"({solo_stampabile(step['note'])})"
            )
    lines.append(
        "Before fixing or committing, ask the user: what did you intend this input "
        "to do? Then propose a safe version and wait for their confirmation."
    )
    return "\n".join(lines)


def read_event(stream):
    """The event sent by Claude Code: JSON in UTF-8, whatever the system code page."""
    raw = stream.buffer.read() if hasattr(stream, "buffer") else stream.read()
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8-sig")
    return json.loads(raw)


def main():
    if hasattr(sys.stderr, "reconfigure"):
        # Claude Code reads the message as UTF-8 (on Windows the default is a code page).
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    try:
        event = read_event(sys.stdin)
        path = event["tool_input"]["file_path"]
    except (ValueError, KeyError, TypeError, IndexError, RecursionError):
        return 0
    if not isinstance(path, str) or not path.lower().endswith(".py"):
        return 0
    if not os.path.isfile(path):  # deleted, a folder, or a pipe that would block the read
        return 0
    try:
        findings = flow.scan_file(path)
    except (OSError, SyntaxError, ValueError, LookupError, RecursionError, MemoryError):
        print(f"Security check skipped: {solo_stampabile(path)} could not be read as Python.",
              file=sys.stderr)
        return 1  # shown to the user, does not interrupt the session
    if not findings:
        return 0
    print(message(path, findings), file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
