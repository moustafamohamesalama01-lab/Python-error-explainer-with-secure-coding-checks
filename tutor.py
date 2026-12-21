"""Security tutor for Python code. Local only; scanned code is never executed.

    python tutor.py scan FILE...   show findings and data paths
    python tutor.py guide FILE     one question at a time, then an optional fix
    python tutor.py retest         practise again, 48 hours later
    python tutor.py report         your numbers
"""

import difflib
import io
import os
import sys
import tokenize

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import fixes
import flow
import memory
import report
import retest
from sicurezza import solo_stampabile

TITLES = {
    "sql": "SQL injection (user text can change a database command)",
    "command": "Command injection (user text can run other programs)",
    "path": "Path traversal (user text can reach files outside the folder)",
}
QUESTIONS = {
    "sql": "What did you intend this input to be?",
    "command": "What did you intend this input to do?",
    "path": "What did you intend this input to name?",
}
INTENTS = {
    "sql": ["A value to search for or to save", "A piece of the SQL itself (table, column, order)"],
    "command": ["One argument of one fixed program", "A whole command, pipes included"],
    "path": ["The name of a file inside one folder", "Any path on the computer"],
}
SAFE_PATTERNS = {
    "sql": 'cur.execute("SELECT * FROM users WHERE name = ?", (name,))',
    "command": 'subprocess.run(["ping", "-c", "1", host])   # a list, no shell',
    "path": (
        'base = os.path.realpath("files")\n'
        "target = os.path.realpath(os.path.join(base, name))\n"
        "if os.path.commonpath([base, target]) != base:\n"
        '    raise ValueError("outside the folder")\n'
        "open(target)"
    ),
}
READ_ERRORS = (OSError, SyntaxError, ValueError, LookupError, RecursionError, MemoryError)


def ask(prompt):
    """The answer without spaces, or None if input is closed or interrupted."""
    try:
        return input(prompt).strip()
    except (EOFError, KeyboardInterrupt, RuntimeError):
        print()
        return None


def read_source(path):
    """Text with its original newlines, plus the file encoding."""
    with open(path, "rb") as f:
        data = f.read()
    encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
    return data.decode(encoding), encoding


def describe(finding):
    lines = [
        f"Line {finding['line']}: {TITLES[finding['kind']]}",
        f"  Rule {finding['rule']}, {finding['cwe']}, confidence {finding['confidence']}",
        f"  Code: {solo_stampabile(finding['code'])}",
    ]
    if not finding["path"]:
        lines.append("  No path from user input was found. Check where this value comes from.")
    else:
        lines.append("  Data path:")
        for number, step in enumerate(finding["path"], start=1):
            lines.append(f"    {number}. line {step['line']}: {solo_stampabile(step['code'])}")
            lines.append(f"       {solo_stampabile(step['note'])}")
    return "\n".join(lines)


def scan(files):
    status = 0
    for path in files:
        try:
            findings = flow.scan_file(path)
        except READ_ERRORS as error:
            print(f"{solo_stampabile(path)}: cannot check this file ({type(error).__name__}).")
            status = 1
            continue
        if not findings:
            print(f"{solo_stampabile(path)}: no SQL, command or path problem found. "
                  "This does not prove the code is safe.")
            continue
        print(f"{solo_stampabile(path)}: {len(findings)} finding(s)\n")
        for finding in findings:
            print(describe(finding) + "\n")
        status = status or 2
    return status


def show_diff(old, new):
    for line in difflib.unified_diff(
        old.splitlines(), new.splitlines(), "unsafe (now)", "safe (proposed)", lineterm="", n=2
    ):
        print("  " + solo_stampabile(line))


def offer_fix(path, source, encoding, finding):
    """Ask, show, and write only after an explicit yes. True if the file changed."""
    kind = finding["kind"]
    print(QUESTIONS[kind])
    for number, text in enumerate(INTENTS[kind], start=1):
        print(f"  {number}) {text}")
    print(f"  {len(INTENTS[kind]) + 1}) Something else")
    answer = ask("Your answer (number): ")
    if answer != "1":
        if answer is not None:
            print("No automatic fix for this intention: a generic change could break your program.")
            if answer == "2":
                print("Accept only values from a short list that you write in the code.")
        return False
    fix = fixes.make_fix(source, finding)
    if fix is None:
        print("I cannot write a fix that is certainly correct here. Change it by hand, then scan again.")
        print("\nUnsafe line in your file:\n  " + solo_stampabile(finding["code"]))
        print("A safe pattern (an example to adapt, not your code):")
        print("  " + SAFE_PATTERNS[kind].replace("\n", "\n  "))
        return False
    print()
    show_diff(source, fix["new_source"])
    print("\n" + solo_stampabile(fix["explanation"]))
    if ask("Apply this change to your file? Type yes to apply: ") != "yes":
        print("Nothing changed.")
        return False
    try:
        if read_source(path)[0] != source:
            print("The file changed in the meantime. Nothing written; run guide again.")
            return False
        data = fix["new_source"].encode(encoding)
        with open(path, "wb") as f:
            f.write(data)
    except READ_ERRORS:
        print("I could not write the file.")
        return False
    print("Applied.")
    return True


def guide(path):
    seen = set()
    recorded = set()  # one mistake per concept per run: several findings in one file are not "repeated"
    while True:
        try:
            source, encoding = read_source(path)
            findings = flow.find_paths(source)
        except READ_ERRORS as error:
            print(f"Cannot check this file ({type(error).__name__}).")
            return 1
        # Line numbers move after a fix, so a finding is known by rule and code.
        todo = [f for f in findings if (f["rule"], f["code"]) not in seen]
        if not todo:
            break
        finding = todo[0]
        seen.add((finding["rule"], finding["code"]))
        print("\n" + describe(finding) + "\n")
        if finding["kind"] not in recorded:
            recorded.add(finding["kind"])
            memory.record(finding["kind"], finding["rule"])
        if offer_fix(path, source, encoding, finding):
            memory.record_fixed(finding["rule"])
    if not seen:
        print("No SQL, command or path problem found. This does not prove the code is safe.")
        return 0
    print("\nIn 48 hours run: python tutor.py retest")
    return 2 if findings else 0


def run_retest():
    concepts = memory.due()
    if not concepts:
        print("No retest is due. A retest is ready 48 hours after you meet a concept.")
        return 0
    for concept in concepts:
        exercise = retest.make_exercise(concept)
        print("\n" + exercise["prompt"] + "\n\n" + exercise["code"])
        print("Type the whole safe program. Finish with a line containing only END.")
        lines = []
        while True:
            try:
                line = input()
            except (EOFError, KeyboardInterrupt, RuntimeError):
                print("\nStopped. Nothing was recorded.")
                return 130
            if line.strip() == "END":
                break
            lines.append(line)
        passed, feedback = retest.check_answer(exercise, "\n".join(lines) + "\n")
        print(("PASSED. " if passed else "NOT YET. ") + feedback)
        memory.record(concept, {"sql": "SEC009", "command": "SEC003", "path": "SEC020"}[concept], passed)
    return 0


def main(arguments=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    args = sys.argv[1:] if arguments is None else arguments
    if len(args) >= 2 and args[0] == "scan":
        return scan(args[1:])
    if len(args) == 2 and args[0] == "guide":
        return guide(args[1])
    if args == ["retest"]:
        return run_retest()
    if args == ["report"]:
        print(report.text())
        return 0
    print(__doc__)
    return 1


if __name__ == "__main__":
    sys.exit(main())
