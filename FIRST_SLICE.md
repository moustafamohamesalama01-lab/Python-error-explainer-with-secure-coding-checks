# First slice: interface contract

Goal: a local, English-first security tutor. Python 3.9+ (no `X | Y` types, no `match`),
standard library only, no network, never execute the scanned code.
Do not change the behaviour of the existing Italian files or their tests.

## flow.py
    find_paths(source: str) -> list[dict]     # raises SyntaxError
    scan_file(path: str) -> list[dict]        # tokenize.open, then find_paths

Finding:
    {"rule": str, "kind": "sql"|"command"|"path", "cwe": str,
     "line": int, "code": str,                 # sink line, stripped
     "confidence": "high"|"medium"|"low",
     "path": [{"line": int, "code": str, "note": str}, ...]}
     # source first, sink last. Empty list = no path from user input was found.
     # Never invent a path.

Rules: sql SEC009 CWE-89; command SEC003 (shell=True) / SEC004 (os.system etc.) CWE-78;
path traversal SEC020 CWE-22 (report only when a path from user input is traced).
Sources: input(), sys.argv, Flask request.*, Django request.GET/POST, FastAPI route parameters.
Sanitizers that must silence a finding: parameterised queries, int()/float(), shlex.quote,
argument list without shell=True, os.path.basename, werkzeug secure_filename,
realpath/resolve + containment check that rejects (raise/return) or guards the use.

## fixes.py
    make_fix(source: str, finding: dict) -> None | {"new_source": str, "explanation": str}
Return None unless the change is certainly correct. The new source must parse and
`flow.find_paths` must no longer report that finding. Never write files.
`explanation` is simple English; explain each technical term the first time.

## memory.py
    record(concept, rule, passed=None)   # concept is "sql"|"command"|"path"
    load() -> list[dict]; due(now=None) -> list[str]   # concepts due 48h after last record
File: ~/.spiega_errore_memory.json, override with env SPIEGA_ERRORE_MEMORY.
Store only concept, rule, date (ISO UTC), passed. Never source code, file names or secrets.
Corrupt or missing file = empty. Also `record_fixed(rule)` for the report.

## retest.py
    make_exercise(concept, seed=None) -> {"concept","prompt","code"}   # names/values vary
    check_answer(exercise, answer_code: str) -> (passed: bool, feedback: str)
`answer_code` is a whole replacement program. Judge statically with flow.find_paths, and
require that the dangerous operation is still done with the user's value, safely
(deleting the line or hardcoding the value is a fail). Never execute the answer.

## report.py
    text() -> str   # repeated-mistake rate before/after, findings fixed, retests passed.
Plain counts; say "not enough data" when there is not.

## tutor.py (CLI)    scan | guide | retest | report
## claude_hook.py    PostToolUse hook; exit 2 + stderr when a changed .py file has findings.
