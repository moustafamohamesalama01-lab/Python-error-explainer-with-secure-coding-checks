"""Local memory of mistakes. It stays on your computer.

The file holds only the concept, the rule, the date and the retest result.
It never holds source code, file names or secrets.
"""

import json
import os
import re
import tempfile
from datetime import datetime, timedelta, timezone

FILE_NAME = ".spiega_errore_memory.json"
CONCEPTS = ("sql", "command", "path")
WAIT = timedelta(hours=48)
_RULE = re.compile(r"SEC[0-9]{3}")


def location():
    """Where the memory is saved (change it with SPIEGA_ERRORE_MEMORY)."""
    chosen = os.environ.get("SPIEGA_ERRORE_MEMORY")
    if chosen:
        return chosen
    return os.path.join(os.path.expanduser("~"), FILE_NAME)


def _now():
    return datetime.now(timezone.utc)


def _utc(value):
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _date(text):
    try:
        return _utc(datetime.fromisoformat(text))
    except (TypeError, ValueError, OverflowError):
        return None


def _valid_rule(rule):
    return isinstance(rule, str) and _RULE.fullmatch(rule) is not None


def _read():
    """Read the file. A missing or damaged file counts as empty."""
    empty = {"records": [], "fixed": []}
    try:
        with open(location(), encoding="utf-8") as f:
            raw = json.load(f)
    except (OSError, ValueError, RecursionError, MemoryError):
        return empty
    if not isinstance(raw, dict):
        return empty
    data = {"records": [], "fixed": []}
    for name in data:
        entries = raw.get(name)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            if not _valid_rule(entry.get("rule")) or _date(entry.get("date")) is None:
                continue
            clean = {"rule": entry["rule"], "date": entry["date"]}
            if name == "records":
                passed = entry.get("passed")
                if entry.get("concept") not in CONCEPTS or not (passed is None or type(passed) is bool):
                    continue
                clean["concept"] = entry["concept"]
                clean["passed"] = passed
            data[name].append(clean)
    return data


def _write(data):
    """Save the file. Return False if it is not possible."""
    name = location()
    temporary = None
    try:
        handle, temporary = tempfile.mkstemp(
            dir=os.path.dirname(os.path.abspath(name)), prefix=".memory-", suffix=".tmp"
        )
        with os.fdopen(handle, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, sort_keys=True)
        os.replace(temporary, name)
        return True
    except (OSError, ValueError):
        if temporary is not None:
            try:
                os.remove(temporary)
            except OSError:
                pass
        return False


def record(concept, rule, passed=None):
    """Save a mistake (passed=None) or a retest result (True or False)."""
    # Strict checks: free text must never reach the file.
    if concept not in CONCEPTS:
        raise ValueError("concept must be one of: " + ", ".join(CONCEPTS))
    if not _valid_rule(rule):
        raise ValueError("rule must look like SEC009")
    if not (passed is None or type(passed) is bool):
        raise ValueError("passed must be True, False or None")
    data = _read()
    data["records"].append(
        {"concept": concept, "rule": rule, "date": _now().isoformat(), "passed": passed}
    )
    return _write(data)


def record_fixed(rule):
    """Count one finding that was fixed."""
    if not _valid_rule(rule):
        raise ValueError("rule must look like SEC009")
    data = _read()
    data["fixed"].append({"rule": rule, "date": _now().isoformat()})
    return _write(data)


def load():
    """All mistakes and retest results, oldest first."""
    return _read()["records"]


def load_fixed():
    """All fixed findings."""
    return _read()["fixed"]


def due(now=None):
    """Concepts whose last record is at least 48 hours old."""
    now = _now() if now is None else _utc(now)
    last = {}
    for entry in load():
        when = _date(entry["date"])
        concept = entry["concept"]
        if concept not in last or when > last[concept]:
            last[concept] = when
    return [c for c in CONCEPTS if c in last and now - last[c] >= WAIT]
