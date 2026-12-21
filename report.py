"""Proof report: plain counts from the local memory, no claims."""

import memory

_NOT_ENOUGH = "not enough data"


def _counts(records):
    """Return (repeated_before, concepts_before, came_back, concepts_passed)."""
    repeated_before = concepts_before = came_back = concepts_passed = 0
    for concept in memory.CONCEPTS:
        before = after = 0
        passed = False
        # The list is in the order things happened.
        for entry in records:
            if entry["concept"] != concept:
                continue
            if entry["passed"] is None:
                if passed:
                    after += 1
                else:
                    before += 1
            elif entry["passed"]:
                passed = True
        if before:
            concepts_before += 1
            repeated_before += before > 1
        if passed:
            concepts_passed += 1
            came_back += after > 0
    return repeated_before, concepts_before, came_back, concepts_passed


def _share(part, whole):
    if not whole:
        return _NOT_ENOUGH
    return "{} of {} concepts".format(part, whole)


def text():
    """The report to show on screen."""
    records = memory.load()
    fixed = memory.load_fixed()
    retests = [r for r in records if r["passed"] is not None]
    repeated_before, concepts_before, came_back, concepts_passed = _counts(records)
    if retests:
        passed = "{} of {}".format(sum(r["passed"] for r in retests), len(retests))
    else:
        passed = _NOT_ENOUGH
    return "\n".join([
        "Your report (from data on this computer only)",
        "",
        "Repeated mistakes",
        "  Before your first passed retest (mistake seen more than once): "
        + _share(repeated_before, concepts_before),
        "  After your first passed retest (mistake seen again): "
        + _share(came_back, concepts_passed),
        "Findings fixed with guide: " + (str(len(fixed)) if fixed else _NOT_ENOUGH),
        "Retests passed: " + passed,
        "",
        "A finding is one problem found in your code. A retest is a new, changed exercise.",
        "A mistake is counted once for each run of guide that finds it, so running guide",
        "again on a file you have not changed counts it again. Fixes made by hand are not counted.",
        "These are small counts. They do not prove why something changed.",
    ])
