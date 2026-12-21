"""Tests for memory.py, retest.py and report.py. They never touch the home folder."""

import json
import os
import random
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

import memory
import report
import retest

CONCEPTS = ("sql", "command", "path")
SEEDS = range(40)


def _parts(concept, seed):
    return retest._pick(concept, random.Random(seed))


def _read_line(p):
    if p["source"] == "input":
        return 'import os, sys, sqlite3, subprocess, shlex\n{} = input("Type: ")\n'.format(p["variable"])
    return "import os, sys, sqlite3, subprocess, shlex\n{} = sys.argv[1]\n".format(p["variable"])


def safe_answers(concept, seed):
    p = _parts(concept, seed)
    v, head = p["variable"], _read_line(p)
    if concept == "sql":
        query = '"SELECT * FROM {} WHERE {} = ?"'.format(p["table"], p["column"])
        start = head + 'cursor = sqlite3.connect("{}").cursor()\n'.format(p["database"])
        return [
            start + "cursor.execute({}, ({},))\n".format(query, v),
            start + "query = {}\ncursor.execute(query, [{}])\n".format(query, v),
            start + "def find(value):\n    cursor.execute({}, (value,))\nfind({})\n".format(query, v),
        ]
    if concept == "command":
        program = p["program"]
        return [
            head + 'subprocess.run(["{}", {}])\n'.format(program, v),
            head + 'command = ["{}"]\ncommand.append({})\nsubprocess.run(command, check=True)\n'.format(program, v),
            head + 'os.system("{} " + shlex.quote({}))\n'.format(program, v),
        ]
    folder = p["folder"]
    return [
        head + 'with open(os.path.join("{}", os.path.basename({}))) as f:\n    print(f.read())\n'.format(folder, v),
        head + (
            'base = os.path.realpath("{0}")\n'
            "full = os.path.realpath(os.path.join(base, {1}))\n"
            "if not full.startswith(base + os.sep):\n"
            '    raise ValueError("outside")\n'
            "with open(full) as f:\n    print(f.read())\n"
        ).format(folder, v),
    ]


def hardcoded_answers(concept, seed):
    p = _parts(concept, seed)
    v = p["variable"]
    reads = _read_line(p)
    answers = []
    for answer in safe_answers(concept, seed)[:1]:
        # The value is replaced by a fixed one, before the dangerous operation.
        answers.append(answer.replace(reads, reads + '{} = "abc"\n'.format(v)))
    if concept == "sql":
        answers.append(reads + 'c = sqlite3.connect("x.db").cursor()\n'
                       'c.execute("SELECT * FROM {} WHERE {} = ?", ("abc",))\n'.format(p["table"], p["column"]))
    elif concept == "command":
        answers.append(reads + 'subprocess.run(["{}", "example.org"])\n'.format(p["program"]))
    else:
        answers.append(reads + 'open("{}/a.txt")\n'.format(p["folder"]))
    return answers


class WithMemory(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        old = os.environ.get("SPIEGA_ERRORE_MEMORY")

        def restore():
            if old is None:
                os.environ.pop("SPIEGA_ERRORE_MEMORY", None)
            else:
                os.environ["SPIEGA_ERRORE_MEMORY"] = old

        self.addCleanup(restore)
        self.path = os.path.join(folder.name, "memory.json")
        os.environ["SPIEGA_ERRORE_MEMORY"] = self.path


class RetestTests(unittest.TestCase):
    def test_exercises_vary(self):
        for concept in CONCEPTS:
            codes = {retest.make_exercise(concept, s)["code"] for s in SEEDS}
            self.assertGreater(len(codes), 10, concept)
            self.assertEqual(retest.make_exercise(concept, 7), retest.make_exercise(concept, 7))

    def test_unsafe_exercise_code_fails(self):
        for concept in CONCEPTS:
            for seed in SEEDS:
                exercise = retest.make_exercise(concept, seed)
                passed, _ = retest.check_answer(exercise, exercise["code"])
                self.assertFalse(passed, exercise["code"])

    def test_flow_sees_every_exercise(self):
        for concept in CONCEPTS:
            for seed in SEEDS:
                code = retest.make_exercise(concept, seed)["code"]
                found = retest.flow.find_paths(code)
                self.assertTrue([f for f in found if f["kind"] == concept and f["path"]], code)

    def test_safe_answers_pass(self):
        for concept in CONCEPTS:
            for seed in SEEDS:
                exercise = retest.make_exercise(concept, seed)
                for answer in safe_answers(concept, seed):
                    passed, feedback = retest.check_answer(exercise, answer)
                    self.assertTrue(passed, feedback + "\n" + answer)

    def test_deleting_the_sink_fails(self):
        for concept in CONCEPTS:
            exercise = retest.make_exercise(concept, 1)
            for answer in ("", "pass\n", _read_line(_parts(concept, 1))):
                self.assertFalse(retest.check_answer(exercise, answer)[0], answer)

    def test_hardcoding_the_value_fails(self):
        for concept in CONCEPTS:
            for seed in SEEDS:
                exercise = retest.make_exercise(concept, seed)
                for answer in hardcoded_answers(concept, seed):
                    self.assertFalse(retest.check_answer(exercise, answer)[0], answer)

    def test_sink_in_unused_function_fails(self):
        for concept in CONCEPTS:
            exercise = retest.make_exercise(concept, 2)
            body = safe_answers(concept, 2)[0]
            answer = "def unused():\n" + "".join("    " + line + "\n" for line in body.splitlines())
            self.assertFalse(retest.check_answer(exercise, answer)[0], answer)

    def test_other_wrong_answers_fail(self):
        for concept, answer in (
            ("command", 'import subprocess\nx = input()\nsubprocess.run("ping " + x)\n'),
            ("command", 'import subprocess\nx = input()\nsubprocess.run(["sh", "-c", "ping " + x])\n'),
            ("command", 'import subprocess\nx = input()\nsubprocess.run([x])\n'),
            ("sql", 'x = input()\nc.execute("SELECT * FROM books", (x,))\n'),
            ("path", 'x = input()\nopen(x)\n'),
            ("sql", "def broken(:\n"),
        ):
            exercise = retest.make_exercise(concept, 3)
            self.assertFalse(retest.check_answer(exercise, answer)[0], answer)

    def test_allow_list_is_a_correct_path_answer(self):
        for seed in SEEDS:
            p = _parts("path", seed)
            answer = _read_line(p) + (
                'if {0} not in ("a.txt", "b.txt"):\n    raise ValueError("unknown")\n'
                'open(os.path.join("{1}", {0}))\n'
            ).format(p["variable"], p["folder"])
            passed, feedback = retest.check_answer(retest.make_exercise("path", seed), answer)
            self.assertTrue(passed, feedback)

    def test_unsafe_answers_that_look_safe_fail(self):
        # (concept, seed 3 uses: sql search_text/orders/customer, command server/tracert,
        # path document/letters)
        for concept, answer in (
            ("command", "import subprocess\nserver = input()\n"
                        "subprocess.run(['tracert', server], shell=True)\n"),
            ("command", "import subprocess, shlex\nserver = input()\n"
                        "subprocess.run('tracert \"' + shlex.quote(server) + '\"', shell=True)\n"),
            ("command", "import subprocess\nserver = input()\nuse_shell = True\n"
                        "subprocess.run('tracert ' + server, shell=use_shell)\n"),
            ("command", "import subprocess\nserver = input()\noptions = dict(shell=True)\n"
                        "subprocess.run('tracert ' + server, **options)\n"),
            ("command", "import os\nserver = input()\n"
                        "os.execvp('sh', ['sh', '-c', 'tracert ' + server])\n"),
            ("command", "import subprocess\nserver = input()\n"
                        "subprocess.run(['CMD.EXE', '/C', 'tracert ' + server])\n"),
            ("command", "import re, os\nserver = input()\nif not re.fullmatch(r'.+', server):\n"
                        "    raise SystemExit\nos.system('tracert ' + server)\n"),
            ("path", "import os\ndocument = input()\nbase = os.path.realpath('letters')\n"
                     "target = os.path.realpath(os.path.join(base, document))\n"
                     "if not target.startswith(base):\n    raise ValueError('outside')\n"
                     "print(open(target).read())\n"),
            ("sql", "import sqlite3\nsearch_text = input()\n"
                    "cursor = sqlite3.connect('town.db').cursor()\n"
                    "run = lambda: cursor.execute(\"SELECT * FROM orders WHERE customer = '\" "
                    "+ search_text + \"'\")\nrun()\n"
                    "cursor.execute('SELECT * FROM orders WHERE customer = ?', (search_text,))\n"),
        ):
            with self.subTest(answer=answer):
                passed, _ = retest.check_answer(retest.make_exercise(concept, 3), answer)
                self.assertFalse(passed, answer)

    def test_commonpath_answer_from_tutor_passes(self):
        import tutor
        p = _parts("path", 3)
        answer = "import os\n{} = input()\nname = {}\n".format(p["variable"], p["variable"])
        answer += tutor.SAFE_PATTERNS["path"].replace('"files"', '"%s"' % p["folder"]) + "\n"
        passed, feedback = retest.check_answer(retest.make_exercise("path", 3), answer)
        self.assertTrue(passed, feedback + "\n" + answer)

    def test_answer_is_never_executed(self):
        with tempfile.TemporaryDirectory() as folder:
            marker = os.path.join(folder, "ran")
            answer = "open({!r}, 'w').write('x')\n".format(marker)
            for concept in CONCEPTS:
                retest.check_answer(retest.make_exercise(concept, 4), answer)
            self.assertFalse(os.path.exists(marker))


class MemoryTests(WithMemory):
    def test_due_only_after_48_hours(self):
        start = datetime.now(timezone.utc)
        memory.record("sql", "SEC009")
        self.assertEqual(memory.due(), [])
        self.assertEqual(memory.due(start + timedelta(hours=47, minutes=59)), [])
        self.assertEqual(memory.due(start + timedelta(hours=48, minutes=1)), ["sql"])

    def test_a_new_record_restarts_the_wait(self):
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump({"records": [{"concept": "path", "rule": "SEC020", "passed": None,
                                    "date": "2020-01-01T00:00:00+00:00"}]}, f)
        self.assertEqual(memory.due(), ["path"])
        memory.record("path", "SEC020", passed=False)
        self.assertEqual(memory.due(), [])

    def test_file_holds_no_source_code(self):
        exercise = retest.make_exercise("command", 5)
        memory.record("command", "SEC004")
        memory.record("command", "SEC004", retest.check_answer(exercise, exercise["code"])[0])
        memory.record_fixed("SEC004")
        for bad in ((exercise["code"], "SEC004"), ("command", exercise["code"]),
                    ("command", "SEC004\nimport os")):
            with self.assertRaises(ValueError):
                memory.record(*bad)
        with self.assertRaises(ValueError):
            memory.record("command", "SEC004", exercise["code"])
        with self.assertRaises(ValueError):
            memory.record_fixed("password=abc")
        with open(self.path, encoding="utf-8") as f:
            data = json.load(f)
        self.assertEqual(set(data), {"records", "fixed"})
        for entry in data["records"]:
            self.assertEqual(set(entry), {"concept", "rule", "date", "passed"})
        for entry in data["fixed"]:
            self.assertEqual(set(entry), {"rule", "date"})

    def test_missing_or_corrupt_file_is_empty(self):
        self.assertEqual(memory.load(), [])
        for content in ("{not json", "[1, 2]", '{"records": [1, {"concept": "sql"}], "fixed": 3}'):
            with open(self.path, "w", encoding="utf-8") as f:
                f.write(content)
            self.assertEqual(memory.load(), [], content)
            self.assertEqual(memory.due(), [])


class ReportTests(WithMemory):
    def test_empty_report(self):
        self.assertEqual(report.text().count("not enough data"), 4)

    def test_counts(self):
        memory.record("sql", "SEC009")
        memory.record("sql", "SEC009")
        memory.record("path", "SEC020")
        memory.record_fixed("SEC009")
        memory.record("sql", "SEC009", False)
        memory.record("sql", "SEC009", True)
        memory.record("path", "SEC020", True)
        memory.record("sql", "SEC009")
        text = report.text()
        self.assertIn("more than once): 1 of 2 concepts", text)
        self.assertIn("seen again): 1 of 2 concepts", text)
        self.assertIn("Findings fixed with guide: 1", text)
        self.assertIn("Retests passed: 2 of 3", text)


if __name__ == "__main__":
    unittest.main()
