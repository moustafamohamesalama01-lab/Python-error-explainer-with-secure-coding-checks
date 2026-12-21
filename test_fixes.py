import unittest

import fixes
import flow


def program(*lines):
    return "\n".join(lines) + "\n"


SQL = program(
    "import sqlite3",
    'conn = sqlite3.connect("app.db")',
    "cur = conn.cursor()",
    'name = input("Name: ")',
    "cur.execute(f\"SELECT * FROM users WHERE name = '{name}'\")",
    "print(cur.fetchall())",
)
PING = program(
    "import os",
    'host = input("Host: ")',
    'os.system("ping -c 1 " + host)',
)


def finding_for(source, rule):
    found = [f for f in flow.find_paths(source) if f["rule"] == rule]
    assert found, "flow.find_paths reported no %s for:\n%s" % (rule, source)
    return found[0]


class Base(unittest.TestCase):
    def fix(self, source, rule):
        result = fixes.make_fix(source, finding_for(source, rule))
        self.assertIsNotNone(result, source)
        new = result["new_source"]
        compile(new, "<fixed>", "exec")
        self.assertEqual([], [f for f in flow.find_paths(new) if f["rule"] == rule])
        self.assertTrue(result["explanation"])
        return new

    def refuse(self, source, rule):
        # The finding is built by hand: a refusal must not depend on flow.py.
        lines = source.splitlines()
        sinks = ("os.system(", ".execute(", "shell=True", ".executemany(", "open(")
        line = next(i for i, x in enumerate(lines, 1) if any(s in x for s in sinks))
        finding = {"rule": rule, "line": line, "code": lines[line - 1].strip()}
        self.assertIsNone(fixes.make_fix(source, finding), source)


class SqlTests(Base):
    def test_sqlite_changes_only_one_line(self):
        new = self.fix(SQL, "SEC009")
        expected = SQL.replace(
            "f\"SELECT * FROM users WHERE name = '{name}'\"",
            '"SELECT * FROM users WHERE name = ?", (name,)')
        self.assertEqual(expected, new)

    def test_other_driver_uses_percent_s_and_keeps_indentation(self):
        source = program(
            "import psycopg2",
            "def add():",
            '    db = psycopg2.connect("dbname=x")',
            "    with db.cursor() as cur:",
            "        name = input()",
            "        age = input()",
            "        cur.execute(\"INSERT INTO t (a, b) VALUES ('\" + name + \"', '\" + age + \"')\")",
        )
        new = self.fix(source, "SEC009")
        self.assertIn('        cur.execute("INSERT INTO t (a, b) VALUES (%s, %s)", (name, age))\n', new)

    def test_refusals(self):
        query = "f\"SELECT * FROM users WHERE name = '{name}'\""
        cases = {
            "table name": "f\"SELECT * FROM {name}\"",
            "quoted table name": "f\"SELECT * FROM '{name}'\"",
            "column name": "f\"SELECT * FROM users WHERE '{name}' = 'x'\"",
            "unquoted value": "f\"SELECT * FROM users WHERE id = {name}\"",
            "part of a LIKE": "f\"SELECT * FROM users WHERE name LIKE '%{name}%'\"",
            "order by": "f\"SELECT * FROM users ORDER BY {name}\"",
            "question mark": "f\"SELECT * FROM users WHERE a = '?' AND b = '{name}'\"",
            "format spec": "f\"SELECT * FROM users WHERE name = '{name:>9}'\"",
            "doubled quote": "f\"SELECT * FROM users WHERE name = '''{name}'\"",
        }
        for label, replacement in cases.items():
            with self.subTest(label):
                self.refuse(SQL.replace(query, replacement), "SEC009")

    def test_unknown_driver(self):
        source = program(
            "import somedb",
            'cur = somedb.connect("x").cursor()',
            "name = input()",
            "cur.execute(f\"SELECT * FROM users WHERE name = '{name}'\")",
        )
        self.refuse(source, "SEC009")

    def test_unknown_cursor(self):
        self.refuse(SQL.replace("cur = conn.cursor()", "cur = make_cursor()"), "SEC009")

    def test_value_that_may_not_be_text(self):
        self.refuse(SQL.replace('input("Name: ")', "load()"), "SEC009")

    def test_value_that_may_be_none(self):
        # request.args.get("q") is None when q is missing: the f-string searched
        # for the text 'None', a parameter would search for NULL (nothing).
        flask = program(
            "import sqlite3",
            "from flask import Flask, request",
            "app = Flask(__name__)",
            'conn = sqlite3.connect("app.db")',
            '@app.route("/")',
            "def search():",
            "    name = request.args.get('name')",
            "    conn.execute(f\"SELECT * FROM users WHERE name = '{name}'\")",
            "    return ''",
        )
        self.refuse(flask, "SEC009")
        self.fix(flask.replace("get('name')", "get('name', '')"), "SEC009")
        fastapi = program(
            "import sqlite3",
            "from fastapi import FastAPI",
            "app = FastAPI()",
            'conn = sqlite3.connect("app.db")',
            '@app.get("/")',
            "def search(name: str = None):",
            "    conn.execute(f\"SELECT * FROM users WHERE name = '{name}'\")",
        )
        self.refuse(fastapi, "SEC009")
        self.fix(fastapi.replace("name: str = None", "name: str"), "SEC009")
        # A str annotation is only a hint outside a FastAPI route.
        self.refuse(fastapi.replace('@app.get("/")', "@functools.lru_cache()")
                    .replace("import sqlite3", "import sqlite3, functools"), "SEC009")

    def test_extra_parentheses_and_executemany(self):
        self.refuse(SQL.replace('execute(f"', 'execute((f"').replace("'\")\n", "'\"))\n"), "SEC009")
        self.refuse(SQL.replace(".execute(", ".executemany("), "SEC009")


class CommandTests(Base):
    def test_os_system_adds_import(self):
        new = self.fix(PING, "SEC004")
        self.assertEqual(program(
            "import subprocess",
            "import os",
            'host = input("Host: ")',
            'subprocess.run(["ping", "-c", "1", host])',
        ), new)

    def test_import_after_docstring_and_future(self):
        head = program("#!/usr/bin/env python", '"""Doc."""', "from __future__ import annotations")
        new = self.fix(head + PING, "SEC004")
        self.assertTrue(new.startswith(head + "import subprocess\nimport os\n"), new)

    def test_shell_true(self):
        source = program(
            "import subprocess",
            "import sys",
            "host = sys.argv[1]",
            'subprocess.run(f"nslookup {host}", shell=True, check=True)',
        )
        new = self.fix(source, "SEC003")
        self.assertEqual(source.replace(
            'f"nslookup {host}", shell=True', '["nslookup", host]'), new)

    def test_refusals(self):
        cases = {
            "pipe": '"ping " + host + " | more"',
            "redirect": '"ping " + host + " > out.txt"',
            "second command": '"ping " + host + "; ls"',
            "quotes": "f\"ping '{host}'\"",
            "shell built-in": '"echo " + host',
            "file pattern program": '"ls " + host',
            "value is the program": 'host + " -h"',
            "value glued to a word": '"ping -w" + host',
        }
        for label, command in cases.items():
            with self.subTest(label):
                self.refuse(PING.replace('"ping -c 1 " + host', command), "SEC004")

    def test_shell_that_is_not_the_constant_true(self):
        source = program(
            "import subprocess",
            "host = input()",
            "use_shell = True",
            'subprocess.run("ping -c 1 " + host, shell=use_shell)',
        )
        finding = finding_for(source, "SEC003")
        self.assertEqual("medium", finding["confidence"])
        self.assertIsNone(fixes.make_fix(source, finding))

    def test_result_of_os_system_is_used(self):
        self.refuse(PING.replace("os.system", "code = os.system"), "SEC004")

    def test_subprocess_name_taken(self):
        self.refuse("subprocess = None\n" + PING, "SEC004")


class GeneralTests(Base):
    def test_crlf_is_preserved(self):
        for source, rule in ((SQL, "SEC009"), (PING, "SEC004")):
            with self.subTest(rule):
                new = self.fix(source.replace("\n", "\r\n"), rule)
                self.assertEqual(new.count("\n"), new.count("\r\n"))
                self.assertEqual(self.fix(source, rule), new.replace("\r\n", "\n"))

    def test_non_ascii_before_the_call(self):
        source = SQL.replace("cur.execute(", 'x = "è"; cur.execute(')
        self.assertIn('x = "è"; cur.execute("SELECT', self.fix(source, "SEC009"))

    def test_old_mac_line_endings(self):
        source = PING.replace("\n", "\r")
        new = self.fix(source, "SEC004")
        self.assertNotIn("\n", new)
        self.assertEqual(self.fix(PING, "SEC004").replace("\n", "\r"), new)

    def test_no_final_newline(self):
        self.assertFalse(self.fix(SQL.rstrip("\n"), "SEC009").endswith("\n"))

    def test_path_findings_have_no_fix(self):
        self.refuse("name = input()\nopen('data/' + name)\n", "SEC020")

    def test_bad_input_never_raises(self):
        finding = {"rule": "SEC009", "line": 1, "code": ""}
        self.assertIsNone(fixes.make_fix("def (:\n", finding))
        self.assertIsNone(fixes.make_fix("x = 1\n", finding))


if __name__ == "__main__":
    unittest.main()
