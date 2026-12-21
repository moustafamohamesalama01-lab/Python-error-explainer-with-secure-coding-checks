"""Tests for flow.py: data paths from user input to SQL, commands and file paths.

Naming used below:
  unsafe            - clearly dangerous, must be reported with a path
  safe              - correctly protected, must not be reported
  lookalike_unsafe  - looks protected but is not, must be reported
  lookalike_safe    - looks dangerous but is protected, must not be reported
"""

import os
import shutil
import sys
import tempfile
import textwrap
import time
import unittest

import flow


def scan(code):
    return flow.find_paths(textwrap.dedent(code))


class Base(unittest.TestCase):
    def check_real(self, code, findings):
        """Every step of every path is a real line of the code (no invented path)."""
        lines = textwrap.dedent(code).split("\n")
        for f in findings:
            self.assertEqual(f["code"], lines[f["line"] - 1].strip())
            for step in f["path"]:
                self.assertEqual(step["code"], lines[step["line"] - 1].strip())
                self.assertTrue(step["note"])
            if f["path"]:
                self.assertEqual(f["path"][-1]["line"], f["line"])

    def one(self, code, rule, line=None, confidence="high"):
        findings = scan(code)
        self.check_real(code, findings)
        hits = [f for f in findings if f["rule"] == rule]
        self.assertEqual(len(hits), 1, findings)
        f = hits[0]
        if line is not None:
            self.assertEqual(f["line"], line)
        self.assertEqual(f["confidence"], confidence)
        if confidence != "low":
            self.assertTrue(f["path"], f)
        return f

    def none(self, code):
        findings = scan(code)
        self.assertEqual(findings, [])


class TestSchema(Base):
    def test_finding_fields(self):
        f = self.one("""\
            import sqlite3
            name = input("Name: ")
            cur = sqlite3.connect("a.db").cursor()
            cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
            """, "SEC009", line=4)
        self.assertEqual(set(f), {"rule", "kind", "cwe", "line", "code", "confidence", "path"})
        self.assertEqual(f["kind"], "sql")
        self.assertEqual(f["cwe"], "CWE-89")
        self.assertEqual([s["line"] for s in f["path"]], [2, 4])
        self.assertIn("input()", f["path"][0]["note"])
        self.assertIn("'name'", f["path"][0]["note"])
        self.assertIn("SQL", f["path"][-1]["note"])

    def test_syntax_error_is_raised(self):
        with self.assertRaises(SyntaxError):
            flow.find_paths("def broken(:\n")

    def test_empty_and_clean_programs(self):
        self.none("")
        self.none("print('hello')\nx = 1 + 2\n")


class TestSQL(Base):
    def test_unsafe_concatenation_from_argv_through_variables(self):
        code = """\
            import sys, sqlite3
            wanted = sys.argv[1]
            query = "SELECT * FROM t WHERE a = '" + wanted + "'"
            sqlite3.connect("x").execute(query)
            """
        f = self.one(code, "SEC009", line=4)
        self.assertEqual([s["line"] for s in f["path"]], [2, 3, 4])
        self.assertIn("sys.argv", f["path"][0]["note"])

    def test_unsafe_query_grown_with_plus_equals(self):
        f = self.one("""\
            import sqlite3
            cur = sqlite3.connect("x").cursor()
            q = "SELECT * FROM t WHERE 1=1"
            term = input()
            q += " AND name = '%s'" % term
            cur.execute(q)
            """, "SEC009", line=6)
        self.assertEqual([s["line"] for s in f["path"]], [4, 5, 6])

    def test_unsafe_format_method(self):
        self.one("""\
            def run(cur):
                cur.execute("SELECT * FROM t WHERE a = '{}'".format(input()))
            """, "SEC009", line=2)

    def test_safe_parameterised(self):
        self.none("""\
            import sqlite3
            name = input()
            cur = sqlite3.connect("x").cursor()
            cur.execute("SELECT * FROM t WHERE a = ?", (name,))
            cur.execute("SELECT * FROM t WHERE a = %s", [name])
            """)

    def test_safe_int(self):
        self.none("""\
            import sqlite3
            cur = sqlite3.connect("x").cursor()
            uid = int(input())
            cur.execute(f"SELECT * FROM t WHERE id = {uid}")
            cur.execute("SELECT * FROM t WHERE id = " + str(float(input())))
            """)

    def test_lookalike_unsafe_percent_s_is_not_a_placeholder(self):
        # '%s' looks like a parameter, but '%' glues the text in before the database sees it.
        self.one("""\
            import sqlite3
            cur = sqlite3.connect("x").cursor()
            name = input()
            cur.execute("SELECT * FROM t WHERE a = '%s'" % name)
            """, "SEC009", line=4)

    def test_lookalike_unsafe_shlex_quote_does_not_protect_sql(self):
        self.one("""\
            import shlex, sqlite3
            cur = sqlite3.connect("x").cursor()
            name = shlex.quote(input())
            cur.execute("SELECT * FROM t WHERE a = " + name)
            """, "SEC009", line=4)

    def test_lookalike_safe_constant_table_name_in_fstring(self):
        self.none("""\
            import sqlite3
            TABLE = "users"
            def count(cur):
                cur.execute(f"SELECT COUNT(*) FROM {TABLE}")
            cur = sqlite3.connect("x").cursor()
            count(cur)
            """)

    def test_untraced_built_query_has_empty_path(self):
        f = self.one("""\
            def find(cur, name):
                cur.execute(f"SELECT * FROM t WHERE a = '{name}'")
            """, "SEC009", line=2, confidence="low")
        self.assertEqual(f["path"], [])

    def test_flask_request(self):
        f = self.one("""\
            from flask import Flask, request
            import sqlite3
            app = Flask(__name__)
            @app.route("/search")
            def search():
                term = request.args.get("q", "")
                db = sqlite3.connect("x")
                return str(db.execute("SELECT * FROM t WHERE a = '" + term + "'").fetchall())
            """, "SEC009", line=8)
        self.assertIn("Flask", f["path"][0]["note"])

    def test_flask_get_json(self):
        self.one("""\
            from flask import request
            def view(cur):
                data = request.get_json()
                cur.execute("DELETE FROM t WHERE id = " + data["id"])
            """, "SEC009", line=4)

    def test_django_request(self):
        f = self.one("""\
            from django.db import connection
            def view(request):
                q = request.GET["q"]
                with connection.cursor() as cur:
                    cur.execute(f"SELECT * FROM t WHERE a = '{q}'")
            """, "SEC009", line=5)
        self.assertIn("Django", f["path"][0]["note"])

    def test_request_without_flask_import_is_not_a_source(self):
        f = self.one("""\
            def view(request, cur):
                cur.execute("SELECT " + request.args["q"])
            """, "SEC009", confidence="low")
        self.assertEqual(f["path"], [])

    def test_fastapi_route_parameters(self):
        code = """\
            from typing import Optional
            from fastapi import FastAPI, Depends
            app = FastAPI()
            @app.get("/items/{item_id}")
            def read(item_id: int, q: Optional[str] = None, db=Depends(get_db)):
                db.execute(f"SELECT * FROM items WHERE id = {item_id}")
                db.execute(f"SELECT * FROM items WHERE name = '{q}'")
            """
        findings = scan(code)
        self.check_real(code, findings)
        self.assertEqual([(f["rule"], f["line"], f["confidence"]) for f in findings],
                         [("SEC009", 7, "high")])
        self.assertIn("FastAPI", findings[0]["path"][0]["note"])

    def test_container_item_gives_medium_confidence(self):
        self.one("""\
            import sqlite3
            data = {}
            data["name"] = input()
            sqlite3.connect("x").execute("SELECT * FROM t WHERE a = '" + data["name"] + "'")
            """, "SEC009", line=4, confidence="medium")


class TestCommand(Base):
    def test_unsafe_os_system(self):
        f = self.one("""\
            import os
            host = input("Host: ")
            os.system("ping -c 1 " + host)
            """, "SEC004", line=3)
        self.assertEqual(f["kind"], "command")
        self.assertEqual(f["cwe"], "CWE-78")
        self.assertIn("os.system", f["path"][-1]["note"])

    def test_unsafe_shell_true(self):
        self.one("""\
            import subprocess, sys
            folder = sys.argv[1]
            subprocess.run(f"ls -l {folder}", shell=True, check=True)
            """, "SEC003", line=3)

    def test_unsafe_alias_import(self):
        self.one("""\
            from subprocess import check_output as co
            co("grep x " + input(), shell=1)
            """, "SEC003", line=2)

    def test_safe_argument_list(self):
        self.none("""\
            import subprocess
            host = input()
            subprocess.run(["ping", "-c", "1", host], check=True)
            cmd = ["ping"]
            cmd.append(host)
            subprocess.run(cmd)
            """)

    def test_safe_shlex_quote(self):
        self.none("""\
            import os, shlex, subprocess
            host = input()
            os.system("ping " + shlex.quote(host))
            subprocess.run("ping " + shlex.quote(host), shell=True)
            """)

    def test_lookalike_safe_constant_shell_command(self):
        self.none("""\
            import os, subprocess
            os.system("ls -l")
            subprocess.run("echo hello | wc -c", shell=True)
            """)

    def test_lookalike_unsafe_sh_dash_c_list(self):
        # A list looks safe, but "sh -c" gives the text to a shell anyway.
        self.one("""\
            import subprocess
            host = input()
            subprocess.run(["sh", "-c", "ping " + host])
            """, "SEC003", line=3)

    def test_lookalike_unsafe_strip_and_replace(self):
        self.one("""\
            import os
            host = input().strip().replace(";", "")
            os.system("ping " + host)
            """, "SEC004", line=3)

    def test_list_appended_then_joined_for_shell(self):
        f = self.one("""\
            import os
            parts = ["ping"]
            parts.append(input())
            os.system(" ".join(parts))
            """, "SEC004", line=4)
        self.assertEqual([s["line"] for s in f["path"]], [3, 4])

    def test_allow_list_check_that_rejects(self):
        self.none("""\
            import os, sys
            ALLOWED = ("example.com", "example.org")
            host = input()
            if host not in ALLOWED:
                sys.exit("not allowed")
            os.system("ping " + host)
            """)

    def test_validator_guard_and_regex(self):
        self.none("""\
            import os, re
            n = input()
            if n.isdigit():
                os.system("sleep " + n)
            name = input()
            if not re.fullmatch(r"[a-z]+", name):
                raise ValueError(name)
            os.system("id " + name)
            """)

    def test_check_that_does_not_reject_is_not_enough(self):
        self.one("""\
            import os
            host = input()
            if host not in ("a", "b"):
                print("unusual host")
            os.system("ping " + host)
            """, "SEC004", line=5)


class TestPath(Base):
    def test_unsafe_open_join(self):
        f = self.one("""\
            import os
            name = input()
            with open(os.path.join("files", name)) as handle:
                print(handle.read())
            """, "SEC020", line=3)
        self.assertEqual(f["kind"], "path")
        self.assertEqual(f["cwe"], "CWE-22")

    def test_unsafe_pathlib(self):
        self.one("""\
            from pathlib import Path
            import sys
            BASE = Path("files")
            print((BASE / sys.argv[1]).read_text())
            """, "SEC020", line=4)

    def test_unsafe_flask_route_variable(self):
        f = self.one("""\
            from flask import Flask, send_file
            app = Flask(__name__)
            @app.route("/files/<name>/<int:version>")
            def download(name, version):
                return send_file("uploads/" + name)
            """, "SEC020", line=5)
        self.assertEqual(f["path"][0]["line"], 4)

    def test_safe_basename_and_secure_filename(self):
        self.none("""\
            import os
            from pathlib import Path
            from werkzeug.utils import secure_filename
            name = input()
            open(os.path.join("files", os.path.basename(name)))
            open("files/" + secure_filename(name))
            open(Path("files") / Path(name).name)
            """)

    def test_safe_realpath_with_rejecting_check(self):
        self.none("""\
            import os
            BASE = os.path.realpath("files")
            name = input()
            full = os.path.realpath(os.path.join(BASE, name))
            if not full.startswith(BASE + os.sep):
                raise ValueError("outside the folder")
            print(open(full).read())
            """)

    def test_safe_resolve_with_guarding_check(self):
        self.none("""\
            from pathlib import Path
            BASE = Path("files").resolve()
            def show(name):
                target = (BASE / name).resolve()
                if target.is_relative_to(BASE):
                    return target.read_text()
                return ""
            show(input())
            """)

    def test_safe_commonpath_and_relative_to(self):
        self.none("""\
            import os
            from pathlib import Path
            base = os.path.realpath("files")
            name = input()
            full = os.path.realpath(os.path.join(base, name))
            if os.path.commonpath([base, full]) != base:
                raise PermissionError(name)
            open(full)
            p = (Path("files") / name).resolve()
            try:
                p.relative_to(Path("files").resolve())
            except ValueError:
                raise SystemExit(1)
            p.read_text()
            """)

    def test_lookalike_unsafe_startswith_without_realpath(self):
        # "files/../secret.txt" starts with "files/" but leaves the folder.
        self.one("""\
            import os
            name = os.path.join("files", input())
            if not name.startswith("files/"):
                raise ValueError(name)
            open(name)
            """, "SEC020", line=5)

    def test_lookalike_unsafe_dotdot_check_and_replace(self):
        code = """\
            import os
            name = input()
            if ".." in name:
                raise ValueError(name)
            open(os.path.join("files", name))
            other = input().replace("../", "")
            open("files/" + other)
            """
        findings = scan(code)
        self.check_real(code, findings)
        self.assertEqual([(f["rule"], f["line"]) for f in findings],
                         [("SEC020", 5), ("SEC020", 7)])

    def test_lookalike_safe_realpath_without_user_input(self):
        self.none("""\
            import os
            config = os.path.realpath("settings.ini")
            open(config)
            open(os.path.join(os.path.dirname(__file__), "data.txt"))
            """)

    def test_path_is_never_reported_without_a_traced_path(self):
        self.none("""\
            import os
            def load(name):
                return open(os.path.join("files", name)).read()
            def remove(p):
                os.remove(p)
            """)


class TestFlow(Base):
    def test_reassignment_to_safe_value_clears_taint(self):
        self.none("""\
            import os
            name = input()
            name = "guest"
            os.system("echo " + name)
            """)

    def test_reassignment_in_one_branch_only_keeps_taint(self):
        self.one("""\
            import os
            name = input()
            if len(name) > 10:
                name = "guest"
            os.system("echo " + name)
            """, "SEC004", line=5)

    def test_branch_that_returns_early_is_not_merged(self):
        self.none("""\
            import os
            def greet(flag):
                name = input()
                if flag:
                    name = "guest"
                else:
                    return
                os.system("echo " + name)
            """)

    def test_propagation_through_parameter(self):
        f = self.one("""\
            import os
            def run(cmd):
                os.system(cmd)
            def main():
                target = input()
                run("ping " + target)
            main()
            """, "SEC004", line=3)
        self.assertEqual([s["line"] for s in f["path"]], [5, 6, 3])
        self.assertIn("run()", f["path"][1]["note"])
        self.assertIn("'cmd'", f["path"][1]["note"])

    def test_propagation_through_return_value(self):
        f = self.one("""\
            import sqlite3
            def ask():
                answer = input("Name? ")
                return answer.strip()
            def build(value):
                return "SELECT * FROM t WHERE a = '" + value + "'"
            sqlite3.connect("x").execute(build(ask()))
            """, "SEC009", line=7)
        lines = [s["line"] for s in f["path"]]
        self.assertEqual(lines[0], 3)
        self.assertIn(4, lines)
        self.assertIn(6, lines)
        self.assertEqual(lines[-1], 7)
        self.assertTrue(any("returned by ask()" in s["note"] for s in f["path"]))

    def test_keyword_argument_and_chain_of_functions(self):
        self.one("""\
            import subprocess
            def inner(text):
                subprocess.call(text, shell=True)
            def outer(value):
                inner(text="ls " + value)
            outer(input())
            """, "SEC003", line=3)

    def test_local_function_that_sanitises(self):
        self.none("""\
            import os, shlex
            def number(x):
                return int(x)
            def quoted(x):
                return shlex.quote(x)
            os.system("sleep " + str(number(input())))
            os.system("echo " + quoted(input()))
            """)

    def test_function_called_only_with_constants(self):
        self.none("""\
            import os
            def run(cmd):
                os.system(cmd)
            run("ls")
            """)

    def test_unknown_imported_helper_is_not_assumed_to_pass_input(self):
        self.none("""\
            import os
            from helpers import sanitize
            os.system(sanitize(input()))
            """)

    def test_walrus_and_loop(self):
        code = """\
            import os
            if (name := input()):
                os.system("echo " + name)
            hosts = []
            for h in input().split(","):
                hosts.append(h)
            for host in hosts:
                os.system("ping " + host)
            """
        findings = scan(code)
        self.check_real(code, findings)
        self.assertEqual([(f["rule"], f["line"]) for f in findings],
                         [("SEC004", 3), ("SEC004", 8)])

    def test_attribute_storage(self):
        self.one("""\
            import os
            class Job:
                pass
            job = Job()
            job.target = input()
            os.system("ping " + job.target)
            """, "SEC004", line=6)

    def test_assert_is_not_a_check(self):
        self.one("""\
            import os
            host = input()
            assert host.isalnum()
            os.system("ping " + host)
            """, "SEC004", line=4)


class TestRobustness(Base):
    def run_quickly(self, code):
        start = time.time()
        findings = flow.find_paths(code)
        self.assertLess(time.time() - start, 10)
        return findings

    def test_direct_recursion(self):
        findings = self.run_quickly(textwrap.dedent("""\
            import os
            def walk(x):
                if x:
                    return walk(x[1:])
                os.system("echo " + x)
                return x
            walk(input())
            """))
        self.assertEqual([(f["rule"], f["line"]) for f in findings], [("SEC004", 5)])

    def test_mutual_recursion(self):
        findings = self.run_quickly(textwrap.dedent("""\
            import os
            def ping(x):
                os.system("ping " + x)
                return pong(x)
            def pong(y):
                return ping(y)
            ping(input())
            pong(input())
            """))
        self.assertEqual([f["line"] for f in findings], [3])

    def test_odd_syntax(self):
        code = textwrap.dedent("""\
            import os, asyncio
            from typing import *
            x: int
            a, *rest = 1, 2, 3
            (b, c), d = (1, 2), 3
            f = lambda v: os.system(v)
            g = [y for y in range(3) if y] + list({k: v for k, v in {}.items()})
            async def job(q):
                async with q as s:
                    async for item in s:
                        await asyncio.sleep(0)
                return [i async for i in q]
            def gen():
                yield from range(3)
                yield
            class K:
                attr: str = "v"
                def m(self, *args, **kwargs):
                    global x
                    del args
                    return super().m(*args, **kwargs)
            try:
                pass
            except (ValueError, TypeError) as err:
                pass
            else:
                pass
            finally:
                pass
            while True:
                break
            else:
                pass
            with open("a") as fa, open("b") as fb:
                pass
            print(f"{x!r:>{10}} {'nested ' f'{d}'}")
            os.system(*["ls"])
            os.system(**{"command": "ls"})
            nums = [1][0:1:1]
            """)
        self.assertEqual(self.run_quickly(code), [])

    @unittest.skipIf(sys.version_info < (3, 10), "match needs Python 3.10")
    def test_match_statement(self):
        findings = self.run_quickly(textwrap.dedent("""\
            import os
            match input().split():
                case ["ping", host]:
                    os.system("ping " + host)
                case {"cmd": cmd, **rest}:
                    pass
                case _:
                    pass
            """))
        self.assertEqual([(f["rule"], f["line"], f["confidence"]) for f in findings],
                         [("SEC004", 4, "medium")])

    @unittest.skipIf(sys.version_info < (3, 11), "except* needs Python 3.11")
    def test_except_star(self):
        self.assertEqual(self.run_quickly(textwrap.dedent("""\
            try:
                pass
            except* ValueError:
                pass
            """)), [])

    def test_very_long_concatenation(self):
        code = "import os\nv = input()\nos.system(" + " + ".join(["v"] * 3000) + ")\n"
        try:
            findings = self.run_quickly(code)
        except RecursionError:
            return  # some Python versions (3.11) cannot even parse it; callers handle this
        self.assertEqual([(f["rule"], f["line"]) for f in findings], [("SEC004", 3)])

    def test_deeply_nested_loops_and_ifs(self):
        lines = ["import os", "v = input()"]
        indent = ""
        for i in range(30):
            lines.append(indent + "for i%d in range(2):" % i)
            indent += "    "
            lines.append(indent + "if i%d:" % i)
            indent += "    "
            lines.append(indent + "v = v + 'x'")
        lines.append(indent + "os.system('echo ' + v)")
        findings = self.run_quickly("\n".join(lines) + "\n")
        self.assertEqual([f["rule"] for f in findings], ["SEC004"])

    def test_many_functions_calling_each_other(self):
        lines = ["import os"]
        for i in range(60):
            lines.append("def f%d(x):" % i)
            lines.append("    return f%d(x) + f%d(x)" % (i + 1, i + 1))
        lines.append("def f60(x):\n    return x")
        lines.append("os.system(f0(input()))")
        findings = self.run_quickly("\n".join(lines) + "\n")
        self.assertTrue(all(f["rule"] == "SEC004" for f in findings))

    def test_input_redefined_is_not_a_source(self):
        self.none("""\
            import os
            def input():
                return "fixed"
            os.system("echo " + input())
            """)


class TestScanFile(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def test_reads_bom_and_never_executes(self):
        marker = os.path.join(self.folder, "was_executed")
        path = os.path.join(self.folder, "sample.py")
        code = (
            "import os\n"
            "open(%r, 'w').write('x')\n"
            "os.system('rm ' + input())\n"
            "raise SystemExit('should never run')\n" % marker
        )
        with open(path, "w", encoding="utf-8-sig") as f:
            f.write(code)
        findings = flow.scan_file(path)
        self.assertFalse(os.path.exists(marker))
        self.assertEqual([(f["rule"], f["line"]) for f in findings], [("SEC004", 3)])

    def test_declared_encoding(self):
        path = os.path.join(self.folder, "latin.py")
        with open(path, "wb") as f:
            f.write("# -*- coding: latin-1 -*-\nimport os\nos.system('echo \xe8 ' + input())\n"
                    .encode("latin-1"))
        findings = flow.scan_file(path)
        self.assertEqual(findings[0]["line"], 3)
        self.assertIn("\xe8", findings[0]["code"])


class TestWeakChecks(Base):
    """Checks that look like protection but let dangerous text through."""

    def rules(self, code):
        findings = scan(code)
        self.check_real(code, findings)
        return [f["rule"] for f in findings]

    def test_lookalike_unsafe_regex_checks(self):
        head = "import os, re\nhost = input()\n"
        for check in (
            "re.fullmatch(r'.*', host)",          # any text
            "re.fullmatch(r'[^;]+', host)",       # everything but ';'
            "re.fullmatch(r'[!-~]+', host)",      # all visible symbols
            "re.fullmatch(r'(?s)[a-z].*', host)",  # inline flags
            "re.match(r'[a-z]+\\$', host)",       # '\\$' is a dollar sign, not the end
            "re.match(r'[a-z]+', host)",          # only the start is checked
            "re.match(r'x|^[a-z]+$', host)",      # the 'x' branch has no end
            "re.search(r'^[a-z]+$', host, re.M)",  # with MULTILINE, any line can match
            "PATTERN.fullmatch(host)",            # pattern not known
        ):
            with self.subTest(check):
                code = head + "if not %s:\n    raise SystemExit\nos.system('ping ' + host)\n" % check
                self.assertEqual(self.rules(code), ["SEC004"])

    def test_regex_checks_that_protect(self):
        head = "import os, re\nWORD = re.compile(r'[a-z]+')\nhost = input()\n"
        for check in (
            "re.fullmatch(r'[A-Za-z0-9_-]+', host)",
            "re.match(r'^[\\w-]{1,30}$', host)",
            "re.search(r'\\A(?:www|mail)\\d*\\Z', host)",
            "WORD.fullmatch(host)",
        ):
            with self.subTest(check):
                self.none(head + "if not %s:\n    raise SystemExit\nos.system('ping ' + host)\n" % check)

    def test_regex_with_dot_does_not_protect_paths(self):
        # [\w.]+ accepts "..", the folder above.
        code = ("import os, re\nname = input()\nif not re.fullmatch(r'[\\w.]+', name):\n"
                "    raise SystemExit\nos.system('cat ' + name)\nopen(os.path.join('files', name))\n")
        self.assertEqual(self.rules(code), ["SEC020"])

    def test_lookalike_unsafe_startswith_without_separator(self):
        # "/srv/files2/x" starts with "/srv/files".
        code = """\
            import os
            BASE = os.path.realpath("files")
            full = os.path.realpath(os.path.join(BASE, input()))
            if not full.startswith(BASE):
                raise ValueError("outside")
            open(full)
            """
        self.one(code, "SEC020", line=6)
        code = textwrap.dedent(code)
        for prefix in ("BASE + os.sep", "f'{BASE}/'", "os.path.join(BASE, '')", "PREFIX"):
            with self.subTest(prefix):
                self.none(code.replace("startswith(BASE)", "startswith(%s)" % prefix)
                          .replace('BASE = os.path.realpath("files")',
                                   'BASE = os.path.realpath("files")\nPREFIX = BASE + os.sep'))

    def test_lookalike_unsafe_in_text(self):
        # `x in "..."` only checks that x is a piece of the text, for example "/".
        self.one("""\
            import os
            FOLDER = "/srv/files"
            name = input()
            if name not in FOLDER:
                raise ValueError(name)
            os.remove(name)
            """, "SEC020", line=6)

    def test_lookalike_unsafe_shlex_quote_inside_quotes(self):
        # shlex.quote adds '...' around the text; inside "..." those quotes are
        # plain characters and $(...) runs again.
        for command in ("f'echo \"{shlex.quote(text)}\"'",
                        "\"echo '\" + shlex.quote(text) + \"'\""):
            with self.subTest(command):
                code = "import os, shlex\ntext = input()\nos.system(%s)\n" % command
                self.assertEqual(self.rules(code), ["SEC004"])

    def test_shell_given_by_a_variable_or_options(self):
        for call in ("subprocess.run('ping ' + host, shell=use_shell)",
                     "subprocess.run(['ping', host], **options)",
                     "subprocess.run('ping ' + host, **{'shell': True})"):
            with self.subTest(call):
                code = ("import subprocess\nuse_shell = True\noptions = {'shell': True}\n"
                        "host = input()\n%s\n" % call)
                self.one(code, "SEC003", line=5, confidence="medium")
        self.none("import subprocess\noptions = {'check': True}\nhost = input()\n"
                  "subprocess.run(['ping', host], **options)\n"
                  "subprocess.run(['ping', host], shell=False)\n")

    def test_list_with_shell_true(self):
        # On Windows every item of the list is part of the command line.
        self.one("import subprocess\nhost = input()\nsubprocess.run(['ping', host], shell=True)\n",
                 "SEC003", line=3)

    def test_shell_programs_written_differently(self):
        for items in ("'bash', '-lc'", "'C:\\\\Windows\\\\System32\\\\CMD.EXE', '/C'",
                      "'cmd', '/k'", "'sudo', '-n', 'sh', '-c'", "'env', 'X=1', 'sh', '-c'",
                      "'pwsh', '-NoProfile', '-Comm'", "'powershell.exe', '-EncodedCommand'"):
            with self.subTest(items):
                self.one("import subprocess\nhost = input()\n"
                         "subprocess.run([%s, 'ping ' + host])\n" % items, "SEC003", line=3)
        self.none("import subprocess\nhost = input()\nsubprocess.run(['bash', 'ping.sh', host])\n")

    def test_os_exec_and_spawn_with_a_shell(self):
        for call in ("os.execl('/bin/sh', 'sh', '-c', 'ping ' + host)",
                     "os.execvp('bash', ['bash', '-c', 'ping ' + host])",
                     "os.spawnlp(os.P_WAIT, 'sh', 'sh', '-c', 'ping ' + host)",
                     "os.spawnv(os.P_WAIT, '/bin/sh', ['sh', '-c', 'ping ' + host])",
                     "os.posix_spawn('/bin/sh', ['sh', '-c', 'ping ' + host], {})"):
            with self.subTest(call):
                self.one("import os\nhost = input()\n%s\n" % call, "SEC003", line=3)
        self.none("import os\nhost = input()\nos.execvp('ping', ['ping', host])\n"
                  "os.spawnl(os.P_WAIT, '/bin/ping', 'ping', host)\n")

    def test_lambda_body_is_read(self):
        self.one("""\
            import os
            host = input()
            run = lambda: os.system("ping " + host)
            run()
            """, "SEC004", line=3)


if __name__ == "__main__":
    unittest.main()
