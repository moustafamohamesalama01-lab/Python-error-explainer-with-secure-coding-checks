"""Tests for tutor.py and claude_hook.py. The scanned files are only read, never run."""

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import memory
import tutor

HERE = os.path.dirname(os.path.abspath(__file__))
PING = 'import os\nhost = input("Host: ")\nos.system("ping -c 1 " + host)\n'


class WithFolder(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        patcher = mock.patch.dict(os.environ, {
            "SPIEGA_ERRORE_MEMORY": os.path.join(self.folder, "memory.json")})
        patcher.start()
        self.addCleanup(patcher.stop)

    def write(self, name, data):
        path = os.path.join(self.folder, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def guide(self, path, answers):
        replies = iter(answers)

        def fake_input(prompt=""):
            try:
                return next(replies)
            except StopIteration:
                raise EOFError

        out = io.StringIO()
        with mock.patch("builtins.input", fake_input), contextlib.redirect_stdout(out):
            status = tutor.guide(path)
        return status, out.getvalue()


class GuideTests(WithFolder):
    def test_fix_keeps_bom_crlf_and_encoding(self):
        cases = {
            "bom": (b"\xef\xbb\xbf" + PING.encode("utf-8"), "utf-8-sig"),
            "crlf": (PING.replace("\n", "\r\n").encode("utf-8"), "utf-8"),
            "latin-1": (("# -*- coding: latin-1 -*-\n# caf\xe9\n" + PING).encode("latin-1"),
                        "latin-1"),
        }
        for label, (data, encoding) in cases.items():
            with self.subTest(label):
                path = self.write(label + ".py", data)
                status, _ = self.guide(path, ["1", "yes"])
                with open(path, "rb") as f:
                    new = f.read()
                self.assertEqual(0, status)
                text = new.decode(encoding)
                self.assertIn('subprocess.run(["ping", "-c", "1", host])', text)
                self.assertEqual(new.startswith(b"\xef\xbb\xbf"), label == "bom")
                self.assertEqual(text.count("\r\n"), text.count("\n") if label == "crlf" else 0)

    def test_no_change_without_yes(self):
        path = self.write("a.py", PING.encode("utf-8"))
        for answers in (["1", "no"], ["1"], ["2"], []):
            with self.subTest(answers):
                status, _ = self.guide(path, answers)
                self.assertEqual(2, status)
                with open(path, "rb") as f:
                    self.assertEqual(PING.encode("utf-8"), f.read())

    def test_odd_files_do_not_crash(self):
        for label, data in (("binary", b"\x00\xff\xfe"), ("bad cookie", b"# coding: nope\n"),
                            ("syntax", b"def (:\n"), ("bad utf-8", b"x = '\xff'\n")):
            with self.subTest(label):
                status, out = self.guide(self.write("odd.py", data), [])
                self.assertEqual(1, status)
                self.assertIn("Cannot check", out)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(1, tutor.scan([self.folder, os.path.join(self.folder, "none.py")]))

    def test_several_findings_of_one_kind_are_one_mistake_per_run(self):
        path = self.write("two.py", (PING + 'os.system("ping " + host)\n').encode("utf-8"))
        self.guide(path, [])
        self.assertEqual(1, len(memory.load()))


class HookTests(WithFolder):
    def run_hook(self, event, encoding="utf-8"):
        data = event if isinstance(event, bytes) else json.dumps(event, ensure_ascii=False).encode(encoding)
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="latin-1")
        result = subprocess.run([sys.executable, os.path.join(HERE, "claude_hook.py")],
                                input=data, capture_output=True, timeout=60, env=env)
        return result.returncode, result.stderr.decode("utf-8")

    def test_finding_is_reported_for_a_non_ascii_path(self):
        # The event is UTF-8 even where the system code page is another one.
        path = self.write("perch\u00e9_\u4e2d.py", PING.encode("utf-8"))
        status, err = self.run_hook({"tool_input": {"file_path": path}})
        self.assertEqual(2, status, err)
        self.assertIn("SEC004", err)
        self.assertIn("perch\u00e9_\u4e2d.py", err)

    def test_odd_events_are_ignored(self):
        folder_py = os.path.join(self.folder, "folder.py")
        os.mkdir(folder_py)
        for event in (b"", b"not json", b"\xff\xfe", b"[]", b'"x"', b"null",
                      {"tool_input": []}, {"tool_input": {"file_path": 3}},
                      {"tool_input": {"file_path": "missing.py"}},
                      {"tool_input": {"file_path": folder_py}},
                      {"tool_input": {"file_path": "a\u0000.py"}},
                      b"[" * 100000):
            with self.subTest(event=str(event)[:40]):
                status, _ = self.run_hook(event)
                self.assertEqual(0, status)


if __name__ == "__main__":
    unittest.main()
