import contextlib
import io
import unittest
from unittest import mock

import flow
import tutor


class TestTooDeep(unittest.TestCase):
    def test_scan_reports_a_file_too_deep_to_parse(self):
        out = io.StringIO()
        with mock.patch.object(flow, "scan_file", side_effect=RecursionError):
            with contextlib.redirect_stdout(out):
                status = tutor.scan(["deep.py"])
        self.assertEqual(status, 1)
        self.assertIn("cannot check this file", out.getvalue())


if __name__ == "__main__":
    unittest.main()
