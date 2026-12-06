import os
import sys
import unittest

from tests.python_cases import (COOKIE_ROWS, DATE_ROWS, LIBRARY_VERSION, TODAY_DEPENDENT,
                                cookie_table_rows, date_table_rows, library_cookie, library_date,
                                tool_cookie, tool_date)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class PythonTableTests(unittest.TestCase):
    def test_tool_matches_rfc_column(self):
        self.assertEqual(len(DATE_ROWS), 12)
        self.assertEqual(len(COOKIE_ROWS), 13)
        for text, rfc, _ in DATE_ROWS:
            with self.subTest(date=text):
                self.assertEqual(tool_date(text), rfc)
        for text, rfc, _ in COOKIE_ROWS:
            with self.subTest(cookie=text):
                self.assertEqual(tool_cookie(text), rfc)

    def test_readme_rows_match_cases(self):
        with open(os.path.join(ROOT, "README.md"), encoding="ascii") as handle:
            readme = handle.read().splitlines()
        for row in date_table_rows() + cookie_table_rows():
            with self.subTest(row=row):
                self.assertEqual(readme.count(row), 1)

    def test_library_column_on_recorded_python(self):
        if sys.version_info[:3] != LIBRARY_VERSION:
            print("\nnote: Python column not checked; it was recorded on Python 3.12.3 and this "
                  "is %d.%d.%d" % sys.version_info[:3])
            self.skipTest("library results were recorded on Python 3.12.3 only")
        for text, _, library in DATE_ROWS:
            if text in TODAY_DEPENDENT:
                continue
            with self.subTest(date=text):
                self.assertEqual(library_date(text), library)
        for text, _, library in COOKIE_ROWS:
            with self.subTest(cookie=text):
                self.assertEqual(library_cookie(text), library)


if __name__ == "__main__":
    unittest.main()
