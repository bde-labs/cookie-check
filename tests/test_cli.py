import ast
import io
import json
import os
import subprocess
import sys
import unittest

from cookie_check.cli import main, parse_now

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NOW = "2026-01-01T00:00:00Z"
PACKAGE_IMPORTS = {"argparse", "contextlib", "json", "os", "sys", "typing", "cookie_check"}
BANNED_TEXT = ("http.cookies", "http.cookiejar", "email", "urllib")


def run(argv, files=None):
    out, err = io.StringIO(), io.StringIO()

    def opener(path, mode):
        if files is None or path not in files:
            raise FileNotFoundError(2, "No such file or directory")
        return io.BytesIO(files[path])

    code = main(argv, out, err, opener)
    return code, out.getvalue(), err.getvalue()


def readme():
    with open(os.path.join(ROOT, "README.md"), encoding="ascii") as handle:
        return handle.read()


class ParseCommandTests(unittest.TestCase):
    def test_parse_text_output(self):
        code, out, err = run(["parse", "id=a b;Max-Age=5; Path=/\x1bx", "--now", NOW])
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(out, (
            'line 1: cookie "id" = "a b"\n'
            '  attribute 1: "Max-Age"="5" -> Max-Age 2026-01-01T00:00:05Z (unix 1767225605)\n'
            '  attribute 2: "Path"="/\\x1bx" -> Path kept raw\n'
            "  expiry: Max-Age (attribute 1)\n"
            "warning: grammar-violation: line 1 offset 4: cookie-value has byte 0x20, not a "
            "cookie-octet (1 bad byte in it)\n"
            'warning: grammar-violation: line 1 offset 6: ";" is not followed by SP\n'
            "warning: grammar-violation: line 1 offset 24: attribute has byte 0x1b, not an "
            "av-octet (1 bad byte in it)\n"
            "result: FAIL (1 line, 0 errors, 3 warnings, 0 info)\n"))

    def test_parse_pass_exit_zero(self):
        code, out, _ = run(["parse", "id=a; Path=/; Secure"])
        self.assertEqual(code, 0)
        self.assertTrue(out.endswith("result: PASS (1 line, 0 errors, 0 warnings, 0 info)\n"))

    def test_parse_json(self):
        code, out, _ = run(["parse", "id=a; Max-Age=5; Foo", "--now", NOW, "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(sorted(data), ["command", "counts", "lines", "month_case", "now", "result"])
        self.assertEqual((data["command"], data["result"], data["now"], data["month_case"]),
                         ("parse", "PASS", NOW, "insensitive"))
        self.assertEqual(data["counts"], {"error": 0, "warning": 0, "info": 1})
        line = data["lines"][0]
        self.assertEqual(sorted(line), ["attribute_count", "attributes", "expiry", "findings",
                                        "ignored", "line", "name", "reason", "value"])
        self.assertEqual(line["attributes"][0], {
            "index": 1, "offset": 5, "name": "Max-Age", "value": "5", "kind": "max-age",
            "kept": True, "expiry": {"kind": "seconds", "unix": 1767225605,
                                     "iso": "2026-01-01T00:00:05Z"}})
        self.assertEqual(line["expiry"], {"source": "max-age", "attribute": 1})
        self.assertEqual(line["findings"][0]["code"], "unknown-attribute")

    def test_json_is_ascii(self):
        _, out, _ = run(["parse", "id=caf\udce9\n; X=\x1b", "--json"])
        out.encode("ascii")
        self.assertEqual(json.loads(out)["lines"][0]["value"], "caf\xe9\n")

    def test_month_case_option(self):
        line = "id=a; Expires=Sun, 06 Nov 1994 08:49:37 GMT"
        self.assertEqual(run(["parse", line])[0], 0)
        code, out, _ = run(["parse", line, "--month-case", "literal"])
        self.assertEqual(code, 1)
        self.assertIn('Expires "Sun, 06 Nov 1994 08:49:37 GMT": missing month', out)

    def test_now_is_required_only_with_max_age(self):
        code, out, err = run(["parse", "id=a; max-age=abc"])
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(err, "cookie-check: error: --now is required when a Max-Age attribute "
                              "is present\n")
        code, _, err = run(["parse", "--file", "f", "--json"],
                           {"f": b"id=a\nid=b; Max-Age=0\n"})
        self.assertEqual((code, err[:20]), (2, "cookie-check: error:"))
        self.assertEqual(run(["parse", "id=a; Expires=bad"])[0], 1)
        self.assertEqual(run(["lint", "id=a; Max-Age=5"])[0], 0)

    def test_bad_now_values(self):
        for value in ("2026-01-01", "2026-01-01T00:00:00", "2026-01-01 00:00:00Z",
                      "2026-02-30T00:00:00Z", "1600-12-31T23:59:59Z", "2026-13-01T00:00:00Z",
                      "2026-01-01T24:00:00Z", "2026-01-01T00:60:00Z", "2026-01-01T00:00:60Z",
                      "\uff12026-01-01T00:00:00Z", "+026-01-01T00:00:00Z", ""):
            with self.subTest(value=value):
                code, out, err = run(["parse", "id=a; Max-Age=5", "--now", value])
                self.assertEqual((code, out), (2, ""))
                self.assertTrue(err.startswith("cookie-check: error: --now "))
        self.assertEqual(parse_now("1601-01-01T00:00:00Z"), -11644473600)
        self.assertEqual(parse_now("9999-12-31T23:59:59Z"), 253402300799)

    def test_file_input(self):
        files = {"h.txt": b"Set-Cookie: a=1\r\n\r\nset-cookie:\tb=2;Secure\n=x\n"}
        code, out, err = run(["parse", "--file", "h.txt"], files)
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(out, (
            'line 1: cookie "a" = "1"\n'
            "  expiry: session (no Max-Age or Expires kept)\n"
            'info: header-name-removed: line 1: removed the "Set-Cookie:" header name\n'
            'line 3: cookie "b" = "2"\n'
            '  attribute 1: "Secure"="" -> Secure kept\n'
            "  expiry: session (no Max-Age or Expires kept)\n"
            'warning: grammar-violation: line 3 offset 3: ";" is not followed by SP\n'
            'info: header-name-removed: line 3: removed the "Set-Cookie:" header name\n'
            "line 4: ignored (empty cookie name)\n"
            "error: cookie-ignored: line 4: empty cookie name\n"
            "warning: grammar-violation: line 4 offset 0: cookie-name is empty; a token needs at "
            "least one byte\n"
            "result: FAIL (3 lines, 1 error, 2 warnings, 2 info)\n"))

    def test_input_errors(self):
        self.assertEqual(run(["parse", "--file", "nope.txt"]),
                         (2, "", 'cookie-check: error: cannot read "nope.txt": No such file or '
                                 "directory\n"))
        self.assertEqual(run(["lint", "--file", "e.txt", "--json"], {"e.txt": b"\r\n\n"}),
                         (2, "", 'cookie-check: error: "e.txt" has no non-empty lines\n'))
        code, out, err = run(["parse", "--file", "big"], {"big": b"x" * 1048577})
        self.assertEqual((code, out, err), (2, "", 'cookie-check: error: "big" is larger than '
                                                   "1048576 bytes\n"))
        code, out, err = run(["parse", "--file", "no\nsuch\x1b[31m"])
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(err, 'cookie-check: error: cannot read "no\\x0asuch\\x1b[31m": No such '
                              "file or directory\n")

    def test_line_count_limit(self):
        code, out, _ = run(["lint", "--file", "f"], {"f": b"a=b\n" * 1000})
        self.assertEqual(code, 0)
        self.assertTrue(out.endswith("result: PASS (1000 lines, 0 errors, 0 warnings, 0 info)\n"))
        self.assertEqual(run(["parse", "--file", "f"], {"f": b"a=b\n" * 1001}),
                         (2, "", 'cookie-check: error: "f" has more than 1000 non-empty lines\n'))
        self.assertEqual(run(["parse", "--file", "f"], {"f": b"a\n" * 524288})[0], 2)

    def test_usage_errors(self):
        for argv in ([], ["parse"], ["parse", "a=b", "--file", "f"], ["lint", "--now", NOW, "a=b"],
                     ["date"], ["date", "x", "--month-case", "upper"], ["bogus"]):
            with self.subTest(argv=argv):
                code, out, err = run(argv)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("usage: cookie-check", err)

    def test_one_megabyte_line_is_capped(self):
        code, out, _ = run(["parse", "--file", "f"], {"f": b"id=a" + b";" * 1048572})
        self.assertEqual(code, 1)
        lines = out.splitlines()
        self.assertEqual(len(lines), 66)
        self.assertEqual(lines[21], "  ... 1048552 more attributes")
        self.assertIn("info: more-findings: line 1: 1048552 more warning grammar-violation "
                      "findings not shown", lines)


class LintAndDateTests(unittest.TestCase):
    def test_lint_output(self):
        code, out, _ = run(["lint", "Set-Cookie: id = a;Secure; Max-Age=1; max-age=x; Foo"])
        self.assertEqual(code, 1)
        self.assertEqual(out, (
            "warning: repeated-attribute: line 1: Max-Age appears 2 times (attributes 2, 3); "
            "servers SHOULD NOT repeat it\n"
            "warning: grammar-violation: line 1 offset 2: cookie-name has byte 0x20, not a token "
            "character (1 bad byte in it)\n"
            "warning: grammar-violation: line 1 offset 4: cookie-value has byte 0x20, not a "
            "cookie-octet (1 bad byte in it)\n"
            'warning: grammar-violation: line 1 offset 6: ";" is not followed by SP\n'
            'info: header-name-removed: line 1: removed the "Set-Cookie:" header name\n'
            "result: FAIL (1 line, 0 errors, 4 warnings, 1 info)\n"))
        data = json.loads(run(["lint", "id", "--json"])[1])
        self.assertEqual(data, {"command": "lint", "counts": {"error": 1, "warning": 1, "info": 0},
                                "lines": [{"line": 1, "findings": [
                                    {"severity": "error", "code": "cookie-ignored",
                                     "where": "line 1", "message": 'no "=" in the name-value pair'},
                                    {"severity": "warning", "code": "grammar-violation",
                                     "where": "line 1 offset 2",
                                     "message": 'cookie-pair has no "="'}]}],
                                "result": "FAIL"})

    def test_date_output(self):
        code, out, _ = run(["date", "09 Jun 2021 10:18:14 +0200"])
        self.assertEqual(code, 0)
        self.assertEqual(out, (
            'input: "09 Jun 2021 10:18:14 +0200"\n'
            "month-case: insensitive\n"
            'tokens: day-of-month "09", month "Jun", year "2021", time "10:18:14"\n'
            'info: unused-date-token: input: 1 token not used: "0200"\n'
            "date: 2021-06-09T10:18:14Z (unix 1623233894)\n"
            "result: PASS (0 errors, 0 warnings, 1 info)\n"))
        code, out, _ = run(["date", "09 Jun 2021 10:18:60 GMT"])
        self.assertEqual(code, 1)
        self.assertIn("error: date-failed: input: second 60 is over 59\n", out)
        self.assertIn("date: failed (second 60 is over 59)\n", out)
        self.assertEqual(run(["date", ""])[1].splitlines()[2], "tokens: (none)")

    def test_date_json(self):
        code, out, _ = run(["date", "Sun, 06 Nov 1994 08:49:37 GMT", "--month-case", "literal",
                            "--json"])
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(sorted(data), ["command", "counts", "findings", "input", "iso",
                                        "month_case", "ok", "reason", "result", "tokens", "unix",
                                        "unused"])
        self.assertEqual((data["ok"], data["unix"], data["iso"], data["reason"], data["result"]),
                         (False, None, None, "missing month", "FAIL"))
        self.assertEqual(data["unused"], ["Sun", "Nov", "GMT"])
        self.assertEqual(data["tokens"], [{"kind": "day-of-month", "text": "06"},
                                          {"kind": "year", "text": "1994"},
                                          {"kind": "time", "text": "08:49:37"}])

    def test_unused_token_list_is_capped(self):
        out = run(["date", "a b c d e f g h i j k l 01 Jan 2020 00:00:00"])[1]
        self.assertIn('12 tokens not used: "a", "b", "c", "d", "e", "f", "g", "h", "i", "j" '
                      "and 2 more\n", out)


class PackageTests(unittest.TestCase):
    def test_samples_match_readme(self):
        text = readme()
        for argv in (["parse", "--file", "samples/broken.txt", "--now", NOW],
                     ["parse", "--file", "samples/clean.txt", "--now", NOW],
                     ["date", "Sun, 06 Nov 1994 08:49:37 GMT", "--month-case", "literal"]):
            with self.subTest(argv=argv):
                stdout = io.StringIO()
                local = [os.path.join(ROOT, a) if a.startswith("samples/") else a for a in argv]
                code = main(local, stdout, io.StringIO())
                shown = " ".join("'%s'" % a if " " in a else a for a in argv)
                self.assertIn("$ python3 -B -m cookie_check %s\n%s" % (shown, stdout.getvalue()),
                              text)
                self.assertEqual(code, 0 if "clean" in shown else 1)

    def test_entry_points(self):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=ROOT)
        env.pop("PYTHONSAFEPATH", None)
        for module in ("cookie_check", "cookie_check.cli"):
            with self.subTest(module=module):
                done = subprocess.run([sys.executable, "-B", "-m", module, "date",
                                       "Thu, 01 Jan 1970 00:00:00 GMT"], cwd=ROOT, env=env,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                self.assertEqual(done.returncode, 0)
                self.assertIn(b"date: 1970-01-01T00:00:00Z (unix 0)\n", done.stdout)

    def test_package_imports_only_the_allowlist(self):
        folder = os.path.join(ROOT, "cookie_check")
        for name in sorted(os.listdir(folder)):
            if not name.endswith(".py"):
                continue
            with open(os.path.join(folder, name), encoding="ascii") as handle:
                source = handle.read()
            with self.subTest(module=name):
                for node in ast.walk(ast.parse(source)):
                    if isinstance(node, ast.Import):
                        roots = [alias.name.split(".")[0] for alias in node.names]
                    elif isinstance(node, ast.ImportFrom):
                        roots = [(node.module or "").split(".")[0]]
                    else:
                        continue
                    for root in roots:
                        self.assertIn(root, PACKAGE_IMPORTS)
                for banned in BANNED_TEXT:
                    self.assertNotIn(banned, source)


if __name__ == "__main__":
    unittest.main()
