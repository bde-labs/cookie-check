import unittest

from cookie_check.findings import Collector
from cookie_check.grammar import is_av_octet, is_cookie_octet, is_token_char, lint


def run(text):
    sink = Collector()
    lint(text, "line 1", sink)
    return [f.text()[len("warning: grammar-violation: "):] for f in sink.finish("line 1")]


class OctetTests(unittest.TestCase):
    def test_octet_classes(self):
        token = "".join(chr(c) for c in range(256) if is_token_char(chr(c)))
        self.assertEqual(token, "!#$%&'*+-.0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ^_`"
                                "abcdefghijklmnopqrstuvwxyz|~")
        cookie = "".join(chr(c) for c in range(256) if is_cookie_octet(chr(c)))
        self.assertEqual(cookie, "".join(chr(c) for c in range(0x21, 0x7F) if chr(c) not in '",;\\'))
        av = "".join(chr(c) for c in range(256) if is_av_octet(chr(c)))
        self.assertEqual(av, "".join(chr(c) for c in range(0x20, 0x7F) if chr(c) != ";"))


class LintTests(unittest.TestCase):
    def test_valid_lines(self):
        for text in ("id=a", "id=", 'id=""', 'id="abc"', "id=a; Secure ", "id=a; Max-Age=60 ",
                     "id=a; HttpOnly=", "id=a; Domain=example.com:80", "id=a; ",
                     "id=a; Max-Age=abc", "id=a; Expires=Wed, 09 Jun 2021 10:18:14 GMT",
                     "id=a;  Path=/", "!#$%&'*+-.^_`|~=!#$%&'()*+-./:<=>?@[]^_`{|}~"):
            with self.subTest(text=text):
                self.assertEqual(run(text), [])

    def test_cookie_pair(self):
        self.assertEqual(run("id"), ['line 1 offset 2: cookie-pair has no "="'])
        self.assertEqual(run("id; a=b"), ['line 1 offset 2: cookie-pair has no "="'])
        self.assertEqual(run("=a"), ["line 1 offset 0: cookie-name is empty; a token needs at "
                                     "least one byte"])
        self.assertEqual(run("i(d)=a"), ["line 1 offset 1: cookie-name has byte 0x28, not a "
                                         "token character (2 bad bytes in it)"])
        self.assertEqual(run("caf\xe9=a"), ["line 1 offset 3: cookie-name has byte 0xe9, not a "
                                            "token character (1 bad byte in it)"])

    def test_whitespace_around_equals(self):
        self.assertEqual(run("id = a"), [
            "line 1 offset 2: cookie-name has byte 0x20, not a token character (1 bad byte in it)",
            "line 1 offset 4: cookie-value has byte 0x20, not a cookie-octet (1 bad byte in it)"])

    def test_cookie_value_octets(self):
        cases = (("id=a b", 4, 0x20, 1), ("id=a,b", 4, 0x2C, 1), ("id=a\\b", 4, 0x5C, 1),
                 ('id=a"b', 4, 0x22, 1), ("id=a\x7fb\x00", 4, 0x7F, 2), ("id=\xe9t\xe9", 3, 0xE9, 2),
                 ('id="a b"', 5, 0x20, 1), ("id=a\t", 4, 0x09, 1))
        for text, offset, byte, total in cases:
            with self.subTest(text=text):
                self.assertEqual(run(text), [
                    "line 1 offset %d: cookie-value has byte 0x%02x, not a cookie-octet (%d bad "
                    "byte%s in it)" % (offset, byte, total, "" if total == 1 else "s")])

    def test_unbalanced_quotes(self):
        self.assertEqual(run('id="abc'), [
            "line 1 offset 3: cookie-value starts with DQUOTE but does not end with one"])
        self.assertEqual(run('id="'), [
            "line 1 offset 3: cookie-value starts with DQUOTE but does not end with one"])
        self.assertEqual(run('id=abc"'), [
            "line 1 offset 6: cookie-value has byte 0x22, not a cookie-octet (1 bad byte in it)"])
        self.assertEqual(run('id="a"b"'), [
            "line 1 offset 5: cookie-value has byte 0x22, not a cookie-octet (1 bad byte in it)"])

    def test_separator_needs_sp(self):
        self.assertEqual(run("id=a;Secure"), ['line 1 offset 4: ";" is not followed by SP'])
        self.assertEqual(run("id=a;"), ['line 1 offset 4: ";" is not followed by SP'])
        self.assertEqual(run("id=a;\tSecure"), [
            'line 1 offset 4: ";" is not followed by SP',
            "line 1 offset 5: attribute has byte 0x09, not an av-octet (1 bad byte in it)"])
        self.assertEqual(run("id=a; Path=/;; x"), ['line 1 offset 12: ";" is not followed by SP'])

    def test_av_octets(self):
        self.assertEqual(run("id=a; Path=/\x01\x7f\x80"), [
            "line 1 offset 12: attribute has byte 0x01, not an av-octet (3 bad bytes in it)"])
        self.assertEqual(run("id=a; X=\xe9; Y=\x1b"), [
            "line 1 offset 8: attribute has byte 0xe9, not an av-octet (1 bad byte in it)",
            "line 1 offset 13: attribute has byte 0x1b, not an av-octet (1 bad byte in it)"])

    def test_findings_are_capped(self):
        found = run("id=a" + ";" * 30)
        self.assertEqual(len(found), 21)
        sink = Collector()
        lint("id=a" + ";" * 30, "line 1", sink)
        self.assertEqual(sink.finish("line 1")[-1].text(), "info: more-findings: line 1: 10 more "
                         "warning grammar-violation findings not shown")


if __name__ == "__main__":
    unittest.main()
