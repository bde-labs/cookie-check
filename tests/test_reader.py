import io
import unittest

from cookie_check.findings import Collector, Finding, show
from cookie_check.reader import (MAX_BYTES, InputError, from_argument, octets, read_file,
                                 remove_header_name, split_lines)


def opener_for(data):
    def opener(path, mode):
        assert mode == "rb"
        return io.BytesIO(data)
    return opener


def failing_opener(path, mode):
    raise FileNotFoundError(2, "No such file or directory")


class ReaderTests(unittest.TestCase):
    def test_octets_keep_every_byte(self):
        data = bytes(range(256))
        text = octets(data)
        self.assertEqual([ord(c) for c in text], list(range(256)))

    def test_from_argument_restores_bytes(self):
        self.assertEqual(from_argument("id=a"), "id=a")
        self.assertEqual(from_argument("caf\udce9"), "caf\xe9")
        with self.assertRaises(InputError):
            from_argument("x" * (MAX_BYTES + 1))

    def test_split_lines(self):
        data = b"a=1\r\n\r\n\nb=2\rx\n  \nc=3"
        self.assertEqual(split_lines(data), [(1, "a=1"), (4, "b=2\rx"), (5, "  "), (6, "c=3")])
        self.assertEqual(split_lines(b"\n\r\n"), [])

    def test_remove_header_name(self):
        cases = (("Set-Cookie: id=a", ("id=a", True)), ("set-cookie:\t id=a", ("id=a", True)),
                 ("SET-COOKIE:id=a", ("id=a", True)), ("Set-Cookie id=a", ("Set-Cookie id=a", False)),
                 (" Set-Cookie: id=a", (" Set-Cookie: id=a", False)), ("Set-Cookie:", ("", True)),
                 ("Set-Cookie2: id=a", ("Set-Cookie2: id=a", False)))
        for text, want in cases:
            with self.subTest(text=text):
                self.assertEqual(remove_header_name(text), want)

    def test_read_file_limits(self):
        self.assertEqual(read_file("f", opener_for(b"x" * MAX_BYTES)), b"x" * MAX_BYTES)
        with self.assertRaises(InputError) as ctx:
            read_file("f", opener_for(b"x" * (MAX_BYTES + 1)))
        self.assertEqual(str(ctx.exception), '"f" is larger than 1048576 bytes')

    def test_read_file_unreadable(self):
        with self.assertRaises(InputError) as ctx:
            read_file("missing.txt", failing_opener)
        self.assertEqual(str(ctx.exception),
                         'cannot read "missing.txt": No such file or directory')
        self.assertNotIsInstance(ctx.exception, ValueError)


class FindingTests(unittest.TestCase):
    def test_show_escapes(self):
        self.assertEqual(show('a"b\\c'), '"a\\"b\\\\c"')
        self.assertEqual(show("\x00\n\x1b\x7f\xe9"), '"\\x00\\x0a\\x1b\\x7f\\xe9"')
        self.assertEqual(show("abcdef", 4), '"abcd" (2 more bytes)')
        self.assertEqual(show("abcde", 4), '"abcd" (1 more byte)')

    def test_collector_caps_filters_and_orders(self):
        sink = Collector()
        for n in range(23):
            sink.add("info", "x", "line 1", str(n))
        sink.add("warning", "y", "line 1", "w")
        sink.add("error", "z", "line 1", "e")
        out = sink.finish("line 1")
        self.assertEqual([f.severity for f in out], ["error", "warning"] + ["info"] * 21)
        self.assertEqual(out[-1], Finding("info", "more-findings", "line 1",
                                          "3 more info x findings not shown"))
        only = Collector(("y",))
        only.add("info", "x", "line 1", "dropped")
        only.add("warning", "y", "line 1", "kept")
        self.assertEqual([f.code for f in only.finish("line 1")], ["y"])
        self.assertEqual(out[0].as_dict(), {"severity": "error", "code": "z", "where": "line 1",
                                            "message": "e"})


if __name__ == "__main__":
    unittest.main()
