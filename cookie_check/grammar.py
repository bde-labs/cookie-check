"""RFC 6265 Section 4.1.1 grammar lint, with Verified erratum 3444."""
from typing import Callable

from cookie_check.findings import Collector, plural

SEPARATORS = "()<>@,;:\\\"/[]?={} \t"


def is_token_char(ch: str) -> bool:
    code = ord(ch)
    return 0x21 <= code <= 0x7E and ch not in SEPARATORS


def is_cookie_octet(ch: str) -> bool:
    code = ord(ch)
    return (code == 0x21 or 0x23 <= code <= 0x2B or 0x2D <= code <= 0x3A
            or 0x3C <= code <= 0x5B or 0x5D <= code <= 0x7E)


def is_av_octet(ch: str) -> bool:
    code = ord(ch)
    return 0x20 <= code <= 0x3A or 0x3C <= code <= 0x7E


def _check(text: str, start: int, good: Callable[[str], bool], what: str, rule: str,
           where: str, sink: Collector) -> None:
    first = -1
    total = 0
    for pos, ch in enumerate(text):
        if not good(ch):
            total += 1
            if first < 0:
                first = pos
    if total:
        sink.add("warning", "grammar-violation", "%s offset %d" % (where, start + first),
                 "%s has byte 0x%02x, not %s (%s in it)"
                 % (what, ord(text[first]), rule, plural(total, "bad byte")))


def lint(text: str, where: str, sink: Collector) -> None:
    """Check one set-cookie-string against the RFC 6265 Section 4.1.1 grammar."""
    semi = text.find(";")
    pair = text if semi < 0 else text[:semi]
    if "=" not in pair:
        sink.add("warning", "grammar-violation", "%s offset %d" % (where, len(pair)),
                 "cookie-pair has no \"=\"")
    else:
        name, value = pair.split("=", 1)
        if not name:
            sink.add("warning", "grammar-violation", "%s offset 0" % where,
                     "cookie-name is empty; a token needs at least one byte")
        _check(name, 0, is_token_char, "cookie-name", "a token character", where, sink)
        start = len(name) + 1
        if value.startswith("\""):
            if len(value) >= 2 and value.endswith("\""):
                value = value[1:-1]
            else:
                sink.add("warning", "grammar-violation", "%s offset %d" % (where, start),
                         "cookie-value starts with DQUOTE but does not end with one")
                value = value[1:]
            start += 1
        _check(value, start, is_cookie_octet, "cookie-value", "a cookie-octet", where, sink)
    pos = semi
    while pos >= 0:
        av_start = pos + 1
        if text[av_start:av_start + 1] == " ":
            av_start += 1
        else:
            sink.add("warning", "grammar-violation", "%s offset %d" % (where, pos),
                     "\";\" is not followed by SP")
        pos = text.find(";", av_start)
        av = text[av_start:] if pos < 0 else text[av_start:pos]
        _check(av, av_start, is_av_octet, "attribute", "an av-octet", where, sink)
