"""The README's Python difference rows, and helpers that run Python's own parsers.

Only this file imports http.cookies and http.cookiejar, and only inside the two
library helpers. The package itself never uses them for any verdict.
"""
from typing import Dict, Optional, Tuple

from cookie_check.dates import parse_cookie_date
from cookie_check.findings import Collector, show
from cookie_check.setcookie import parse_set_cookie

LIBRARY_VERSION = (3, 12, 3)
TODAY_DEPENDENT = ("06 Nov 70 08:49:37",)

# (input, RFC 6265 Section 5.1.1 Unix seconds, Python 3.12.3 http2time result)
DATE_ROWS: Tuple[Tuple[str, Optional[int], Optional[int]], ...] = (
    ("Sun Nov  6 08:49:37 1994", 784111777, None),
    ("06 Nov 70 08:49:37", 26729377, 3182489377),
    ("31 Feb 2021 08:49:37", None, 1614761377),
    ("Wed, 09 Jun 2021 10:18:14 GMT+0200", 1623233894, None),
    ("09 Jun 2021 10:18:14 +0200", 1623233894, 1623226694),
    ("09 Jun 2021 10:18 GMT", None, 1623233880),
    ("9 Jun 21 1:2:3", 1623200523, None),
    ("09 Jun 2021 10:18:60 GMT", None, 1623233940),
    ("2021 Jun 09 10:18:14", 1623233894, None),
    ("09 Jun 2021 10:18:14junk", 1623233894, None),
    ("foo=bar; 09 Jun 2021 10:18:14", 1623233894, None),
    ("Jun 09 2021 10:18:14 PST", 1623233894, None),
)

# (input, cookie-check summary of the RFC 6265 Section 5.2 result,
#  Python 3.12.3 SimpleCookie.load result in the view below)
COOKIE_ROWS: Tuple[Tuple[str, str, str], ...] = (
    ("id=a; Secure ", 'cookie "id" = "a"; Secure', "{'id': ('a', {'secure': True})}"),
    ("id=a; Max-Age=60 ", 'cookie "id" = "a"; Max-Age +60 s',
     "{'id': ('a', {'max-age': '60'})}"),
    ("id=a; HttpOnly=", 'cookie "id" = "a"; HttpOnly', "{'id': ('a', {})}"),
    ("id=a; Domain=example.com:80", 'cookie "id" = "a"; Domain "example.com:80"',
     "{'id': ('a', {'domain': 'example.com:80'})}"),
    ("id=a b; Path=/", 'cookie "id" = "a b"; Path "/"', "{}"),
    ("=novalue", "ignored: empty cookie name", "{}"),
    ("id", 'ignored: no "=" in the name-value pair', "{}"),
    ("id=a; Max-Age=abc", 'cookie "id" = "a"; Max-Age ignored',
     "{'id': ('a', {'max-age': 'abc'})}"),
    ("id=a; Max-Age=-5", 'cookie "id" = "a"; Max-Age delete now',
     "{'id': ('a', {'max-age': '-5'})}"),
    ('id="a;b"; Path=/', 'cookie "id" = "\\"a"; unknown "b\\""; Path "/"',
     "{'id': ('a;b', {'path': '/'})}"),
    ("id=a,b=c", 'cookie "id" = "a,b=c"', "{'id': ('a,b=c', {})}"),
    ("id=a; samesite=lax; Foo=bar", 'cookie "id" = "a"; unknown "samesite"; unknown "Foo"',
     "{'id': ('a', {'samesite': 'lax'}), 'Foo': ('bar', {})}"),
    ("a=b; a=c", 'cookie "a" = "b"; unknown "a"', "{'a': ('c', {})}"),
)

NOW = 0


def tool_date(text: str) -> Optional[int]:
    """The tool's Section 5.1.1 result, in Unix seconds or None."""
    return parse_cookie_date(text, "insensitive").seconds


def tool_cookie(text: str) -> str:
    """A short summary of the tool's Section 5.2 result."""
    result = parse_set_cookie(text, "line 1", Collector(), NOW)
    if result.ignored:
        return "ignored: " + result.reason
    parts = ["cookie %s = %s" % (show(result.name), show(result.value))]
    for attr in result.attributes:
        if attr.kind == "unknown":
            parts.append("unknown " + show(attr.name))
        elif not attr.kept:
            parts.append(attr.outcome())
        elif attr.kind == "max-age" and attr.expiry is not None:
            if attr.expiry.kind == "earliest":
                parts.append("Max-Age delete now")
            else:
                parts.append("Max-Age +%d s" % (attr.expiry.seconds - NOW))
        elif attr.kind in ("domain", "path"):
            parts.append("%s %s" % (attr.outcome().split()[0], show(attr.value)))
        else:
            parts.append(attr.outcome().split()[0])
    return "; ".join(parts)


def library_date(text: str) -> Optional[int]:
    """Python's http.cookiejar.http2time result."""
    from http.cookiejar import http2time
    return http2time(text)


def library_cookie(text: str) -> str:
    """Python's http.cookies.SimpleCookie.load result as name -> (value, set attributes)."""
    from http.cookies import SimpleCookie
    jar = SimpleCookie()
    jar.load(text)
    view: Dict[str, Tuple[str, Dict[str, object]]] = {}
    for name, morsel in jar.items():
        view[name] = (morsel.value, {k: v for k, v in morsel.items() if v})
    return repr(view)


def date_cell(value: Optional[int]) -> str:
    return "fails" if value is None else str(value)


def date_table_rows() -> Tuple[str, ...]:
    return tuple("| `%s` | %s | %s |" % (text, date_cell(rfc), date_cell(lib))
                 for text, rfc, lib in DATE_ROWS)


def cookie_table_rows() -> Tuple[str, ...]:
    rows = []
    for text, rfc, lib in COOKIE_ROWS:
        cell = "`%s`" % text
        if text.endswith(" "):
            cell += " (ends with a space)"
        rows.append("| %s | `%s` | `%s` |" % (cell, rfc, lib))
    return tuple(rows)
