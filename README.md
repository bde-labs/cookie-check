# cookie-check

Two parsers can read the same saved `Set-Cookie` line in two different ways, and `cookie-check` shows the one reading RFC 6265 requires.

[![Checks](https://github.com/bde-labs/cookie-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/cookie-check/actions/workflows/checks.yml)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

Agent browsers, scrapers and API tests keep `Set-Cookie` headers in HAR files, `curl -D` output and fixtures. A library that drops or reshapes a cookie changes what your code thinks the server sent. `cookie-check` runs the RFC 6265 Section 5.2 parsing algorithm and the Section 5.1.1 cookie-date algorithm by hand, step by step, and lints the Section 4.1.1 grammar as a second layer. It works offline, uses only the Python standard library, and never uses a library cookie parser for a verdict.

## 30-second quickstart

```bash
# run without installing
uvx --from git+https://github.com/bde-labs/cookie-check cookie-check parse 'id=a b; Path=/'

# or install the command
pipx install git+https://github.com/bde-labs/cookie-check
cookie-check date 'Sun, 06 Nov 1994 08:49:37 GMT'

# or run from a checkout
python3 -B -m cookie_check parse --file samples/clean.txt --now 2026-01-01T00:00:00Z
```

Do not paste a real session cookie into any tool you do not control. Every sample here is made up.

## Example

`samples/broken.txt` holds four made-up lines:

```text
theme=dark mode; Path=/
=novalue
cart=3; Max-Age=abc; Expires=31 Feb 2021 08:49:37 GMT
lang=en;Secure; Max-Age=60; Max-Age=0; SameSite=Lax
```

```console
$ python3 -B -m cookie_check parse --file samples/broken.txt --now 2026-01-01T00:00:00Z
line 1: cookie "theme" = "dark mode"
  attribute 1: "Path"="/" -> Path kept raw
  expiry: session (no Max-Age or Expires kept)
warning: grammar-violation: line 1 offset 10: cookie-value has byte 0x20, not a cookie-octet (1 bad byte in it)
line 2: ignored (empty cookie name)
error: cookie-ignored: line 2: empty cookie name
warning: grammar-violation: line 2 offset 0: cookie-name is empty; a token needs at least one byte
line 3: cookie "cart" = "3"
  attribute 1: "Max-Age"="abc" -> Max-Age ignored
  attribute 2: "Expires"="31 Feb 2021 08:49:37 GMT" -> Expires ignored
  expiry: session (no Max-Age or Expires kept)
warning: max-age-ignored: line 3 offset 7: attribute 1 Max-Age "abc": first character is not a DIGIT or "-"
warning: expires-ignored: line 3 offset 20: attribute 2 Expires "31 Feb 2021 08:49:37 GMT": 2021-02-31 does not exist
line 4: cookie "lang" = "en"
  attribute 1: "Secure"="" -> Secure kept
  attribute 2: "Max-Age"="60" -> Max-Age 2026-01-01T00:01:00Z (unix 1767225660)
  attribute 3: "Max-Age"="0" -> Max-Age earliest representable time (delete now)
  attribute 4: "SameSite"="Lax" -> unknown, ignored
  expiry: Max-Age (attribute 3)
warning: repeated-attribute: line 4: Max-Age appears 2 times (attributes 2, 3); servers SHOULD NOT repeat it
warning: grammar-violation: line 4 offset 7: ";" is not followed by SP
info: max-age-delete-now: line 4 offset 27: attribute 3 Max-Age "0" is zero or less
info: unknown-attribute: line 4 offset 38: attribute 4 "SameSite" is not an RFC 6265 attribute; ignored
result: FAIL (4 lines, 1 error, 6 warnings, 2 info)
```

The RFC example date fails when the month grammar is read as lowercase only:

```console
$ python3 -B -m cookie_check date 'Sun, 06 Nov 1994 08:49:37 GMT' --month-case literal
input: "Sun, 06 Nov 1994 08:49:37 GMT"
month-case: literal
tokens: day-of-month "06", year "1994", time "08:49:37"
error: date-failed: input: missing month
info: unused-date-token: input: 3 tokens not used: "Sun", "Nov", "GMT"
date: failed (missing month)
result: FAIL (1 error, 0 warnings, 1 info)
```

`samples/clean.txt` passes with exit code 0:

```console
$ python3 -B -m cookie_check parse --file samples/clean.txt --now 2026-01-01T00:00:00Z
line 1: cookie "theme" = "dark"
  attribute 1: "Path"="/" -> Path kept raw
  attribute 2: "Secure"="" -> Secure kept
  attribute 3: "HttpOnly"="" -> HttpOnly kept
  expiry: session (no Max-Age or Expires kept)
info: header-name-removed: line 1: removed the "Set-Cookie:" header name
line 2: cookie "lang" = "\"en-US\""
  attribute 1: "Domain"="example.com" -> Domain kept raw
  attribute 2: "Max-Age"="3600" -> Max-Age 2026-01-01T01:00:00Z (unix 1767229200)
  expiry: Max-Age (attribute 2)
line 3: cookie "cart" = "3"
  attribute 1: "Expires"="Wed, 09 Jun 2021 10:18:14 GMT" -> Expires 2021-06-09T10:18:14Z (unix 1623233894)
  attribute 2: "Path"="/shop" -> Path kept raw
  expiry: Expires (attribute 1)
result: PASS (3 lines, 0 errors, 0 warnings, 1 info)
```

## Commands

| Command | What it does |
|---|---|
| `parse LINE` or `parse --file FILE` | Section 5.2 result for each line, the Section 5.3 expiry choice, and every finding |
| `lint LINE` or `lint --file FILE` | only the Section 4.1.1 grammar findings |
| `date DATE` | the Section 5.1.1 result for one date string |

Options: `--now YYYY-MM-DDTHH:MM:SSZ` (required by `parse` when any line has a Max-Age attribute; the tool never reads the clock), `--month-case insensitive|literal` (`parse` and `date`), `--json` (one JSON object).

Exit codes: `0` no error and no warning, `1` at least one error or warning, `2` usage or input error.

Input: a file is read as bytes (at most 1,048,576). Each non-empty line is one Set-Cookie value; one CR before a line feed is removed, and a leading `Set-Cookie:` header name is removed with an info finding. Offsets are 0-based and count from the start of the value. Bytes outside printable ASCII are shown as `\xNN`.

## What it checks

- **Section 5.2 parsing.** Split at the first `;`. No `=` before it, or an empty name after removing SP and HTAB, means the whole line is ignored (`cookie-ignored`, error). Attributes are split at `;` and at their first `=`; names match Expires, Max-Age, Domain, Path, Secure and HttpOnly in any case. Other names are `unknown-attribute` (info).
- **Expires** uses the Section 5.1.1 algorithm. A date that fails gives `expires-ignored` (warning).
- **Max-Age** follows Section 5.2.2: a first byte that is not a DIGIT or `-`, or a later non-DIGIT, gives `max-age-ignored` (warning). Zero or less is `max-age-delete-now` (info). More than 18 significant digits is shown as later than 9999-12-31T23:59:59Z.
- **Expiry.** Section 5.3 step 3: the last kept Max-Age wins, then the last kept Expires, else the cookie is a session cookie.
- **Domain, Path, Secure, HttpOnly** are shown raw. An empty Domain is `domain-empty` (warning); a value on Secure or HttpOnly is `attribute-value-ignored` (info). A known attribute used twice is `repeated-attribute` (warning).
- **Section 5.1.1 dates.** Tokens are split at the RFC delimiters, then tried as time, day-of-month, month and year, in that order. Verified erratum 4148 is applied (text after a number is optional). Two-digit years 70-99 mean 19xx and 0-69 mean 20xx. A date fails on a missing part, day not 1-31, a year before 1601, hour over 23, minute or second over 59, or a day that does not exist, like 31 Feb. Time-zone text is never read: `date` lists unused tokens in one `unused-date-token` info.
- **Section 4.1.1 grammar** (`grammar-violation`, warning): the name must be a token; the value must be cookie-octets, optionally inside one pair of double quotes; each `;` must be followed by SP; each attribute must be av-octets (`%x20-3A / %x3C-7E`, Verified erratum 3444). Because `extension-av` takes any av-octets, lines like `HttpOnly=` or `Secure ` are valid grammar.

### The month-case switch

The cookie-date grammar lists month names in lowercase (`"jan"`, `"feb"` ...), and the RFC's own example is `Sun, 06 Nov 1994 08:49:37 GMT`. RFC 6265 uses the ABNF of RFC 5234, where quoted strings are case-insensitive, so `insensitive` (the default) is the RFC 6265 reading. Reported erratum 8877 argues the other reading; it is not confirmed. `--month-case literal` shows what a lowercase-only parser does.

## Where Python's own parsers differ

These rows are an observation of one Python version (3.12.3), not a reference. The tests check the cookie-check column on every Python, and the Python column only on 3.12.3.

`http.cookiejar.http2time` against Section 5.1.1 (Unix seconds; the `06 Nov 70` row depends on today's date and was measured on 2026-12-06):

| Input | cookie-check (RFC 6265) | Python 3.12.3 `http2time` |
|---|---|---|
| `Sun Nov  6 08:49:37 1994` | 784111777 | fails |
| `06 Nov 70 08:49:37` | 26729377 | 3182489377 |
| `31 Feb 2021 08:49:37` | fails | 1614761377 |
| `Wed, 09 Jun 2021 10:18:14 GMT+0200` | 1623233894 | fails |
| `09 Jun 2021 10:18:14 +0200` | 1623233894 | 1623226694 |
| `09 Jun 2021 10:18 GMT` | fails | 1623233880 |
| `9 Jun 21 1:2:3` | 1623200523 | fails |
| `09 Jun 2021 10:18:60 GMT` | fails | 1623233940 |
| `2021 Jun 09 10:18:14` | 1623233894 | fails |
| `09 Jun 2021 10:18:14junk` | 1623233894 | fails |
| `foo=bar; 09 Jun 2021 10:18:14` | 1623233894 | fails |
| `Jun 09 2021 10:18:14 PST` | 1623233894 | fails |

`http.cookies.SimpleCookie.load` against Section 5.2 (`SimpleCookie` reads the `Cookie` request header syntax):

| Input | cookie-check (RFC 6265) | Python 3.12.3 `SimpleCookie` |
|---|---|---|
| `id=a; Secure ` (ends with a space) | `cookie "id" = "a"; Secure` | `{'id': ('a', {'secure': True})}` |
| `id=a; Max-Age=60 ` (ends with a space) | `cookie "id" = "a"; Max-Age +60 s` | `{'id': ('a', {'max-age': '60'})}` |
| `id=a; HttpOnly=` | `cookie "id" = "a"; HttpOnly` | `{'id': ('a', {})}` |
| `id=a; Domain=example.com:80` | `cookie "id" = "a"; Domain "example.com:80"` | `{'id': ('a', {'domain': 'example.com:80'})}` |
| `id=a b; Path=/` | `cookie "id" = "a b"; Path "/"` | `{}` |
| `=novalue` | `ignored: empty cookie name` | `{}` |
| `id` | `ignored: no "=" in the name-value pair` | `{}` |
| `id=a; Max-Age=abc` | `cookie "id" = "a"; Max-Age ignored` | `{'id': ('a', {'max-age': 'abc'})}` |
| `id=a; Max-Age=-5` | `cookie "id" = "a"; Max-Age delete now` | `{'id': ('a', {'max-age': '-5'})}` |
| `id="a;b"; Path=/` | `cookie "id" = "\"a"; unknown "b\""; Path "/"` | `{'id': ('a;b', {'path': '/'})}` |
| `id=a,b=c` | `cookie "id" = "a,b=c"` | `{'id': ('a,b=c', {})}` |
| `id=a; samesite=lax; Foo=bar` | `cookie "id" = "a"; unknown "samesite"; unknown "Foo"` | `{'id': ('a', {'samesite': 'lax'}), 'Foo': ('bar', {})}` |
| `a=b; a=c` | `cookie "a" = "b"; unknown "a"` | `{'a': ('c', {})}` |

## Scope and non-goals

- It checks RFC 6265 only. It does not model browser behaviour and does not implement draft-ietf-httpbis-rfc6265bis.
- Out of scope: `SameSite`, `__Host-` and `__Secure-` prefixes, `Partitioned`, the Public Suffix List, domain-match and path-match, the `Cookie` request header, cookie storage and eviction, and any network call.
- It reads one header value per line. It does not read HTTP messages, HAR files or JSON.
- Domain and Path are shown raw: no leading-dot removal, no lowercasing, no default-path.

## Contributing

Issues, new fixtures and pull requests are welcome. A good bug report has one made-up `Set-Cookie` line or date string, the output you got, and the RFC 6265 section you expected it to follow. Run `bash check` before you send a change; it needs only Python 3.9 or newer and no network.

## License

MIT
