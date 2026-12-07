"""RFC 6265 Section 5.1.1 cookie-date parsing, with Verified erratum 4148."""
from typing import List, NamedTuple, Optional, Tuple

DIGITS = "0123456789"
MONTHS = ("jan", "feb", "mar", "apr", "may", "jun",
          "jul", "aug", "sep", "oct", "nov", "dec")
MONTH_CASES = ("insensitive", "literal")
LAST_SECOND = 253402300799  # 9999-12-31T23:59:59Z


def _is_delimiter(ch: str) -> bool:
    code = ord(ch)
    return (code == 0x09 or 0x20 <= code <= 0x2F or 0x3B <= code <= 0x40
            or 0x5B <= code <= 0x60 or 0x7B <= code <= 0x7E)


class Token(NamedTuple):
    kind: str
    text: str


class DateResult(NamedTuple):
    ok: bool
    seconds: Optional[int]
    reason: str
    used: Tuple[Token, ...]
    unused: Tuple[str, ...]


def tokens(text: str) -> List[str]:
    """Split a cookie-date into date-tokens at delimiter octets."""
    out: List[str] = []
    current: List[str] = []
    for ch in text:
        if _is_delimiter(ch):
            if current:
                out.append("".join(current))
                current = []
        else:
            current.append(ch)
    if current:
        out.append("".join(current))
    return out


def _digit_run(text: str, start: int) -> int:
    end = start
    while end < len(text) and text[end] in DIGITS:
        end += 1
    return end - start


def match_number(token: str, low: int, high: int) -> Optional[int]:
    """low*highDIGIT, then nothing or a non-digit and anything (erratum 4148)."""
    run = _digit_run(token, 0)
    if low <= run <= high:
        return int(token[:run])
    return None


def match_time(token: str) -> Optional[Tuple[int, int, int]]:
    """hms-time, then nothing or a non-digit and anything (erratum 4148)."""
    values = []
    pos = 0
    for part in range(3):
        run = _digit_run(token, pos)
        if not 1 <= run <= 2:
            return None
        values.append(int(token[pos:pos + run]))
        pos += run
        if part < 2:
            if pos >= len(token) or token[pos] != ":":
                return None
            pos += 1
    return values[0], values[1], values[2]


def ascii_lower(text: str) -> str:
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in text)


def match_month(token: str, month_case: str) -> Optional[int]:
    head = token[:3]
    if month_case == "insensitive":
        head = ascii_lower(head)
    if head in MONTHS:
        return MONTHS.index(head) + 1
    return None


def days_from_civil(year: int, month: int, day: int) -> int:
    """Days since 1970-01-01 in the proleptic Gregorian calendar."""
    year -= month <= 2
    era = year // 400
    yoe = year - era * 400
    doy = (153 * (month + (-3 if month > 2 else 9)) + 2) // 5 + day - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146097 + doe - 719468


def days_in_month(year: int, month: int) -> int:
    if month == 2:
        leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
        return 29 if leap else 28
    return 30 if month in (4, 6, 9, 11) else 31


def iso(seconds: int) -> str:
    """Format Unix seconds as YYYY-MM-DDTHH:MM:SSZ."""
    days, rest = divmod(seconds, 86400)
    z = days + 719468
    era = z // 146097
    doe = z - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    day = doy - (153 * mp + 2) // 5 + 1
    month = mp + 3 if mp < 10 else mp - 9
    year = yoe + era * 400 + (month <= 2)
    return "%04d-%02d-%02dT%02d:%02d:%02dZ" % (
        year, month, day, rest // 3600, rest % 3600 // 60, rest % 60)


def parse_cookie_date(text: str, month_case: str = "insensitive") -> DateResult:
    """Run the RFC 6265 Section 5.1.1 algorithm on one cookie-date."""
    time: Optional[Tuple[int, int, int]] = None
    day: Optional[int] = None
    month: Optional[int] = None
    year: Optional[int] = None
    used: List[Token] = []
    unused: List[str] = []
    for token in tokens(text):
        if time is None:
            time = match_time(token)
            if time is not None:
                used.append(Token("time", token))
                continue
        if day is None:
            day = match_number(token, 1, 2)
            if day is not None:
                used.append(Token("day-of-month", token))
                continue
        if month is None:
            month = match_month(token, month_case)
            if month is not None:
                used.append(Token("month", token))
                continue
        if year is None:
            year = match_number(token, 2, 4)
            if year is not None:
                used.append(Token("year", token))
                continue
        unused.append(token)
    if year is not None and 70 <= year <= 99:
        year += 1900
    elif year is not None and 0 <= year <= 69:
        year += 2000
    reason = ""
    missing = [name for name, value in (("day-of-month", day), ("month", month),
                                        ("year", year), ("time", time)) if value is None]
    if missing:
        reason = "missing " + ", ".join(missing)
    elif not 1 <= day <= 31:
        reason = "day-of-month %d is not 1 to 31" % day
    elif year < 1601:
        reason = "year %d is before 1601" % year
    elif time[0] > 23:
        reason = "hour %d is over 23" % time[0]
    elif time[1] > 59:
        reason = "minute %d is over 59" % time[1]
    elif time[2] > 59:
        reason = "second %d is over 59" % time[2]
    elif day > days_in_month(year, month):
        reason = "%04d-%02d-%02d does not exist" % (year, month, day)
    if reason:
        return DateResult(False, None, reason, tuple(used), tuple(unused))
    seconds = days_from_civil(year, month, day) * 86400 + time[0] * 3600 + time[1] * 60 + time[2]
    return DateResult(True, seconds, "", tuple(used), tuple(unused))
