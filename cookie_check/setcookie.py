"""RFC 6265 Section 5.2 Set-Cookie parsing and the Section 5.3 step 3 expiry choice."""
from typing import Dict, Iterator, List, NamedTuple, Optional, Tuple

from cookie_check.dates import DIGITS, LAST_SECOND, ascii_lower, iso, parse_cookie_date
from cookie_check.findings import Collector, show

WSP = " \t"
KNOWN = {
    "expires": "Expires",
    "max-age": "Max-Age",
    "domain": "Domain",
    "path": "Path",
    "secure": "Secure",
    "httponly": "HttpOnly",
}
MAX_AGE_DIGITS = 18
MAX_STORED_ATTRIBUTES = 20
FIRST_SECOND = -11644473600  # 1601-01-01T00:00:00Z


class Expiry(NamedTuple):
    kind: str  # "seconds", "earliest" or "beyond"
    seconds: Optional[int]

    def iso(self) -> Optional[str]:
        if self.seconds is not None and FIRST_SECOND <= self.seconds <= LAST_SECOND:
            return iso(self.seconds)
        return None

    def text(self) -> str:
        if self.kind == "earliest":
            return "earliest representable time (delete now)"
        if self.kind == "beyond" or self.iso() is None:
            return "later than 9999-12-31T23:59:59Z"
        return "%s (unix %d)" % (self.iso(), self.seconds)

    def as_dict(self) -> Dict[str, object]:
        return {"kind": self.kind, "unix": self.seconds, "iso": self.iso()}


class Attribute(NamedTuple):
    index: int
    offset: int
    name: str
    value: str
    kind: str  # a KNOWN key, or "unknown"
    kept: bool
    expiry: Optional[Expiry]

    def outcome(self) -> str:
        if self.kind == "unknown":
            return "unknown, ignored"
        label = KNOWN[self.kind]
        if not self.kept:
            return label + " ignored"
        if self.expiry is not None:
            return label + " " + self.expiry.text()
        if self.kind in ("domain", "path"):
            return label + " kept raw"
        if self.value:
            return label + " kept, value ignored"
        return label + " kept"


class CookieResult(NamedTuple):
    ignored: bool
    reason: str
    name: str
    value: str
    attributes: Tuple[Attribute, ...]  # the first MAX_STORED_ATTRIBUTES only
    attribute_count: int
    expiry_source: str  # "max-age", "expires" or "session"
    expiry_attribute: int  # 0 for session

    def expiry_text(self) -> str:
        if self.expiry_source == "session":
            return "session (no Max-Age or Expires kept)"
        return "%s (attribute %d)" % (KNOWN[self.expiry_source], self.expiry_attribute)


def split_attributes(text: str) -> Iterator[Tuple[int, str]]:
    """Yield (offset, cookie-av) for each ';'-separated part after the first ';'."""
    pos = text.find(";")
    while pos >= 0:
        start = pos + 1
        pos = text.find(";", start)
        yield start, (text[start:] if pos < 0 else text[start:pos])


def split_av(av: str) -> Tuple[str, str]:
    """Split one cookie-av at its first '=' and strip WSP from both parts."""
    if "=" in av:
        name, value = av.split("=", 1)
    else:
        name, value = av, ""
    return name.strip(WSP), value.strip(WSP)


def has_max_age(text: str) -> bool:
    """True when any attribute is named Max-Age (any case)."""
    return any(ascii_lower(split_av(av)[0]) == "max-age" for _, av in split_attributes(text))


def max_age(value: str, now: Optional[int]) -> Tuple[Optional[Expiry], str]:
    """Return (expiry, why-ignored) for one Max-Age value (Section 5.2.2)."""
    if not value or value[0] not in DIGITS + "-":
        return None, "first character is not a DIGIT or \"-\""
    if any(ch not in DIGITS for ch in value[1:]):
        return None, "a character after the first is not a DIGIT"
    if value == "-":
        return None, "\"-\" alone is not a number"
    negative = value[0] == "-"
    digits = (value[1:] if negative else value).lstrip("0")
    if negative or not digits:
        return Expiry("earliest", None), ""
    if len(digits) > MAX_AGE_DIGITS:
        return Expiry("beyond", None), ""
    if now is None:
        raise ValueError("a positive Max-Age needs the current time")
    return Expiry("seconds", now + int(digits)), ""


def parse_set_cookie(text: str, where: str, sink: Collector, now: Optional[int] = None,
                     month_case: str = "insensitive") -> CookieResult:
    """Run the RFC 6265 Section 5.2 algorithm on one set-cookie-string."""
    semi = text.find(";")
    pair = text if semi < 0 else text[:semi]
    reason = ""
    if "=" not in pair:
        reason = "no \"=\" in the name-value pair"
    else:
        name, value = (part.strip(WSP) for part in pair.split("=", 1))
        if not name:
            reason = "empty cookie name"
    if reason:
        sink.add("error", "cookie-ignored", where, reason)
        return CookieResult(True, reason, "", "", (), 0, "session", 0)
    stored: List[Attribute] = []
    seen: Dict[str, Tuple[str, List[int]]] = {}
    last = {"max-age": 0, "expires": 0}
    total = 0
    for total, (offset, av) in enumerate(split_attributes(text), start=1):
        a_name, a_value = split_av(av)
        kind = ascii_lower(a_name)
        if kind not in KNOWN:
            kind = "unknown"
        attr = _attribute(total, offset, a_name, a_value, kind, where, now, month_case, sink)
        if a_name:
            key = ascii_lower(a_name)
            label, numbers = seen.setdefault(key, (KNOWN.get(key, show(a_name)), []))
            numbers.append(total)
        if attr.kept and kind in last:
            last[kind] = total
        if len(stored) < MAX_STORED_ATTRIBUTES:
            stored.append(attr)
    for label, numbers in seen.values():
        if len(numbers) > 1:
            shown = ", ".join(str(n) for n in numbers[:10]) + (", ..." if len(numbers) > 10 else "")
            sink.add("warning", "repeated-attribute", where,
                     "%s appears %d times (attributes %s); servers SHOULD NOT repeat it"
                     % (label, len(numbers), shown))
    source, number = "session", 0
    if last["max-age"]:
        source, number = "max-age", last["max-age"]
    elif last["expires"]:
        source, number = "expires", last["expires"]
    return CookieResult(False, "", name, value, tuple(stored), total, source, number)


def _attribute(index: int, offset: int, name: str, value: str, kind: str, where: str,
               now: Optional[int], month_case: str, sink: Collector) -> Attribute:
    at = "%s offset %d" % (where, offset)
    if kind == "unknown":
        sink.add("info", "unknown-attribute", at,
                 "attribute %d %s is not an RFC 6265 attribute; ignored" % (index, show(name)))
        return Attribute(index, offset, name, value, kind, False, None)
    if kind == "expires":
        result = parse_cookie_date(value, month_case)
        if not result.ok:
            sink.add("warning", "expires-ignored", at,
                     "attribute %d Expires %s: %s" % (index, show(value), result.reason))
            return Attribute(index, offset, name, value, kind, False, None)
        return Attribute(index, offset, name, value, kind, True, Expiry("seconds", result.seconds))
    if kind == "max-age":
        expiry, why = max_age(value, now)
        if expiry is None:
            sink.add("warning", "max-age-ignored", at,
                     "attribute %d Max-Age %s: %s" % (index, show(value), why))
            return Attribute(index, offset, name, value, kind, False, None)
        if expiry.kind == "earliest":
            sink.add("info", "max-age-delete-now", at,
                     "attribute %d Max-Age %s is zero or less" % (index, show(value)))
        return Attribute(index, offset, name, value, kind, True, expiry)
    if kind == "domain" and not value:
        sink.add("warning", "domain-empty", at,
                 "attribute %d Domain is empty; a user agent SHOULD ignore it" % index)
        return Attribute(index, offset, name, value, kind, False, None)
    if kind in ("secure", "httponly") and value:
        sink.add("info", "attribute-value-ignored", at,
                 "attribute %d %s value %s is ignored" % (index, KNOWN[kind], show(value)))
    return Attribute(index, offset, name, value, kind, True, None)
