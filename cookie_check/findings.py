"""Finding records and small text helpers."""
from typing import Dict, Iterable, List, NamedTuple, Optional, Tuple

SEVERITIES = ("error", "warning", "info")
MAX_PER_CODE = 20


class Finding(NamedTuple):
    severity: str
    code: str
    where: str
    message: str

    def text(self) -> str:
        return "%s: %s: %s: %s" % (self.severity, self.code, self.where, self.message)

    def as_dict(self) -> Dict[str, str]:
        return {
            "severity": self.severity,
            "code": self.code,
            "where": self.where,
            "message": self.message,
        }


def plural(n: int, word: str) -> str:
    """Return '1 word' or 'n words'."""
    if n == 1:
        return "1 " + word
    return "%d %ss" % (n, word)


def show(text: str, limit: int = 60) -> str:
    """Quote text for output. Only printable ASCII is printed as is."""
    out = []
    for ch in text[:limit]:
        code = ord(ch)
        if ch in "\"\\":
            out.append("\\" + ch)
        elif 0x20 <= code <= 0x7E:
            out.append(ch)
        elif code <= 0xFF:
            out.append("\\x%02x" % code)
        else:
            out.append("\\u%04x" % code)
    shown = '"' + "".join(out) + '"'
    if len(text) > limit:
        extra = len(text) - limit
        shown += " (%d more %s)" % (extra, "byte" if extra == 1 else "bytes")
    return shown


def count(findings: Iterable[Finding], severity: str) -> int:
    return sum(1 for f in findings if f.severity == severity)


class Collector:
    """Keep at most MAX_PER_CODE findings per severity and code; count the rest."""

    def __init__(self, codes: Optional[Tuple[str, ...]] = None) -> None:
        self.codes = codes
        self.kept: List[Finding] = []
        self.seen: Dict[Tuple[str, str], int] = {}

    def add(self, severity: str, code: str, where: str, message: str) -> None:
        if self.codes is not None and code not in self.codes:
            return
        key = (severity, code)
        number = self.seen.get(key, 0) + 1
        self.seen[key] = number
        if number <= MAX_PER_CODE:
            self.kept.append(Finding(severity, code, where, message))

    def finish(self, where: str) -> Tuple[Finding, ...]:
        """Return the kept findings, errors first, plus one more-findings info per full code."""
        out = list(self.kept)
        for (severity, code), number in self.seen.items():
            if number > MAX_PER_CODE:
                out.append(Finding("info", "more-findings", where,
                                   "%d more %s %s findings not shown"
                                   % (number - MAX_PER_CODE, severity, code)))
        return tuple(sorted(out, key=lambda f: SEVERITIES.index(f.severity)))
