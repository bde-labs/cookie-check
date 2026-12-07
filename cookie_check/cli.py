"""Command line interface: parse, lint and date."""
import argparse
import contextlib
import json
import sys
from typing import Callable, List, Optional, Sequence, TextIO, Tuple

from cookie_check import __version__
from cookie_check.dates import MONTH_CASES, days_from_civil, days_in_month, iso, parse_cookie_date
from cookie_check.findings import Collector, Finding, count, plural, show
from cookie_check.grammar import lint
from cookie_check.reader import (MAX_LINES, InputError, from_argument, read_file,
                                 remove_header_name, split_lines)
from cookie_check.setcookie import CookieResult, has_max_age, parse_set_cookie

PROG = "cookie-check"
LINT_CODES = ("grammar-violation", "repeated-attribute", "cookie-ignored", "header-name-removed")


def parse_now(text: str) -> int:
    """Read --now: exactly YYYY-MM-DDTHH:MM:SSZ, a real UTC time in years 1601 to 9999."""
    shape = "dddd-dd-ddTdd:dd:ddZ"
    if len(text) != len(shape) or any(
            (want == "d" and ch not in "0123456789") or (want != "d" and ch != want)
            for ch, want in zip(text, shape)):
        raise InputError("--now must look like 2026-01-31T12:00:00Z")
    year, month, day = int(text[0:4]), int(text[5:7]), int(text[8:10])
    hour, minute, second = int(text[11:13]), int(text[14:16]), int(text[17:19])
    if (year < 1601 or not 1 <= month <= 12 or not 1 <= day <= days_in_month(year, month)
            or hour > 23 or minute > 59 or second > 59):
        raise InputError("--now is not a real UTC time in years 1601 to 9999")
    return days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG, description="Check Set-Cookie lines and cookie dates against RFC 6265.")
    parser.add_argument("--version", action="version", version="%(prog)s " + __version__)
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    sub.required = True
    for name, text in (("parse", "run the RFC 6265 Section 5.2 algorithm and lint the grammar"),
                       ("lint", "check only the RFC 6265 Section 4.1.1 grammar")):
        cmd = sub.add_parser(name, help=text, description=text)
        source = cmd.add_mutually_exclusive_group(required=True)
        source.add_argument("line", nargs="?", metavar="LINE", help="one Set-Cookie value")
        source.add_argument("--file", metavar="FILE", help="one Set-Cookie value per line")
        if name == "parse":
            cmd.add_argument("--now", metavar="TIME",
                             help="current time for Max-Age, like 2026-01-31T12:00:00Z")
            cmd.add_argument("--month-case", choices=MONTH_CASES, default="insensitive")
        cmd.add_argument("--json", action="store_true", help="print one JSON object")
    date = sub.add_parser("date", help="run the RFC 6265 Section 5.1.1 algorithm on one date",
                          description="run the RFC 6265 Section 5.1.1 algorithm on one date")
    date.add_argument("date", metavar="DATE", help="one cookie-date string")
    date.add_argument("--month-case", choices=MONTH_CASES, default="insensitive")
    date.add_argument("--json", action="store_true", help="print one JSON object")
    return parser


def load_lines(args: argparse.Namespace, opener: Callable) -> List[Tuple[int, str]]:
    if args.file is not None:
        lines = split_lines(read_file(args.file, opener))
        if not lines:
            raise InputError("%s has no non-empty lines" % show(args.file, 1024))
        if len(lines) > MAX_LINES:
            raise InputError("%s has more than %d non-empty lines"
                             % (show(args.file, 1024), MAX_LINES))
        return lines
    return [(1, from_argument(args.line))]


def result_line(findings: Sequence[Finding], lines: Optional[int]) -> str:
    errors, warnings, infos = (count(findings, s) for s in ("error", "warning", "info"))
    verdict = "PASS" if errors == 0 and warnings == 0 else "FAIL"
    parts = [plural(errors, "error"), plural(warnings, "warning"), "%d info" % infos]
    if lines is not None:
        parts.insert(0, plural(lines, "line"))
    return "result: %s (%s)" % (verdict, ", ".join(parts))


def exit_code(findings: Sequence[Finding]) -> int:
    return 1 if count(findings, "error") or count(findings, "warning") else 0


def counts(findings: Sequence[Finding]) -> dict:
    return {s: count(findings, s) for s in ("error", "warning", "info")}


def cookie_lines(number: int, result: CookieResult) -> List[str]:
    if result.ignored:
        return ["line %d: ignored (%s)" % (number, result.reason)]
    out = ["line %d: cookie %s = %s" % (number, show(result.name), show(result.value))]
    for attr in result.attributes:
        out.append("  attribute %d: %s=%s -> %s"
                   % (attr.index, show(attr.name), show(attr.value), attr.outcome()))
    extra = result.attribute_count - len(result.attributes)
    if extra:
        out.append("  ... %d more %s" % (extra, "attribute" if extra == 1 else "attributes"))
    out.append("  expiry: " + result.expiry_text())
    return out


def cookie_dict(number: int, result: CookieResult, findings: Sequence[Finding]) -> dict:
    return {
        "line": number,
        "ignored": result.ignored,
        "reason": result.reason,
        "name": result.name,
        "value": result.value,
        "attributes": [{
            "index": a.index,
            "offset": a.offset,
            "name": a.name,
            "value": a.value,
            "kind": a.kind,
            "kept": a.kept,
            "expiry": a.expiry.as_dict() if a.expiry is not None else None,
        } for a in result.attributes],
        "attribute_count": result.attribute_count,
        "expiry": {"source": result.expiry_source, "attribute": result.expiry_attribute},
        "findings": [f.as_dict() for f in findings],
    }


def run_cookies(args: argparse.Namespace, out: TextIO, opener: Callable) -> int:
    lines = load_lines(args, opener)
    parse_mode = args.command == "parse"
    now = None
    if parse_mode and args.now is not None:
        now = parse_now(args.now)
    prepared = []
    for number, raw in lines:
        text, removed = remove_header_name(raw)
        prepared.append((number, text, removed))
    if parse_mode and now is None and any(has_max_age(t) for _, t, _ in prepared):
        raise InputError("--now is required when a Max-Age attribute is present")
    month_case = args.month_case if parse_mode else "insensitive"
    if not parse_mode:
        now = 0  # lint shows no expiry; Max-Age only needs some number here
    every: List[Finding] = []
    blocks: List[str] = []
    records = []
    for number, text, removed in prepared:
        where = "line %d" % number
        sink = Collector(None if parse_mode else LINT_CODES)
        if removed:
            sink.add("info", "header-name-removed", where,
                     "removed the \"Set-Cookie:\" header name")
        result = parse_set_cookie(text, where, sink, now, month_case)
        lint(text, where, sink)
        kept = sink.finish(where)
        every.extend(kept)
        if parse_mode:
            blocks.extend(cookie_lines(number, result))
        blocks.extend(f.text() for f in kept)
        records.append(cookie_dict(number, result, kept) if parse_mode else
                       {"line": number, "findings": [f.as_dict() for f in kept]})
    summary = result_line(every, len(prepared))
    if args.json:
        payload = {"command": args.command, "lines": records, "counts": counts(every),
                   "result": summary.split()[1]}
        if parse_mode:
            payload["month_case"] = month_case
            payload["now"] = None if now is None else iso(now)
        out.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    else:
        out.write("\n".join(blocks + [summary]) + "\n")
    return exit_code(every)


def run_date(args: argparse.Namespace, out: TextIO) -> int:
    text = from_argument(args.date)
    result = parse_cookie_date(text, args.month_case)
    sink = Collector()
    if result.unused:
        names = ", ".join(show(t, 20) for t in result.unused[:10])
        more = " and %d more" % (len(result.unused) - 10) if len(result.unused) > 10 else ""
        sink.add("info", "unused-date-token", "input",
                 "%s not used: %s%s" % (plural(len(result.unused), "token"), names, more))
    if not result.ok:
        sink.add("error", "date-failed", "input", result.reason)
    kept = sink.finish("input")
    summary = result_line(kept, None)
    if args.json:
        payload = {
            "command": "date",
            "input": text,
            "month_case": args.month_case,
            "tokens": [{"kind": t.kind, "text": t.text} for t in result.used],
            "unused": list(result.unused),
            "ok": result.ok,
            "unix": result.seconds,
            "iso": iso(result.seconds) if result.seconds is not None else None,
            "reason": result.reason,
            "findings": [f.as_dict() for f in kept],
            "counts": counts(kept),
            "result": summary.split()[1],
        }
        out.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
        return exit_code(kept)
    lines = ["input: " + show(text), "month-case: " + args.month_case]
    used = ", ".join("%s %s" % (t.kind, show(t.text, 20)) for t in result.used)
    lines.append("tokens: " + (used or "(none)"))
    lines.extend(f.text() for f in kept)
    if result.ok:
        lines.append("date: %s (unix %d)" % (iso(result.seconds), result.seconds))
    else:
        lines.append("date: failed (%s)" % result.reason)
    lines.append(summary)
    out.write("\n".join(lines) + "\n")
    return exit_code(kept)


def main(argv: Optional[Sequence[str]] = None, stdout: Optional[TextIO] = None,
         stderr: Optional[TextIO] = None, opener: Callable = open) -> int:
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    parser = build_parser()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0)
    try:
        if args.command == "date":
            return run_date(args, out)
        return run_cookies(args, out, opener)
    except InputError as exc:
        err.write("%s: error: %s\n" % (PROG, exc))
        return 2


if __name__ == "__main__":
    sys.exit(main())
