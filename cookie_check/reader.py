"""Read Set-Cookie values from a file or an argument, as octets."""
import os
from typing import Callable, List, Tuple

from cookie_check.findings import show

MAX_BYTES = 1048576
MAX_LINES = 1000
HEADER_NAME = "set-cookie:"


class InputError(Exception):
    """The input cannot be read. The command line exits with code 2."""


def octets(data: bytes) -> str:
    """Map each byte to the code point with the same number (Latin-1)."""
    return data.decode("latin-1")


def from_argument(arg: str) -> str:
    """Turn one command line argument back into its bytes, then into octets."""
    data = os.fsencode(arg)
    if len(data) > MAX_BYTES:
        raise InputError("argument is larger than %d bytes" % MAX_BYTES)
    return octets(data)


def read_file(path: str, opener: Callable = open) -> bytes:
    """Read at most MAX_BYTES bytes from path."""
    try:
        with opener(path, "rb") as handle:
            data = handle.read(MAX_BYTES + 1)
    except OSError as exc:
        raise InputError("cannot read %s: %s" % (show(path, 1024), exc.strerror or "error")) from None
    if len(data) > MAX_BYTES:
        raise InputError("%s is larger than %d bytes" % (show(path, 1024), MAX_BYTES))
    return data


def split_lines(data: bytes) -> List[Tuple[int, str]]:
    """Return (line number, text) for each non-empty line. One CR at a line end is removed."""
    lines = []
    for number, raw in enumerate(data.split(b"\n"), start=1):
        if raw.endswith(b"\r"):
            raw = raw[:-1]
        if raw:
            lines.append((number, octets(raw)))
    return lines


def remove_header_name(text: str) -> Tuple[str, bool]:
    """Remove a leading 'Set-Cookie:' (any case) and the SP or HTAB after it."""
    head = text[:len(HEADER_NAME)]
    if head.encode("latin-1").lower() == HEADER_NAME.encode("ascii"):
        return text[len(HEADER_NAME):].lstrip(" \t"), True
    return text, False
