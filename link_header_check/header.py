"""RFC 8288 section 3 grammar for saved Link field lines.

Link       = #link-value
link-value = "<" URI-Reference ">" *( OWS ";" OWS link-param )
link-param = token BWS [ "=" BWS ( token / quoted-string ) ]

The reader is fail-closed: it accepts only the bytes and shapes listed
here, and the first syntax error stops the line it is on.
"""

from typing import List, NamedTuple, Optional, Tuple

from .findings import Finding

MAX_LINE_BYTES = 8192
MAX_INPUT_BYTES = 65536
MAX_LINES = 200

TCHAR = frozenset(b"!#$%&'*+-.^_`|~0123456789"
                  b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
OWS = frozenset(b" \t")


class InputError(Exception):
    """Input that cannot be read at all (exit code 2)."""


class Param(NamedTuple):
    name: str      # lowercased
    value: str     # unquoted; bytes 0x80 to 0xFF read as ISO-8859-1
    quoted: bool
    has_value: bool
    where: str


class LinkValue(NamedTuple):
    target: str    # the raw URI-Reference between < and >
    params: Tuple[Param, ...]
    where: str


class Parsed(NamedTuple):
    values: Tuple[LinkValue, ...]
    findings: Tuple[Finding, ...]
    syntax_ok: bool


def place(prefix: str, line: int, offset: int) -> str:
    return "%sline %d col %d" % (prefix, line, offset + 1)


def _strip_prefix(data: bytes) -> int:
    """Offset after an optional 'Link:' prefix (any case) and OWS."""
    pos = 0
    if data[:5].lower() == b"link:":
        pos = 5
    while pos < len(data) and data[pos] in OWS:
        pos += 1
    return pos


class _Line:
    def __init__(self, data: bytes, line: int, prefix: str) -> None:
        self.data = data
        self.line = line
        self.prefix = prefix
        self.pos = 0

    def where(self, pos: Optional[int] = None) -> str:
        return place(self.prefix, self.line, self.pos if pos is None else pos)

    def peek(self) -> Optional[int]:
        return self.data[self.pos] if self.pos < len(self.data) else None

    def skip_ows(self) -> None:
        while self.pos < len(self.data) and self.data[self.pos] in OWS:
            self.pos += 1


class SyntaxStop(Exception):
    def __init__(self, code: str, where: str, message: str) -> None:
        super().__init__(message)
        self.finding = Finding("error", code, where, message)


def _describe(byte: Optional[int]) -> str:
    if byte is None:
        return "end of line"
    if 0x21 <= byte <= 0x7E:
        return "'%s'" % chr(byte)
    return "byte 0x%02x" % byte


def _stop(cur: _Line, code: str, message: str) -> SyntaxStop:
    """A syntax stop at the current position. A byte 0x80 to 0xFF there is
    reported as bad-header-byte: obs-text is allowed only inside a
    quoted-string."""
    byte = cur.peek()
    if byte is not None and byte >= 0x80:
        return SyntaxStop("bad-header-byte", cur.where(),
                          "byte 0x%02x is allowed only inside a quoted-string" % byte)
    return SyntaxStop(code, cur.where(), message)


def _token(cur: _Line) -> str:
    start = cur.pos
    while cur.pos < len(cur.data) and cur.data[cur.pos] in TCHAR:
        cur.pos += 1
    return cur.data[start:cur.pos].decode("ascii")


def _quoted(cur: _Line) -> str:
    """Read a quoted-string starting at DQUOTE; return the unquoted text."""
    start = cur.pos
    cur.pos += 1
    out = bytearray()
    while True:
        byte = cur.peek()
        if byte is None:
            raise SyntaxStop("unterminated-quote", cur.where(start),
                             "quoted-string has no closing double quote")
        if byte == 0x22:
            cur.pos += 1
            return out.decode("latin-1")
        if byte == 0x5C:
            if cur.pos + 1 >= len(cur.data):
                raise SyntaxStop("unterminated-quote", cur.where(start),
                                 "quoted-string ends with a backslash")
            out.append(cur.data[cur.pos + 1])
            cur.pos += 2
            continue
        out.append(byte)
        cur.pos += 1


def _param(cur: _Line) -> Param:
    start = cur.pos
    name = _token(cur)
    if not name:
        raise _stop(cur, "bad-param-name",
                    "expected a parameter name (token), found %s" % _describe(cur.peek()))
    cur.skip_ows()
    if cur.peek() != 0x3D:
        return Param(name.lower(), "", False, False, cur.where(start))
    cur.pos += 1
    cur.skip_ows()
    if cur.peek() == 0x22:
        return Param(name.lower(), _quoted(cur), True, True, cur.where(start))
    value = _token(cur)
    if not value:
        raise _stop(cur, "bad-param-value",
                    "parameter %s: expected a token or quoted-string, found %s"
                    % (name.lower(), _describe(cur.peek())))
    return Param(name.lower(), value, False, True, cur.where(start))


def _link_value(cur: _Line) -> LinkValue:
    start = cur.pos
    end = cur.data.find(b">", cur.pos + 1)
    if end < 0:
        raise SyntaxStop("unterminated-target", cur.where(start), "'<' has no closing '>'")
    for index in range(cur.pos + 1, end):
        if cur.data[index] >= 0x80:
            cur.pos = index
            raise _stop(cur, "bad-header-byte", "")
    target = cur.data[cur.pos + 1:end].decode("ascii")
    cur.pos = end + 1
    params: List[Param] = []
    while True:
        cur.skip_ows()
        byte = cur.peek()
        if byte is None or byte == 0x2C:
            return LinkValue(target, tuple(params), cur.where(start))
        if byte != 0x3B:
            raise _stop(cur, "syntax-error", "expected ';' or ',' after a link, found %s" % _describe(byte))
        cur.pos += 1
        cur.skip_ows()
        params.append(_param(cur))


def parse_line(data: bytes, line: int, prefix: str = "") -> Parsed:
    """Parse one Link field line (without its line ending)."""
    if len(data) > MAX_LINE_BYTES:
        raise InputError("%sline %d is longer than %d bytes" % (prefix, line, MAX_LINE_BYTES))
    for index, byte in enumerate(data):
        if not (byte == 0x09 or 0x20 <= byte <= 0x7E or byte >= 0x80):
            finding = Finding("error", "bad-header-byte", place(prefix, line, index),
                              "byte 0x%02x is not allowed in a field line" % byte)
            return Parsed((), (finding,), False)
    cur = _Line(data, line, prefix)
    cur.pos = _strip_prefix(data)
    values: List[LinkValue] = []
    findings: List[Finding] = []
    try:
        while True:
            cur.skip_ows()
            byte = cur.peek()
            if byte is None:
                break
            if byte == 0x2C:
                findings.append(Finding("warning", "empty-element", cur.where(),
                                        "empty list element (an extra comma)"))
                cur.pos += 1
                continue
            if byte != 0x3C:
                raise _stop(cur, "syntax-error", "expected '<' to start a link, found %s" % _describe(byte))
            values.append(_link_value(cur))
            if cur.peek() == 0x2C:
                cur.pos += 1
                cur.skip_ows()
                if cur.peek() is None:
                    findings.append(Finding("warning", "empty-element", cur.where(),
                                            "empty list element (a trailing comma)"))
    except SyntaxStop as stop:
        findings.append(stop.finding)
        return Parsed(tuple(values), tuple(findings), False)
    return Parsed(tuple(values), tuple(findings), True)


def split_lines(data: bytes) -> List[Tuple[int, bytes]]:
    """Split a saved file into (line number, bytes) pairs. One trailing CR
    on a line is dropped; empty lines are skipped."""
    if len(data) > MAX_INPUT_BYTES:
        raise InputError("input is longer than %d bytes" % MAX_INPUT_BYTES)
    out: List[Tuple[int, bytes]] = []
    for number, raw in enumerate(data.split(b"\n"), start=1):
        if raw.endswith(b"\r"):
            raw = raw[:-1]
        if raw.strip(b" \t") == b"":
            continue
        out.append((number, raw))
    if len(out) > MAX_LINES:
        raise InputError("input has more than %d field lines" % MAX_LINES)
    return out


def parse_lines(lines: List[Tuple[int, bytes]], prefix: str = "") -> Parsed:
    """Parse several field lines as if they were joined with commas
    (RFC 9110 section 5.3)."""
    values: List[LinkValue] = []
    findings: List[Finding] = []
    ok = True
    for number, data in lines:
        parsed = parse_line(data, number, prefix)
        values.extend(parsed.values)
        findings.extend(parsed.findings)
        ok = ok and parsed.syntax_ok
    return Parsed(tuple(values), tuple(findings), ok)
