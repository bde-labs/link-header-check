"""RFC 8288 link model: first-wins parameters, relation types, title*,
and RFC 3986 resolution of targets and anchors."""

import re
from typing import Dict, List, NamedTuple, Optional, Tuple
from urllib.parse import urljoin, urlsplit

from .findings import Finding, show
from .header import LinkValue, Param, Parsed

# Parameters that RFC 8288 sections 3.3 and 3.4.1 allow once; later copies
# are ignored. anchor follows Appendix B.2 step 11 (first one wins).
SINGLE = ("rel", "anchor", "media", "title", "title*", "type")

# RFC 3986 characters: unreserved, reserved, and "%" for pct-encoded,
# except "[" and "]": IPv6 literals are not supported (fail-closed).
URI_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                      "0123456789-._~:/?#@!$&'()*+,;=%")
HEX = frozenset("0123456789ABCDEFabcdef")
UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
REG_REL = re.compile(r"[a-z][a-z0-9.\-]*\Z")              # LOALPHA, erratum 5319
SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*:")
ATTR_CHAR = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                      "0123456789!#$&+-.^_`|~")
LANGUAGE = re.compile(r"(?:[A-Za-z]{1,8}(?:-[A-Za-z0-9]{1,8})*)?\Z")
LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
DEFAULT_PORTS = {"http": 80, "https": 443}


class Link(NamedTuple):
    rel: str                 # one relation type, lowercased (Appendix B.2 step 17)
    target: str              # resolved against the response URL (Appendix B.2 step 8)
    context: str             # the response URL, or the resolved anchor
    anchored: bool
    title: Optional[str]
    title_source: str        # "title*", "title" or ""
    usable: bool             # False when the anchor names another authority
    where: str


class Result(NamedTuple):
    links: Tuple[Link, ...]
    findings: Tuple[Finding, ...]
    syntax_ok: bool


def uri_problem(text: str) -> Optional[str]:
    """None when text uses only the allowed RFC 3986 characters (no '[' or
    ']'), every '%' starts a %HH escape, there is at most one '#', and any
    ':' before the first '/', '?' or '#' ends a scheme that starts with a
    letter (so every Python version splits the scheme the same way); else
    the reason."""
    for index, char in enumerate(text):
        if char not in URI_CHARS:
            return "character %s at index %d is not allowed here" % (show(char), index)
        if char == "%":
            pair = text[index + 1:index + 3]
            if len(pair) != 2 or pair[0] not in HEX or pair[1] not in HEX:
                return "'%%' at index %d is not followed by two hex digits" % index
    if text.count("#") > 1:
        return "more than one '#'"
    head = text
    for stop in "/?#":
        head = head.split(stop, 1)[0]
    if ":" in head and not SCHEME.match(head):
        return "the part before ':' is not a scheme (RFC 3986 section 3.1)"
    return None


def authority(url: str) -> Optional[Tuple[str, str, Optional[int]]]:
    """(scheme, host, port) with the scheme and host lowercased and the
    default port filled in for http and https; None when the port is not
    1 to 5 ASCII digits up to 65535. Python's own port parsing differs
    between versions, so it is not used."""
    parts = urlsplit(url)
    scheme = parts.scheme.translate(LOWER)
    hostport = parts.netloc.rsplit("@", 1)[-1]
    host, _sep, port_text = hostport.partition(":")
    port: Optional[int] = DEFAULT_PORTS.get(scheme)
    if port_text:
        if len(port_text) > 5 or any(c not in "0123456789" for c in port_text):
            return None
        if int(port_text) > 65535:
            return None
        port = int(port_text)
    return (scheme, host.translate(LOWER), port)


def remove_dot_segments(path: str) -> str:
    """RFC 3986 section 5.2.4."""
    out: List[str] = []
    while path:
        if path.startswith("../"):
            path = path[3:]
        elif path.startswith("./"):
            path = path[2:]
        elif path.startswith("/./"):
            path = path[2:]
        elif path == "/.":
            path = "/"
        elif path.startswith("/../"):
            path = path[3:]
            if out:
                out.pop()
        elif path == "/..":
            path = "/"
            if out:
                out.pop()
        elif path in (".", ".."):
            path = ""
        else:
            start = 1 if path.startswith("/") else 0
            end = path.find("/", start)
            if end < 0:
                end = len(path)
            out.append(path[:end])
            path = path[end:]
    return "".join(out)


def _normal_percent(text: str) -> str:
    """Upper-case %hh escapes and decode those of unreserved characters
    (RFC 3986 section 6.2.2.2)."""
    out: List[str] = []
    index = 0
    while index < len(text):
        pair = text[index + 1:index + 3]
        if text[index] == "%" and len(pair) == 2 and pair[0] in HEX and pair[1] in HEX:
            char = chr(int(pair, 16))
            out.append(char if char in UNRESERVED else "%" + pair.upper())
            index += 3
        else:
            out.append(text[index])
            index += 1
    return "".join(out)


def empty_authority(reference: str) -> bool:
    """True for a reference with "//" but an empty host, such as "//",
    "///x" or "https:///x". urljoin would keep the base host for these,
    where RFC 3986 gives an empty one, so they are refused."""
    rest = reference
    match = SCHEME.match(reference)
    if match:
        rest = reference[match.end():]
    return rest.startswith("//") and rest[2:3] in ("", "/", "?", "#")


def page_key(url: str) -> str:
    """The URL used to compare pages: the fragment is dropped, the scheme
    and host are lowercased, the default port and dot segments are removed,
    an empty path becomes "/", and percent escapes are normalised (RFC 3986
    sections 6.2.2 and 6.2.3)."""
    url = url.split("#", 1)[0]
    parts = urlsplit(url)
    scheme = parts.scheme.translate(LOWER)
    netloc = parts.netloc
    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
        userinfo += "@"
    else:
        userinfo, hostport = "", netloc
    host, sep, port = hostport.partition(":")
    if port and all(c in "0123456789" for c in port) and DEFAULT_PORTS.get(scheme) == int(port):
        port = ""
    if not port:
        sep = ""
    has_authority = url[len(parts.scheme) + 1:].startswith("//") if parts.scheme else url.startswith("//")
    path = remove_dot_segments(_normal_percent(parts.path))
    if has_authority and path == "":
        path = "/"
    out = scheme + ":" if parts.scheme else ""
    if has_authority:
        out += "//" + _normal_percent(userinfo) + _normal_percent(host).translate(LOWER) + sep + port
    out += path
    if "?" in url:
        out += "?" + _normal_percent(parts.query)
    return out


def resolve(base: str, reference: str) -> str:
    """RFC 3986 section 5.2 resolution (stdlib urljoin).

    A '?' in the reference with nothing before '#' is an empty query and
    replaces the base query (RFC 3986 section 5.2.2). Python 3.12 urljoin
    treats that empty query as absent. The result always keeps the '?'.
    """
    joined = urljoin(base, reference)
    before, mark, fragment = reference.partition("#")
    if "?" not in before or before.split("?", 1)[1] != "":
        return joined
    head = joined.split("#", 1)[0].split("?", 1)[0] + "?"
    if mark:
        return head + "#" + fragment
    return head


def check_base(url: str) -> Optional[str]:
    """None when url can be a response URL: RFC 3986 characters, an http or
    https scheme, a host, and a readable port; else the reason."""
    problem = uri_problem(url)
    if problem:
        return problem
    found = authority(url)
    if found is None:
        return "the port or host cannot be read"
    scheme, host, _port = found
    if scheme not in ("http", "https"):
        return "it is not an absolute http or https URL"
    if not host:
        return "it has no host"
    return None


def decode_ext(value: str) -> Tuple[Optional[str], str]:
    """Strict RFC 8187 ext-value decoding: UTF-8 only. Returns (text, "")
    or (None, reason)."""
    parts = value.split("'")
    if len(parts) != 3:
        return None, "not charset'language'value"
    charset, language, chars = parts
    if charset.translate(LOWER) != "utf-8":
        return None, "charset is not UTF-8"
    if not LANGUAGE.match(language):
        return None, "language tag is not letters, digits and hyphens"
    raw = bytearray()
    index = 0
    while index < len(chars):
        char = chars[index]
        if char == "%":
            pair = chars[index + 1:index + 3]
            if len(pair) != 2 or pair[0] not in HEX or pair[1] not in HEX:
                return None, "bad percent escape"
            raw.append(int(pair, 16))
            index += 3
        elif char in ATTR_CHAR:
            raw.append(ord(char))
            index += 1
        else:
            return None, "character %s is not an attr-char" % show(char)
    try:
        return bytes(raw).decode("utf-8", errors="strict"), ""
    except UnicodeDecodeError:
        return None, "value is not valid UTF-8"


def _firsts(value: LinkValue, findings: List[Finding]) -> Dict[str, Param]:
    chosen: Dict[str, Param] = {}
    for param in value.params:
        if param.name in SINGLE:
            if param.name in chosen:
                findings.append(Finding("warning", "duplicate-param-ignored", param.where,
                                        "%s appears again; the first one is used (RFC 8288)" % param.name))
                continue
            chosen[param.name] = param
        elif param.name == "rev":
            findings.append(Finding("warning", "deprecated-rev", param.where,
                                    "rev is deprecated (RFC 8288 section 3.3)"))
    return chosen


def _rel_types(param: Param, findings: List[Finding]) -> Optional[List[str]]:
    """The lowercased relation types, or None when the link is not usable."""
    text = param.value
    if text.strip(" ") == "":
        findings.append(Finding("error", "empty-rel", param.where, "rel has no relation type"))
        return None
    if text != text.strip(" "):
        findings.append(Finding("warning", "rel-spacing", param.where,
                                "rel has a leading or trailing space"))
    out: List[str] = []
    ok = True
    for raw in text.split(" "):
        if raw == "":
            continue
        lowered = raw.translate(LOWER)
        if REG_REL.match(raw):
            pass
        elif REG_REL.match(lowered):
            findings.append(Finding("warning", "rel-case-normalised", param.where,
                                    "relation type %s lowercased to %s (RFC 8288 Appendix B.2 step 17, "
                                    "a non-normative algorithm)" % (show(raw), show(lowered))))
        elif SCHEME.match(raw) and uri_problem(raw) is None:
            if lowered != raw:
                findings.append(Finding("warning", "rel-case-normalised", param.where,
                                        "relation type %s lowercased to %s (RFC 8288 Appendix B.2 step 17, "
                                        "a non-normative algorithm)" % (show(raw), show(lowered))))
        else:
            findings.append(Finding("error", "relative-ext-rel", param.where,
                                    "relation type %s is neither a registered type nor an absolute URI"
                                    % show(raw)))
            ok = False
            continue
        if lowered in out:
            findings.append(Finding("warning", "duplicate-rel-type", param.where,
                                    "relation type %s appears twice in rel" % show(lowered)))
            continue
        out.append(lowered)
    return out if ok else None


def _title(chosen: Dict[str, Param], findings: List[Finding]) -> Tuple[Optional[str], str]:
    star = chosen.get("title*")
    if star is not None:
        if star.quoted:
            reason = "title* is a quoted-string; RFC 8187 values are tokens"
        else:
            text, reason = decode_ext(star.value)
            if text is not None:
                return text, "title*"
        findings.append(Finding("warning", "bad-title-star", star.where,
                                "title* is not used: %s" % reason))
    plain = chosen.get("title")
    if plain is not None:
        return plain.value, "title"
    return None, ""


def build_links(parsed: Parsed, base: str) -> Result:
    """Turn parsed link-values into links. A link-value with an error gives
    no link; a link whose anchor names another authority is not usable."""
    findings: List[Finding] = list(parsed.findings)
    links: List[Link] = []
    if not parsed.syntax_ok:
        return Result((), tuple(findings), False)
    base_authority = authority(base)
    for value in parsed.values:
        local: List[Finding] = []
        chosen = _firsts(value, local)
        problem = uri_problem(value.target)
        target = ""
        if problem is None and empty_authority(value.target):
            problem = "the authority after '//' is empty"
        if problem is None:
            target = resolve(base, value.target)
            if authority(target) is None:
                problem = "the port or host cannot be read"
        if problem is not None:
            local.append(Finding("error", "bad-target", value.where,
                                 "target %s: %s" % (show(value.target), problem)))
        rel = chosen.get("rel")
        types: Optional[List[str]] = None
        if rel is None:
            local.append(Finding("error", "missing-rel", value.where,
                                 "link has no rel parameter (RFC 8288 section 3.3)"))
        else:
            types = _rel_types(rel, local)
        context = base
        anchored = False
        usable = True
        anchor = chosen.get("anchor")
        if anchor is not None:
            anchored = True
            anchor_problem = uri_problem(anchor.value)
            if anchor_problem is None and empty_authority(anchor.value):
                anchor_problem = "the authority after '//' is empty"
            if anchor_problem is None:
                context = resolve(base, anchor.value)
                if authority(context) is None:
                    anchor_problem = "the port or host cannot be read"
            if anchor_problem is not None:
                local.append(Finding("error", "bad-anchor", anchor.where,
                                     "anchor %s: %s" % (show(anchor.value), anchor_problem)))
            else:
                local.append(Finding("warning", "anchor-present", anchor.where,
                                     "anchor sets the context to %s; anchored links are third-party "
                                     "assertions (RFC 8288 section 5)" % show(context)))
                if authority(context) != base_authority:
                    usable = False
                    local.append(Finding("error", "anchor-cross-authority", anchor.where,
                                         "anchor names another authority; this link is ignored"))
        title, source = _title(chosen, local)
        findings.extend(local)
        if any(f.severity == "error" for f in local if f.code != "anchor-cross-authority"):
            continue
        for rel_type in types or []:
            links.append(Link(rel_type, target, context, anchored, title, source, usable, value.where))
    return Result(tuple(links), tuple(findings), True)
