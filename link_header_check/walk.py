"""Follow rel="next" through a saved page list. Nothing is fetched."""

import json
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

from .findings import Finding, show
from .header import MAX_LINE_BYTES, InputError, parse_lines
from .links import Link, authority, build_links, check_base, page_key

MAX_FILE_BYTES = 1048576
MAX_PAGES = 1000
MAX_LINKS_PER_PAGE = 100
MAX_DEPTH = 3
KEYS = ("link", "status", "url")


class Page(NamedTuple):
    url: str
    status: int
    link: Tuple[str, ...]


class Walk(NamedTuple):
    visited: Tuple[str, ...]   # page URLs in walk order
    end: str                   # why the walk stopped
    findings: Tuple[Finding, ...]


def _depth_ok(text: str) -> bool:
    """Linear scan: brackets outside strings nest at most MAX_DEPTH deep."""
    depth = 0
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                return False
        elif char in "]}":
            depth -= 1
    return True


def _no_float(token: str) -> Any:
    raise InputError("numbers must be whole numbers")


def _no_constant(token: str) -> Any:
    raise InputError("NaN and Infinity are not allowed")


def _small_int(token: str) -> int:
    if len(token.lstrip("-")) > 3:
        raise InputError("a number has more than 3 digits")
    return int(token)


def _pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise InputError("a key appears twice in one object")
        out[key] = value
    return out


def load_pages(data: bytes) -> List[Page]:
    """Read and check the saved page list, or raise InputError."""
    if len(data) > MAX_FILE_BYTES:
        raise InputError("page list is longer than %d bytes" % MAX_FILE_BYTES)
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise InputError("page list is not UTF-8") from None
    if not _depth_ok(text):
        raise InputError("page list nests deeper than %d levels" % MAX_DEPTH)
    try:
        raw = json.loads(text, parse_float=_no_float, parse_int=_small_int,
                         parse_constant=_no_constant, object_pairs_hook=_pairs)
    except (ValueError, RecursionError):
        raise InputError("page list is not valid JSON") from None
    if not isinstance(raw, list) or not raw:
        raise InputError("page list must be a non-empty JSON array")
    if len(raw) > MAX_PAGES:
        raise InputError("page list has more than %d pages" % MAX_PAGES)
    pages: List[Page] = []
    seen: Dict[str, int] = {}
    for number, item in enumerate(raw, start=1):
        label = "page %d" % number
        if not isinstance(item, dict) or tuple(sorted(item)) != KEYS:
            raise InputError("%s must be an object with exactly url, status and link" % label)
        url, status, link = item["url"], item["status"], item["link"]
        if not isinstance(url, str):
            raise InputError("%s: url must be a string" % label)
        problem = check_base(url)
        if problem:
            raise InputError("%s: url %s: %s" % (label, show(url), problem))
        if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
            raise InputError("%s: status must be a whole number from 100 to 599" % label)
        if not isinstance(link, list) or len(link) > MAX_LINKS_PER_PAGE:
            raise InputError("%s: link must be a list of at most %d strings" % (label, MAX_LINKS_PER_PAGE))
        for line in link:
            if not isinstance(line, str) or len(line) > MAX_LINE_BYTES:
                raise InputError("%s: each link entry must be a string of at most %d characters"
                                 % (label, MAX_LINE_BYTES))
            if any(ord(char) > 0xFF for char in line):
                raise InputError("%s: a link entry has a character above U+00FF" % label)
        key = page_key(url)
        if key in seen:
            raise InputError("%s has the same url as page %d" % (label, seen[key]))
        seen[key] = number
        pages.append(Page(url, status, tuple(link)))
    return pages


def page_links(page: Page, number: int) -> Tuple[List[Link], List[Finding], bool]:
    lines = [(index, line.encode("latin-1")) for index, line in enumerate(page.link, start=1)
             if line.strip(" \t") != ""]
    result = build_links(parse_lines(lines, "page %d " % number), page.url)
    return list(result.links), list(result.findings), result.syntax_ok


def walk(pages: List[Page], max_pages: int = 100) -> Walk:
    """Follow the next relation from the first page through the saved list."""
    index = {page_key(page.url): number for number, page in enumerate(pages)}
    origin = authority(pages[0].url)
    findings: List[Finding] = []
    current = 0
    visited: List[str] = [pages[0].url]
    seen: Dict[str, int] = {page_key(pages[0].url): 1}
    while True:
        page = pages[current]
        number = current + 1
        where = "page %d" % number
        links, found, syntax_ok = page_links(page, number)
        findings.extend(found)
        if not syntax_ok:
            return Walk(tuple(visited), "the Link field of %s has a syntax error" % where, tuple(findings))
        if not 200 <= page.status <= 299:
            findings.append(Finding("warning", "non-success-page", where,
                                    "status %d is not 2xx; its links are not followed" % page.status))
            return Walk(tuple(visited), "%s is not a 2xx response" % where, tuple(findings))
        here = page_key(page.url)
        targets: Dict[str, str] = {}
        for link in links:
            if link.rel != "next" or not link.usable or page_key(link.context) != here:
                continue
            targets.setdefault(page_key(link.target), link.target)
        if not targets:
            return Walk(tuple(visited), "%s has no next link" % where, tuple(findings))
        if len(targets) > 1:
            shown = [show(t) for t in list(targets.values())[:3]]
            more = " and %d more" % (len(targets) - 3) if len(targets) > 3 else ""
            findings.append(Finding("error", "ambiguous-next", where, "%d different next targets: %s%s"
                                    % (len(targets), ", ".join(shown), more)))
            return Walk(tuple(visited), "%s has more than one next target" % where, tuple(findings))
        target = list(targets.values())[0]
        if page_key(target) == page_key(page.url):
            findings.append(Finding("error", "self-next", where, "next link points to this page"))
            return Walk(tuple(visited), "%s points to itself" % where, tuple(findings))
        stop = False
        found_authority = authority(target)
        if page.url[:6].lower() == "https:" and target[:5].lower() == "http:":
            findings.append(Finding("error", "https-to-http", where,
                                    "next link %s drops from https to http" % show(target)))
            stop = True
        if found_authority != origin:
            findings.append(Finding("error", "cross-authority-next", where,
                                    "next link %s leaves the first page's scheme, host and port" % show(target)))
            stop = True
        if stop:
            return Walk(tuple(visited), "%s next link was not followed" % where, tuple(findings))
        key = page_key(target)
        if key in seen:
            findings.append(Finding("error", "cycle", where,
                                    "next link goes back to page %d (walk step %d)"
                                    % (index[key] + 1, seen[key])))
            return Walk(tuple(visited), "cycle at %s" % where, tuple(findings))
        if len(visited) >= max_pages:
            findings.append(Finding("error", "too-long", where,
                                    "more than %d pages; the walk stops" % max_pages))
            return Walk(tuple(visited), "stopped after %d pages" % max_pages, tuple(findings))
        if key not in index:
            findings.append(Finding("warning", "missing-page", where,
                                    "next target %s is not in the saved list (not fetched)" % show(target)))
            return Walk(tuple(visited), "next target of %s is not saved" % where, tuple(findings))
        current = index[key]
        visited.append(pages[current].url)
        seen[key] = len(visited)
