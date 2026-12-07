"""Command line: parse saved Link field lines, or walk a saved page list."""

import argparse
import json
import sys
from typing import Any, Callable, Dict, List, Optional, Sequence, TextIO

from .findings import Collector, Finding, escape, show
from .header import InputError, parse_lines, split_lines
from .links import Link, build_links, check_base
from .walk import load_pages, walk

Opener = Callable[[str], bytes]


class UsageError(Exception):
    """Bad command line (exit code 2)."""


class _Exit(Exception):
    def __init__(self, status: int) -> None:
        super().__init__(status)
        self.status = status


class _Parser(argparse.ArgumentParser):
    out: Optional[TextIO] = None

    def error(self, message: str) -> Any:  # type: ignore[override]
        raise UsageError(message)

    def exit(self, status: int = 0, message: Optional[str] = None) -> Any:  # type: ignore[override]
        raise _Exit(status)

    def print_help(self, file: Optional[TextIO] = None) -> None:
        (self.out or sys.stdout).write(self.format_help())


def read_file(path: str) -> bytes:
    with open(path, "rb") as handle:
        return handle.read(1048577)


def _parser(out: TextIO) -> _Parser:
    parser = _Parser(prog="link-header-check",
                     description="Check saved HTTP Link headers (RFC 8288) and a saved page list. "
                                 "Offline: nothing is fetched.")
    _Parser.out = out
    sub = parser.add_subparsers(dest="command", parser_class=_Parser)
    one = sub.add_parser("parse", help="parse saved Link field lines, one per line")
    one.add_argument("file", help="file with one Link field line per line")
    one.add_argument("--url", required=True, help="the URL of the response the lines came from")
    one.add_argument("--json", action="store_true", help="print JSON")
    many = sub.add_parser("walk", help="follow rel=next through a saved page list (JSON)")
    many.add_argument("pages", help="JSON list of {url, status, link} objects")
    many.add_argument("--max-pages", type=int, default=100, help="stop after this many pages (1 to 10000)")
    many.add_argument("--json", action="store_true", help="print JSON")
    return parser


def _finding_lines(collector: Collector) -> List[str]:
    return ["%s %s %s: %s" % (f.severity, f.where, f.code, f.message) for f in collector.findings()]


def _summary(totals: Dict[str, int]) -> str:
    return "summary: errors=%d warnings=%d info=%d" % (totals["error"], totals["warning"], totals["info"])


def _link_json(link: Link) -> Dict[str, Any]:
    return {"rel": link.rel, "target": link.target, "context": link.context, "anchored": link.anchored,
            "title": link.title, "title_source": link.title_source, "usable": link.usable,
            "where": link.where}


def _finding_json(finding: Finding) -> Dict[str, str]:
    return {"severity": finding.severity, "code": finding.code, "where": finding.where,
            "message": finding.message}


def _run_parse(args: argparse.Namespace, opener: Opener, out: TextIO) -> int:
    problem = check_base(args.url)
    if problem:
        raise UsageError("--url %s: %s" % (show(args.url), problem))
    try:
        data = opener(args.file)
    except OSError as error:
        raise InputError("cannot read %s: %s" % (show(args.file), error.strerror or "error")) from None
    result = build_links(parse_lines(split_lines(data)), args.url)
    collector = Collector()
    collector.extend(list(result.findings))
    totals = collector.totals()
    ignored = sum(1 for link in result.links if not link.usable)
    counts = {"usable": len(result.links) - ignored, "ignored": ignored}
    if args.json:
        doc = {"url": args.url, "syntax_ok": result.syntax_ok, "link_counts": counts,
               "links": [_link_json(link) for link in result.links],
               "findings": [_finding_json(f) for f in collector.findings()], "summary": totals}
        out.write(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    else:
        lines = ["url: %s" % show(args.url)]
        if not result.syntax_ok:
            lines.append("links: none (syntax error)")
        for number, link in enumerate(result.links, start=1):
            text = "link %d: rel=%s target=%s" % (number, show(link.rel), show(link.target))
            if link.anchored:
                text += " context=%s" % show(link.context)
            if link.title is not None:
                text += " title=%s (from %s)" % (show(link.title), link.title_source)
            if not link.usable:
                text += " [ignored: anchor names another authority]"
            lines.append(text)
        lines.extend(_finding_lines(collector))
        lines.append("links: usable=%d ignored=%d" % (counts["usable"], counts["ignored"]))
        lines.append(_summary(totals))
        out.write("\n".join(lines) + "\n")
    return 1 if totals["error"] else 0


def _run_walk(args: argparse.Namespace, opener: Opener, out: TextIO) -> int:
    if not 1 <= args.max_pages <= 10000:
        raise UsageError("--max-pages must be from 1 to 10000")
    try:
        data = opener(args.pages)
    except OSError as error:
        raise InputError("cannot read %s: %s" % (show(args.pages), error.strerror or "error")) from None
    result = walk(load_pages(data), args.max_pages)
    collector = Collector()
    collector.extend(list(result.findings))
    totals = collector.totals()
    if args.json:
        doc = {"visited": list(result.visited), "end": result.end,
               "findings": [_finding_json(f) for f in collector.findings()], "summary": totals}
        out.write(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    else:
        lines = ["walk: %d pages followed (nothing fetched)" % len(result.visited)]
        for number, url in enumerate(result.visited, start=1):
            lines.append("  step %d: %s" % (number, show(url)))
        lines.append("end: %s" % result.end)
        lines.extend(_finding_lines(collector))
        lines.append(_summary(totals))
        out.write("\n".join(lines) + "\n")
    return 1 if totals["error"] else 0


def main(argv: Optional[Sequence[str]] = None, stdout: Optional[TextIO] = None,
         stderr: Optional[TextIO] = None, opener: Opener = read_file) -> int:
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    parser = _parser(out)
    try:
        args = parser.parse_args(list(sys.argv[1:] if argv is None else argv))
        if args.command == "parse":
            return _run_parse(args, opener, out)
        if args.command == "walk":
            return _run_walk(args, opener, out)
        raise UsageError("choose a command: parse or walk")
    except _Exit as done:
        return done.status
    except UsageError as error:
        err.write("link-header-check: usage error: %s\n" % escape(str(error)))
        return 2
    except InputError as error:
        err.write("link-header-check: %s\n" % escape(str(error)))
        return 2


if __name__ == "__main__":
    sys.exit(main())
