# link-header-check

Check saved HTTP `Link` headers against RFC 8288, and walk a saved list of API pages along `rel="next"`, so a link that loops, leaves the host or drops from HTTPS to HTTP shows up before an agent follows it.

[![Checks](https://github.com/bde-labs/link-header-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/link-header-check/actions/workflows/checks.yml)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

Many APIs say "the next page is here" with a header like `Link: <https://api.example.org/items?page=2>; rel="next"`.
The header is untrusted input: RFC 8288 section 5 says its content is "not secure, private, or integrity-guaranteed".
`link-header-check` parses the field by the RFC 8288 section 3 grammar, applies the first-wins rules, resolves every target and anchor with RFC 3986, and follows `next` through pages you saved earlier.
It only reports. It never opens a network connection and imports no HTTP library.

## Quickstart (30 seconds)

```sh
uvx --from git+https://github.com/bde-labs/link-header-check link-header-check walk samples/pages-loop.json
pipx install git+https://github.com/bde-labs/link-header-check
python3 -B -m link_header_check parse samples/rfc-examples.txt --url http://example.com/TheBook/chapter3
```

The `samples/` paths work from a clone of this repository; the installed package does not ship them.

Inputs:

- `parse FILE --url URL`: `FILE` holds saved `Link` field lines, one per line (a `Link:` prefix is optional). Several lines count as one comma-joined field, as in RFC 9110 section 5.3. `--url` is the URL of the response the lines came from; relative targets resolve against it.
- `walk PAGES.json [--max-pages N]`: a JSON list of `{"url": ..., "status": ..., "link": [field lines]}` objects. The walk starts at the first page and follows `next` through the list. A target that is not in the list is reported, never fetched.

Both commands take `--json`. Exit codes: `0` no error-level finding, `1` at least one error-level finding, `2` usage error or unreadable input.

## Examples

The six RFC 8288 section 3.5 examples, one per line. The only finding is the warning for the `anchor` example:

```console
$ python3 -B -m link_header_check parse samples/rfc-examples.txt --url http://example.com/TheBook/chapter3
url: "http://example.com/TheBook/chapter3"
link 1: rel="previous" target="http://example.com/TheBook/chapter2" title="previous chapter" (from title)
link 2: rel="http://example.net/foo" target="http://example.com/"
link 3: rel="copyright" target="http://example.com/terms" context="http://example.com/TheBook/chapter3#foo"
link 4: rel="previous" target="http://example.com/TheBook/chapter2" title="letztes Kapitel" (from title*)
link 5: rel="next" target="http://example.com/TheBook/chapter4" title="n\xe4chstes Kapitel" (from title*)
link 6: rel="start" target="http://example.org/"
link 7: rel="http://example.net/relation/other" target="http://example.org/"
link 8: rel="start" target="https://example.org/"
link 9: rel="index" target="https://example.org/index"
warning line 3 col 34 anchor-present: anchor sets the context to "http://example.com/TheBook/chapter3#foo"; anchored links are third-party assertions (RFC 8288 section 5)
links: usable=9 ignored=0
summary: errors=0 warnings=1 info=0
```

A quoted title may hold a comma and `<`. This file still has exactly one `next` link:

```console
$ python3 -B -m link_header_check parse samples/title-comma.txt --url https://example.org/items?page=1
url: "https://example.org/items?page=1"
link 1: rel="next" target="https://example.org/items?page=2" title="a, <b>" (from title)
link 2: rel="last" target="https://example.org/items?page=9"
links: usable=2 ignored=0
summary: errors=0 warnings=0 info=0
```

`samples/bad-links.txt` has two `rel` parameters, a link with no `rel`, a relative relation type, and an anchor on another host:

```console
$ python3 -B -m link_header_check parse samples/bad-links.txt --url https://example.org/items?page=1
url: "https://example.org/items?page=1"
link 1: rel="next" target="https://example.org/items?page=2"
link 2: rel="next" target="https://example.org/items?page=5" context="https://example.net/other" [ignored: anchor names another authority]
error line 2 col 1 missing-rel: link has no rel parameter (RFC 8288 section 3.3)
error line 3 col 37 relative-ext-rel: relation type "Next/Page" is neither a registered type nor an absolute URI
error line 4 col 49 anchor-cross-authority: anchor names another authority; this link is ignored
warning line 1 col 47 duplicate-param-ignored: rel appears again; the first one is used (RFC 8288)
warning line 1 col 37 rel-case-normalised: relation type "NEXT" lowercased to "next" (RFC 8288 Appendix B.2 step 17, a non-normative algorithm)
warning line 4 col 49 anchor-present: anchor sets the context to "https://example.net/other"; anchored links are third-party assertions (RFC 8288 section 5)
links: usable=1 ignored=1
summary: errors=3 warnings=3 info=0
```

A clean walk, then a walk whose last page points back to the first one (the fragment does not hide it):

```console
$ python3 -B -m link_header_check walk samples/pages-ok.json
walk: 3 pages followed (nothing fetched)
  step 1: "https://example.org/items?page=1"
  step 2: "https://example.org/items?page=2"
  step 3: "https://example.org/items?page=3"
end: page 3 has no next link
summary: errors=0 warnings=0 info=0
```

```console
$ python3 -B -m link_header_check walk samples/pages-loop.json
walk: 3 pages followed (nothing fetched)
  step 1: "https://example.org/items?page=1"
  step 2: "https://example.org/items?page=2"
  step 3: "https://example.org/items?page=3"
end: cycle at page 3
error page 3 cycle: next link goes back to page 1 (walk step 1)
summary: errors=1 warnings=0 info=0
```

A `next` link that drops from HTTPS to HTTP and changes host is not followed:

```console
$ python3 -B -m link_header_check walk samples/pages-downgrade.json
walk: 2 pages followed (nothing fetched)
  step 1: "https://example.org/items?page=1"
  step 2: "https://example.org/items?page=2"
end: page 2 next link was not followed
error page 2 https-to-http: next link "http://example.com/items?page=3" drops from https to http
error page 2 cross-authority-next: next link "http://example.com/items?page=3" leaves the first page's scheme, host and port
summary: errors=2 warnings=0 info=0
```

## What it checks

Parsing (RFC 8288 section 3):

- Allowed bytes are HTAB and 0x20 to 0x7E; bytes 0x80 to 0xFF only inside a quoted-string. Any other byte (CR, LF, NUL, DEL, or 0x80 to 0xFF outside a quoted-string) is `bad-header-byte` and stops the line.
- `link-value = "<" URI-Reference ">" *( OWS ";" OWS link-param )`, `link-param = token BWS [ "=" BWS ( token / quoted-string ) ]`. `x=y` equals `x="y"`. Commas, semicolons, `<` and `>` inside a quoted-string never split a link.
- Syntax errors (`unterminated-target`, `unterminated-quote`, `bad-param-name`, `bad-param-value`, `syntax-error`) stop the line, and then no link from the input is used. An empty list element is `empty-element` (warning).

Link rules:

- `rel`, `anchor`, `media`, `title`, `title*` and `type`: the first one wins; later copies are `duplicate-param-ignored` (warning). Parameter names are case-insensitive.
- `rel` must be present (`missing-rel`) and not empty (`empty-rel`). Each relation type is a registered-style name (`LOALPHA *( LOALPHA / DIGIT / "." / "-" )`, Verified erratum 5319) or an absolute URI; anything else is `relative-ext-rel`. Types are lowercased as in RFC 8288 Appendix B.2 step 17 (`rel-case-normalised`, warning); that appendix is non-normative. `rev` is `deprecated-rev`.
- `title*` is decoded as a strict RFC 8187 UTF-8 `ext-value` and wins over `title`. If it does not decode, `bad-title-star` (warning) and `title` is used.
- Targets and anchors resolve against `--url` by RFC 3986 section 5.2 (`urllib.parse.urljoin`; the tests pin all 42 RFC 3986 section 5.4 examples). A base URL in a page body is never used. A target or anchor with a character outside RFC 3986, a bad `%` escape, two `#`, a bad port, a `:` that does not end a scheme, or an empty authority (`//`, `///x`, `https:///x`) is `bad-target` or `bad-anchor`.
- Any `anchor` is `anchor-present` (warning: anchored links are third-party assertions). An anchor on another scheme, host or port is `anchor-cross-authority` (error) and the link is marked ignored. The `links: usable=N ignored=N` line counts both kinds.

Walk:

- `cycle`, `self-next`, `ambiguous-next` (two different `next` targets on one page), `cross-authority-next` (scheme, host or port differs from the first page), `https-to-http`, and `too-long` (more than `--max-pages`, default 100) are errors and stop the walk.
- `missing-page` (the target is not saved) and `non-success-page` (status not 2xx) are warnings and stop the walk.
- Pages are compared after RFC 3986 section 6 normalisation: no fragment, lowercase scheme and host, no default port, no dot segments, normal percent escapes.

## How other readers differ

The tests keep nine made-up headers with the result of `requests` 2.32.5 `requests.utils.parse_header_links`, measured on Python 3.12.3. They are recorded constants; nothing here imports `requests`. This is not a bug report: that function is a simple splitter, so a caller must apply the RFC rules itself.

| Header | `requests` 2.32.5 | `link-header-check` |
|---|---|---|
| `<https://example.org/p2>; title="a, <b>"; rel="next"` | two links; a `next` link to `b` | one `next` link to `p2` |
| `<https://example.org/p2>; rel="next"; rel="prev"` | `rel` is `prev` | `rel` is `next` (first wins) |
| `<https://example.org/p2>; REL=NEXT` | key `REL`, value `NEXT` | `next`, with a warning |
| `<http://example.org/>; rel="start http://example.net/relation/other"` | one string | two links |
| `<https://example.org/p2>; rel=next; title="x;y"` | title `x` | title `x;y` |
| `<https://example.org/p2>; rel="next",, <https://example.org/p3>; rel="next"` | first `rel` is `next",` | two `next` links, an `empty-element` warning |

## Scope and non-goals

- Offline only. No request is made, a `missing-page` target is never fetched, and no page body is read.
- `urljoin` follows RFC 3986 on all 42 section 5.4 examples. An empty query (`<?>`, `<?#fragment>`, `g?`, or `/items?`) replaces the base query and the result keeps the `?` (RFC 3986 section 5.2.2). On Python 3.12, `urljoin` keeps the base query for `<?>` and omits the `?` for `g?`. The tool restores the empty query, so the page key is not the response URL and the walk does not report `self-next`. Empty authorities (`//`, `///x`, `https:///x`) are `bad-target` or `bad-anchor` because `urljoin` keeps the base host.
- It does not check HTML `<link>` elements, `hreflang` or `media` values, `Link-Template`, the IANA relation registry, or IPv6 literal hosts (`[` and `]` are refused).
- No finding does not mean a header is safe to follow. The tool checks the rules above and nothing else.

## Contributing

Report bugs at https://github.com/bde-labs/link-header-check/issues. Ask questions and share ideas at https://github.com/bde-labs/link-header-check/discussions.

Issues, made-up fixtures and pull requests are welcome. A good fixture is a saved `Link` line or page list that another reader gets wrong, with the RFC section that settles it. Use `example.org`, `example.com` or `example.net` hosts only. Run `bash check` before you send a change; it needs only Python 3.9 or newer.
