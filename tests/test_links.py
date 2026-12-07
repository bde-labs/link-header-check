import unittest

from link_header_check.header import parse_line, parse_lines
from link_header_check.links import (authority, build_links, check_base, decode_ext, page_key,
                                     remove_dot_segments, resolve, uri_problem)

BASE = "http://example.com/TheBook/chapter3"
AT = "@"  # built here so no line looks like an email address


def run(text, base=BASE):
    return build_links(parse_line(text.encode("latin-1"), 1), base)


def pairs(result):
    return [(link.rel, link.target) for link in result.links]


def codes(result):
    return sorted((f.severity, f.code) for f in result.findings)


# RFC 3986 sections 5.4.1 and 5.4.2, base http://a/b/c/d;p?q (all 42 rows).
RFC3986_VECTORS = [
    ('g:h', 'g:h'),
    ('g', 'http://a/b/c/g'),
    ('./g', 'http://a/b/c/g'),
    ('g/', 'http://a/b/c/g/'),
    ('/g', 'http://a/g'),
    ('//g', 'http://g'),
    ('?y', 'http://a/b/c/d;p?y'),
    ('g?y', 'http://a/b/c/g?y'),
    ('#s', 'http://a/b/c/d;p?q#s'),
    ('g#s', 'http://a/b/c/g#s'),
    ('g?y#s', 'http://a/b/c/g?y#s'),
    (';x', 'http://a/b/c/;x'),
    ('g;x', 'http://a/b/c/g;x'),
    ('g;x?y#s', 'http://a/b/c/g;x?y#s'),
    ('', 'http://a/b/c/d;p?q'),
    ('.', 'http://a/b/c/'),
    ('./', 'http://a/b/c/'),
    ('..', 'http://a/b/'),
    ('../', 'http://a/b/'),
    ('../g', 'http://a/b/g'),
    ('../..', 'http://a/'),
    ('../../', 'http://a/'),
    ('../../g', 'http://a/g'),
    ('../../../g', 'http://a/g'),
    ('../../../../g', 'http://a/g'),
    ('/./g', 'http://a/g'),
    ('/../g', 'http://a/g'),
    ('g.', 'http://a/b/c/g.'),
    ('.g', 'http://a/b/c/.g'),
    ('g..', 'http://a/b/c/g..'),
    ('..g', 'http://a/b/c/..g'),
    ('./../g', 'http://a/b/g'),
    ('./g/.', 'http://a/b/c/g/'),
    ('g/./h', 'http://a/b/c/g/h'),
    ('g/../h', 'http://a/b/c/h'),
    ('g;x=1/./y', 'http://a/b/c/g;x=1/y'),
    ('g;x=1/../y', 'http://a/b/c/y'),
    ('g?y/./x', 'http://a/b/c/g?y/./x'),
    ('g?y/../x', 'http://a/b/c/g?y/../x'),
    ('g#s/./x', 'http://a/b/c/g#s/./x'),
    ('g#s/../x', 'http://a/b/c/g#s/../x'),
    ('http:g', 'http:g'),
]

# requests 2.32.5 requests.utils.parse_header_links, measured 2026-12-06 on
# Python 3.12.3. Recorded constants: no test imports requests.
MEASURED_REQUESTS_2_32_5 = [
    ('<https://example.org/p2>; rel="next", <https://example.org/p9>; rel="last"',
     [{"url": "https://example.org/p2", "rel": "next"}, {"url": "https://example.org/p9", "rel": "last"}]),
    ('<https://example.org/p2>; title="a, <b>"; rel="next"',
     [{"url": "https://example.org/p2", "title": "a"}, {"url": "b", "rel": "next"}]),
    ('<https://example.org/p2>; rel="next"; rel="prev"',
     [{"url": "https://example.org/p2", "rel": "prev"}]),
    ('<https://example.org/p2>; REL=NEXT',
     [{"url": "https://example.org/p2", "REL": "NEXT"}]),
    ('<http://example.org/>; rel="start http://example.net/relation/other"',
     [{"url": "http://example.org/", "rel": "start http://example.net/relation/other"}]),
    ("</TheBook/chapter4>; rel=\"next\"; title*=UTF-8'de'n%c3%a4chstes%20Kapitel",
     [{"url": "/TheBook/chapter4", "rel": "next", "title*": "UTF-8'de'n%c3%a4chstes%20Kapitel"}]),
    ('<https://example.org/p2>; rel=next; title="x;y"',
     [{"url": "https://example.org/p2", "rel": "next", "title": "x"}]),
    ('<https://example.org/p2>;rel="next";anchor="https://example.net/"',
     [{"url": "https://example.org/p2", "rel": "next", "anchor": "https://example.net/"}]),
    ('<https://example.org/p2>; rel="next",, <https://example.org/p3>; rel="next"',
     [{"url": "https://example.org/p2", "rel": "next\","}, {"url": "https://example.org/p3", "rel": "next"}]),
]

# What this tool reads from the same nine headers: (rel, target, usable).
EXPECTED_HERE = [
    [("next", "https://example.org/p2", True), ("last", "https://example.org/p9", True)],
    [("next", "https://example.org/p2", True)],
    [("next", "https://example.org/p2", True)],
    [("next", "https://example.org/p2", True)],
    [("start", "http://example.org/", True), ("http://example.net/relation/other", "http://example.org/", True)],
    [("next", "http://example.com/TheBook/chapter4", True)],
    [("next", "https://example.org/p2", True)],
    [("next", "https://example.org/p2", False)],
    [("next", "https://example.org/p2", True), ("next", "https://example.org/p3", True)],
]


class Rfc8288ExampleTests(unittest.TestCase):
    def test_section_3_5_examples(self):
        result = run('<http://example.com/TheBook/chapter2>; rel="previous"; title="previous chapter"')
        self.assertEqual(pairs(result), [("previous", "http://example.com/TheBook/chapter2")])
        self.assertEqual((result.links[0].title, result.links[0].title_source), ("previous chapter", "title"))
        self.assertEqual(codes(result), [])
        result = run('</>; rel="http://example.net/foo"')
        self.assertEqual(pairs(result), [("http://example.net/foo", "http://example.com/")])
        self.assertEqual(codes(result), [])
        result = run('</terms>; rel="copyright"; anchor="#foo"')
        self.assertEqual(pairs(result), [("copyright", "http://example.com/terms")])
        self.assertEqual(result.links[0].context, BASE + "#foo")
        self.assertTrue(result.links[0].usable)
        self.assertEqual(codes(result), [("warning", "anchor-present")])
        result = run("</TheBook/chapter2>; rel=\"previous\"; title*=UTF-8'de'letztes%20Kapitel, "
                     "</TheBook/chapter4>; rel=\"next\"; title*=UTF-8'de'n%c3%a4chstes%20Kapitel")
        self.assertEqual(pairs(result), [("previous", "http://example.com/TheBook/chapter2"),
                                         ("next", "http://example.com/TheBook/chapter4")])
        self.assertEqual([(link.title, link.title_source) for link in result.links],
                         [("letztes Kapitel", "title*"), ("n\xe4chstes Kapitel", "title*")])
        self.assertEqual(codes(result), [])
        result = run('<http://example.org/>; rel="start http://example.net/relation/other"')
        self.assertEqual(pairs(result), [("start", "http://example.org/"),
                                         ("http://example.net/relation/other", "http://example.org/")])
        one = run('<https://example.org/>; rel="start", <https://example.org/index>; rel="index"')
        two = build_links(parse_lines([(1, b'<https://example.org/>; rel="start"'),
                                       (2, b'<https://example.org/index>; rel="index"')]), BASE)
        self.assertEqual(pairs(one), pairs(two))
        self.assertEqual(pairs(one), [("start", "https://example.org/"), ("index", "https://example.org/index")])


class ParamRuleTests(unittest.TestCase):
    def test_first_wins(self):
        result = run('<a>; rel="next"; rel="prev"; title="one"; title="two"; type="a/b"; type="c/d"; '
                     'media="x"; media="y"; title*=UTF-8\'\'p; title*=UTF-8\'\'q; anchor="#a"; anchor="#b"')
        self.assertEqual(pairs(result), [("next", "http://example.com/TheBook/a")])
        self.assertEqual((result.links[0].title, result.links[0].title_source), ("p", "title*"))
        self.assertEqual(result.links[0].context, BASE + "#a")
        dups = [f.message.split(" ")[0] for f in result.findings if f.code == "duplicate-param-ignored"]
        self.assertEqual(dups, ["rel", "title", "type", "media", "title*", "anchor"])
        self.assertTrue(all(f.severity == "warning" for f in result.findings))
        result = run('<a>; rel=next; hreflang=de; hreflang=fr; x=1; x=2')
        self.assertEqual(codes(result), [])

    def test_names_are_case_insensitive(self):
        result = run('<a>; REL="next"; Rel="prev"; TITLE="t"')
        self.assertEqual(pairs(result), [("next", "http://example.com/TheBook/a")])
        self.assertEqual(result.links[0].title, "t")
        self.assertEqual(codes(result), [("warning", "duplicate-param-ignored")])

    def test_relation_types(self):
        self.assertEqual(pairs(run('<a>; rel="a1.b-c"')), [("a1.b-c", "http://example.com/TheBook/a")])
        result = run('<a>; rel=NEXT')
        self.assertEqual(pairs(result), [("next", "http://example.com/TheBook/a")])
        self.assertEqual(codes(result), [("warning", "rel-case-normalised")])
        self.assertIn("non-normative", result.findings[0].message)
        result = run('<a>; rel="HTTP://Example.net/R"')
        self.assertEqual(pairs(result), [("http://example.net/r", "http://example.com/TheBook/a")])
        self.assertEqual(codes(result), [("warning", "rel-case-normalised")])
        for bad in ("Next/Page", "1st", "/relative", "-x", "\xe9t\xe9", "next\tprev", "ex%zz:a", "next prev/x"):
            result = run('<a>; rel="%s"' % bad)
            self.assertEqual(result.links, (), bad)
            self.assertIn(("error", "relative-ext-rel"), codes(result), bad)
        result = run('<a>; rel="next Next  prev "')
        self.assertEqual([link.rel for link in result.links], ["next", "prev"])
        self.assertEqual(codes(result), [("warning", "duplicate-rel-type"), ("warning", "rel-case-normalised"),
                                         ("warning", "rel-spacing")])
        for empty in ('rel=""', 'rel="  "', "rel"):
            result = run("<a>; " + empty)
            self.assertEqual((result.links, codes(result)), ((), [("error", "empty-rel")]), empty)
        result = run('<a>; title="no rel"')
        self.assertEqual((result.links, codes(result)), ((), [("error", "missing-rel")]))
        result = run('<a>; rel=next; rev=prev')
        self.assertEqual(pairs(result), [("next", "http://example.com/TheBook/a")])
        self.assertEqual(codes(result), [("warning", "deprecated-rev")])

    def test_title_star(self):
        self.assertEqual(decode_ext("UTF-8'de'n%c3%a4chstes%20Kapitel"), ("n\xe4chstes Kapitel", ""))
        self.assertEqual(decode_ext("utf-8''%e2%82%ac%20rates"), ("\u20ac rates", ""))
        self.assertEqual(decode_ext("UTF-8'en-US'a"), ("a", ""))
        self.assertEqual(decode_ext("UTF-8''"), ("", ""))
        for bad, reason in [("UTF-8''%c3", "valid UTF-8"), ("UTF-8''%ed%a0%80", "valid UTF-8"),
                            ("UTF-8''%zz", "percent"), ("UTF-8''%4", "percent"), ("UTF-8''a*b", "attr-char"),
                            ("ISO-8859-1''%a3", "charset"), ("UTF-8'a'b'c", "charset'language'value"),
                            ("UTF-8'e_n'a", "language"), ("x", "charset'language'value")]:
            text, why = decode_ext(bad)
            self.assertIsNone(text, bad)
            self.assertIn(reason, why, bad)
        result = run("<a>; rel=next; title=\"plain\"; title*=UTF-8''%c3")
        self.assertEqual((result.links[0].title, result.links[0].title_source), ("plain", "title"))
        self.assertEqual(codes(result), [("warning", "bad-title-star")])
        result = run("<a>; rel=next; title*=\"UTF-8''x\"")
        self.assertEqual((result.links[0].title, result.links[0].title_source), (None, ""))
        self.assertIn("quoted-string", result.findings[0].message)
        result = run("<a>; rel=next; title*=UTF-8''star; title=plain")
        self.assertEqual((result.links[0].title, result.links[0].title_source), ("star", "title*"))


class TargetTests(unittest.TestCase):
    def test_rfc3986_vectors(self):
        self.assertEqual(len(RFC3986_VECTORS), 42)
        for reference, expected in RFC3986_VECTORS:
            got = resolve("http://a/b/c/d;p?q", reference)
            if reference == "http:g":
                self.assertIn(got, ("http:g", "http://a/b/c/g"))
            else:
                self.assertEqual(got, expected, reference)

    def test_targets_resolve_against_url(self):
        result = run('</items?page=2>; rel=next, <?page=3>; rel=last, <#top>; rel=self, <>; rel=x, <?>; rel=y',
                     "https://example.org/v1/items?page=1")
        self.assertEqual(pairs(result), [("next", "https://example.org/items?page=2"),
                                         ("last", "https://example.org/v1/items?page=3"),
                                         ("self", "https://example.org/v1/items?page=1#top"),
                                         ("x", "https://example.org/v1/items?page=1"),
                                         ("y", "https://example.org/v1/items?")])

    def test_empty_query_replaces_base_query(self):
        base = "https://example.org/v1/items?page=1"
        self.assertEqual(resolve(base, "?"), "https://example.org/v1/items?")
        self.assertEqual(resolve(base, "?#top"), "https://example.org/v1/items?#top")
        self.assertEqual(resolve(base, "g?"), "https://example.org/v1/g?")
        self.assertEqual(resolve(base, "/items?"), "https://example.org/items?")
        self.assertEqual(resolve(base, "https://example.org/v1/items?"),
                         "https://example.org/v1/items?")
        self.assertEqual(resolve(base, "?page=3"), "https://example.org/v1/items?page=3")
        self.assertEqual(resolve("http://a/b/c/d;p?q", "?y"), "http://a/b/c/d;p?y")

    def test_empty_query_reference(self):
        self.assertEqual(resolve("http://a/b/c/d;p?q#f", "?"), "http://a/b/c/d;p?")
        self.assertEqual(resolve("http://a/b/c/d;p?q", "?#s"), "http://a/b/c/d;p?#s")
        self.assertEqual(resolve("http://a/b/c/d;p", "?y=1"), "http://a/b/c/d;p?y=1")

    def test_bad_targets(self):
        for target in ("a b", "a<b", 'a"b', "a\\b", "//", "///x", "https:///x", "//?q", "%zz", "a%2", "a#b#c", "http://[::1]/",
                       "http://h:99999/", "http://h:8a/", "http://h:+80/", "http://h:1:2/", "http://h:123456/",
                       "1http://example.org/", "+http://example.org/", "..http://example.org/"):
            result = run("<%s>; rel=next" % target)
            self.assertEqual(result.links, (), target)
            self.assertEqual(codes(result), [("error", "bad-target")], target)
        self.assertEqual(pairs(run("<http://h:/x>; rel=next")), [("next", "http://h:/x")])

    def test_anchors(self):
        result = run('<b>; rel=next; anchor="/other"', "https://example.org/a")
        self.assertEqual(result.links[0].context, "https://example.org/other")
        self.assertTrue(result.links[0].usable)
        self.assertEqual(codes(result), [("warning", "anchor-present")])
        for anchor in ("https://example.net/", "http://example.org/a", "https://example.org:8443/",
                       "//evil.example/"):
            result = run('<b>; rel=next; anchor="%s"' % anchor, "https://example.org/a")
            self.assertEqual(len(result.links), 1, anchor)
            self.assertFalse(result.links[0].usable, anchor)
            self.assertEqual(codes(result), [("error", "anchor-cross-authority"), ("warning", "anchor-present")])
        result = run('<b>; rel=next; anchor="HTTPS://EXAMPLE.ORG:443/x"', "https://example.org/a")
        self.assertTrue(result.links[0].usable)
        for anchor in ("a b", "//", "https:///x"):
            result = run('<b>; rel=next; anchor="%s"' % anchor)
            self.assertEqual((result.links, codes(result)), ((), [("error", "bad-anchor")]), anchor)

    def test_helpers(self):
        self.assertIsNone(uri_problem("https://example.org/a?b=c&d=%41#f"))
        self.assertEqual(authority("HTTPS://User" + AT + "Example.ORG/x"), ("https", "example.org", 443))
        self.assertEqual(authority("http://example.org:8080"), ("http", "example.org", 8080))
        self.assertEqual(authority("mailto:info"), ("mailto", "", None))
        self.assertIsNone(authority("http://h:65536/"))
        keys = [
            ("https://e.org/a?b#c", "https://e.org/a?b"),
            ("HTTPS://E.ORG:443/a/./b/../c?p=%7e%2f", "https://e.org/a/c?p=~%2F"),
            ("https://e.org", "https://e.org/"),
            ("https://e.org:/x", "https://e.org/x"),
            ("http://e.org:8080/x?", "http://e.org:8080/x?"),
            ("https://U%7e" + AT + "e.org/%41", "https://U~" + AT + "e.org/A"),
            ("https://e.org/x/%2E%2E/a", "https://e.org/a"),
            ("https://e.org/%2e/x", "https://e.org/x"),
        ]
        for url, key in keys:
            self.assertEqual(page_key(url), key, url)
        self.assertEqual(remove_dot_segments("/a/b/c/./../../g"), "/a/g")
        self.assertEqual(remove_dot_segments("mid/content=5/../6"), "mid/6")
        self.assertIsNone(check_base("https://example.org/items?page=1"))
        for bad in ("/relative", "ftp://example.org/", "http:no-host", "https://", "http://h:x/", "http://a b/"):
            self.assertIsNotNone(check_base(bad), bad)

    def test_syntax_error_gives_no_links(self):
        result = build_links(parse_lines([(1, b"<a>; rel=next"), (2, b"<b")]), BASE)
        self.assertEqual(result.links, ())
        self.assertFalse(result.syntax_ok)
        self.assertEqual(codes(result), [("error", "unterminated-target")])


class MeasuredReaderTests(unittest.TestCase):
    def test_nine_measured_headers(self):
        self.assertEqual(len(MEASURED_REQUESTS_2_32_5), 9)
        for (header, _measured), expected in zip(MEASURED_REQUESTS_2_32_5, EXPECTED_HERE):
            result = run(header)
            self.assertTrue(result.syntax_ok, header)
            got = [(link.rel, link.target, link.usable) for link in result.links]
            self.assertEqual(got, expected, header)
        self.assertEqual(MEASURED_REQUESTS_2_32_5[1][1][1], {"url": "b", "rel": "next"})
        self.assertEqual(len(EXPECTED_HERE[1]), 1)


if __name__ == "__main__":
    unittest.main()
