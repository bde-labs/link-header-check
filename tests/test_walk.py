import json
import unittest

from link_header_check.header import InputError
from link_header_check.walk import MAX_PAGES, load_pages, walk

ORIGIN = "https://example.org/items?page="


def page(number, *links, status=200, url=None):
    return {"url": url or ORIGIN + str(number), "status": status, "link": list(links)}


def nxt(target):
    return '<%s>; rel="next"' % target


def run(pages, max_pages=100):
    return walk(load_pages(json.dumps(pages).encode("utf-8")), max_pages)


def codes(result):
    return [(f.severity, f.code, f.where) for f in result.findings]


class WalkTests(unittest.TestCase):
    def test_clean_walk(self):
        result = run([page(1, nxt(ORIGIN + "2")), page(2, nxt("/items?page=3")), page(3, '</items?page=1>; rel=first')])
        self.assertEqual(result.visited, (ORIGIN + "1", ORIGIN + "2", ORIGIN + "3"))
        self.assertEqual(result.end, "page 3 has no next link")
        self.assertEqual(codes(result), [])

    def test_list_order_does_not_matter(self):
        result = run([page(1, nxt(ORIGIN + "3")), page(2), page(3, nxt(ORIGIN + "2"))])
        self.assertEqual(result.visited, (ORIGIN + "1", ORIGIN + "3", ORIGIN + "2"))
        self.assertEqual(codes(result), [])

    def test_cycle_uses_normalised_urls(self):
        for back in (ORIGIN + "1#top", "https://EXAMPLE.org:443/./x/../items?page=%31", "/items?page=1",
                     "https://example.org/x/%2E%2E/items?page=1"):
            result = run([page(1, nxt(ORIGIN + "2")), page(2, nxt(back))])
            self.assertEqual(codes(result), [("error", "cycle", "page 2")], back)
            self.assertIn("back to page 1 (walk step 1)", result.findings[0].message)
            self.assertEqual(result.end, "cycle at page 2")

    def test_self_next(self):
        result = run([page(1, nxt(ORIGIN + "1#again"))])
        self.assertEqual(codes(result), [("error", "self-next", "page 1")])
        self.assertEqual(result.visited, (ORIGIN + "1",))

    def test_cross_authority_and_downgrade(self):
        cases = [
            ("https://example.net/items?page=2", ["cross-authority-next"]),
            ("https://example.org:8443/items?page=2", ["cross-authority-next"]),
            ("http://example.org/items?page=2", ["https-to-http", "cross-authority-next"]),
            ("HTTP://example.net/items?page=2", ["https-to-http", "cross-authority-next"]),
            ("ftp://example.org/items", ["cross-authority-next"]),
            ("https://EXAMPLE.org:443/items?page=2", []),
        ]
        for target, expected in cases:
            result = run([page(1, nxt(target)), page(2, url="https://example.org/items?page=2")])
            self.assertEqual([c[1] for c in codes(result)], expected, target)
            if expected:
                self.assertEqual(result.visited, (ORIGIN + "1",), target)
                self.assertEqual(result.end, "page 1 next link was not followed")

    def test_later_hops_are_checked(self):
        first = page(1, nxt("http://example.org/items?page=2"), url="http://example.org/items?page=1")
        second = page(2, nxt("https://example.org/items?page=3"), url="http://example.org/items?page=2")
        result = run([first, second])
        self.assertEqual(codes(result), [("error", "cross-authority-next", "page 2")])
        result = run([page(1, nxt(ORIGIN + "2")), page(2, nxt(ORIGIN + "3")),
                      page(3, nxt("http://example.org/items?page=4"))])
        self.assertEqual(codes(result), [("error", "https-to-http", "page 3"),
                                         ("error", "cross-authority-next", "page 3")])
        self.assertEqual(len(result.visited), 3)

    def test_ambiguous_next(self):
        result = run([page(1, nxt(ORIGIN + "2"), nxt(ORIGIN + "3")), page(2), page(3)])
        self.assertEqual(codes(result), [("error", "ambiguous-next", "page 1")])
        many = [", ".join(nxt("/p%d" % (row * 40 + n)) for n in range(40)) for row in range(100)]
        result = run([page(1, *many)])
        self.assertEqual(codes(result), [("error", "ambiguous-next", "page 1")])
        self.assertTrue(result.findings[0].message.startswith("4000 different next targets: "))
        self.assertTrue(result.findings[0].message.endswith(" and 3997 more"))
        self.assertLess(len(result.findings[0].message), 200)
        same = run([page(1, nxt(ORIGIN + "2"), nxt(ORIGIN + "2#x"), '<%s>; rel="next last"' % (ORIGIN + "2")),
                    page(2)])
        self.assertEqual(codes(same), [])
        self.assertEqual(len(same.visited), 2)

    def test_missing_page(self):
        result = run([page(1, nxt(ORIGIN + "2"))])
        self.assertEqual(codes(result), [("warning", "missing-page", "page 1")])
        self.assertIn("not fetched", result.findings[0].message)

    def test_too_long(self):
        pages = [page(n, nxt(ORIGIN + str(n + 1))) for n in range(1, 6)]
        result = run(pages, max_pages=3)
        self.assertEqual(codes(result), [("error", "too-long", "page 3")])
        self.assertEqual(len(result.visited), 3)
        self.assertEqual([c[1] for c in codes(run(pages, max_pages=6))], ["missing-page"])

    def test_non_success_page(self):
        result = run([page(1, nxt(ORIGIN + "2")), page(2, nxt(ORIGIN + "3"), status=404), page(3)])
        self.assertEqual(codes(result), [("warning", "non-success-page", "page 2")])
        self.assertEqual(len(result.visited), 2)

    def test_ignored_links_are_not_followed(self):
        anchored = '<%s>; rel="next"; anchor="https://example.net/"' % (ORIGIN + "2")
        other_context = '<%s>; rel="next"; anchor="/elsewhere"' % (ORIGIN + "2")
        result = run([page(1, anchored, other_context), page(2)])
        self.assertEqual(result.visited, (ORIGIN + "1",))
        self.assertEqual(result.end, "page 1 has no next link")
        self.assertIn(("error", "anchor-cross-authority", "page 1 line 1 col 49"), codes(result))

    def test_parse_findings_name_the_page(self):
        result = run([page(1, nxt(ORIGIN + "2")), page(2, "", "<" + ORIGIN + "3")])
        self.assertEqual(codes(result), [("error", "unterminated-target", "page 2 line 2 col 1")])
        self.assertEqual(result.end, "the Link field of page 2 has a syntax error")
        result = run([page(1, '<%s>; REL=NEXT' % (ORIGIN + "2")), page(2)])
        self.assertEqual(codes(result), [("warning", "rel-case-normalised", "page 1 line 1 col 37")])
        self.assertEqual(len(result.visited), 2)


class LoadTests(unittest.TestCase):
    def test_bad_page_lists(self):
        good = page(1)
        cases = [
            b"\xff", b"{", b"[]", b"{}", b'"x"', b"[[[[1]]]]",
            json.dumps([dict(good, extra=1)]).encode(),
            json.dumps([{"url": good["url"], "status": 200}]).encode(),
            json.dumps([dict(good, url=5)]).encode(),
            json.dumps([dict(good, url="/relative")]).encode(),
            json.dumps([dict(good, url="ftp://example.org/")]).encode(),
            json.dumps([dict(good, status=99)]).encode(),
            json.dumps([dict(good, status=600)]).encode(),
            json.dumps([dict(good, status=True)]).encode(),
            json.dumps([dict(good, status="200")]).encode(),
            json.dumps([dict(good, link="x")]).encode(),
            json.dumps([dict(good, link=[5])]).encode(),
            json.dumps([dict(good, link=["\u0100"])]).encode(),
            json.dumps([dict(good, link=["x" * 8193])]).encode(),
            json.dumps([dict(good, link=["x"] * 101)]).encode(),
            json.dumps([good, dict(good, url=good["url"] + "#frag")]).encode(),
            json.dumps([good, dict(good, url="HTTPS://example.org:443/items?page=%31")]).encode(),
            b'[{"url": "https://example.org/", "status": 200.0, "link": []}]',
            b'[{"url": "https://example.org/", "status": 2000, "link": []}]',
            b'[{"url": "https://example.org/", "status": NaN, "link": []}]',
            b'[{"url": "https://example.org/", "status": 1e2, "link": []}]',
            b'[{"url": "https://example.org/", "url": "https://example.org/", "status": 200, "link": []}]',
            b"[" + b"9" * 5000 + b"]",
            b"[" * 100000,
            b" " * 1048577,
        ]
        for data in cases:
            with self.assertRaises(InputError, msg=data[:60]):
                load_pages(data)
        with self.assertRaises(InputError):
            load_pages(json.dumps([page(n) for n in range(MAX_PAGES + 1)]).encode())

    def test_good_page_list(self):
        pages = load_pages(json.dumps([page(1, "", nxt("x")), page(2, status=301)]).encode())
        self.assertEqual([(p.url, p.status, p.link) for p in pages],
                         [(ORIGIN + "1", 200, ("", nxt("x"))), (ORIGIN + "2", 301, ())])
        self.assertEqual(len(load_pages(json.dumps([page(n) for n in range(MAX_PAGES)]).encode())), MAX_PAGES)


if __name__ == "__main__":
    unittest.main()
