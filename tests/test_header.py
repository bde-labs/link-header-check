import unittest

from link_header_check.findings import CAP_PER_CODE, Collector, escape, show
from link_header_check.header import (InputError, MAX_INPUT_BYTES, MAX_LINE_BYTES, MAX_LINES,
                                      parse_line, parse_lines, split_lines)


def codes(parsed):
    return [(f.severity, f.code, f.where) for f in parsed.findings]


class FindingTests(unittest.TestCase):
    def test_show_escapes(self):
        self.assertEqual(escape('a"b\\c'), 'a\\"b\\\\c')
        self.assertEqual(escape("\x00\x7f\xe4\u200b\U0001f600"), "\\x00\\x7f\\xe4\\u200b\\U0001f600")
        self.assertEqual(show("x" * 5, limit=3), '"xxx"...(+2 chars)')
        self.assertEqual(show("line\nbreak"), '"line\\x0abreak"')

    def test_collector_caps_and_orders(self):
        collector = Collector()
        collector.add("info", "i", "w", "m")
        for _ in range(CAP_PER_CODE + 3):
            collector.add("warning", "w", "w", "m")
        collector.add("error", "e", "w", "m")
        found = collector.findings()
        self.assertEqual(found[0].code, "e")
        self.assertEqual(sum(1 for f in found if f.code == "w"), CAP_PER_CODE)
        self.assertEqual(found[-1].code, "more-findings")
        self.assertIn("3 more warning w findings", found[-1].message)
        self.assertEqual(collector.totals(), {"error": 1, "warning": CAP_PER_CODE + 3, "info": 2})
        with self.assertRaises(ValueError):
            collector.add("fatal", "x", "w", "m")


class GrammarTests(unittest.TestCase):
    def test_link_values_and_params(self):
        parsed = parse_line(b'Link: <https://example.org/a>;rel=next ; title = "t" ;x, </b>; rel="prev"', 1)
        self.assertTrue(parsed.syntax_ok)
        self.assertEqual(codes(parsed), [])
        first, second = parsed.values
        self.assertEqual(first.target, "https://example.org/a")
        self.assertEqual([(p.name, p.value, p.quoted, p.has_value) for p in first.params],
                         [("rel", "next", False, True), ("title", "t", True, True), ("x", "", False, False)])
        self.assertEqual(first.where, "line 1 col 7")
        self.assertEqual(second.target, "/b")
        self.assertEqual(second.params[0].where, "line 1 col 64")

    def test_prefix_case_and_whitespace(self):
        for line in (b"<a>; rel=x", b"LINK:<a>; rel=x", b"link: \t<a>; rel=x", b"\t <a>; rel=x \t"):
            parsed = parse_line(line, 3)
            self.assertTrue(parsed.syntax_ok, line)
            self.assertEqual(parsed.values[0].target, "a")
        parsed = parse_line(b"<a>; REL=Next; Title*=x", 1)
        self.assertEqual([(p.name, p.value) for p in parsed.values[0].params], [("rel", "Next"), ("title*", "x")])

    def test_token_and_quoted_forms_are_equal(self):
        token = parse_line(b"<a>; rel=next", 1).values[0].params[0]
        quoted = parse_line(b'<a>; rel="next"', 1).values[0].params[0]
        self.assertEqual((token.name, token.value), (quoted.name, quoted.value))

    def test_quoted_string_escapes(self):
        parsed = parse_line(b'<a>; title="x\\"y\\\\z, <b>; rel=\\"next\\""; rel=last', 1)
        self.assertTrue(parsed.syntax_ok)
        self.assertEqual(len(parsed.values), 1)
        self.assertEqual(parsed.values[0].params[0].value, 'x"y\\z, <b>; rel="next"')
        parsed = parse_line(b'<a>; title="caf\xe9"; rel=x', 1)
        self.assertEqual(parsed.values[0].params[0].value, "caf\xe9")

    def test_title_with_comma_is_one_link(self):
        parsed = parse_line(b'<https://example.org/p2>; title="a, <b>"; rel="next"', 1)
        self.assertTrue(parsed.syntax_ok)
        self.assertEqual([v.target for v in parsed.values], ["https://example.org/p2"])

    def test_syntax_errors(self):
        cases = [
            (b"<a", "unterminated-target", "line 1 col 1"),
            (b'<a>; title="x', "unterminated-quote", "line 1 col 12"),
            (b'<a>; title="x\\', "unterminated-quote", "line 1 col 12"),
            (b"<a>; =x", "bad-param-name", "line 1 col 6"),
            (b"<a>; ;rel=x", "bad-param-name", "line 1 col 6"),
            (b"<a>;", "bad-param-name", "line 1 col 5"),
            (b"<a>; rel=", "bad-param-value", "line 1 col 10"),
            (b"<a>; type=text/html", "syntax-error", "line 1 col 15"),
            (b"<a>; rel=x y", "syntax-error", "line 1 col 12"),
            (b"<a> x", "syntax-error", "line 1 col 5"),
            (b"a; rel=x", "syntax-error", "line 1 col 1"),
            (b"<a>; rel=x, b", "syntax-error", "line 1 col 13"),
            (b"<a>; rel=\xe9", "bad-header-byte", "line 1 col 10"),
            (b"<a\xe9>; rel=x", "bad-header-byte", "line 1 col 3"),
            (b"<a>; \xe9=x", "bad-header-byte", "line 1 col 6"),
            (b"<a>; rel=x\xe9", "bad-header-byte", "line 1 col 11"),
            (b"\xe9<a>; rel=x", "bad-header-byte", "line 1 col 1"),
            (b"Link : <a>; rel=x", "syntax-error", "line 1 col 1"),
        ]
        for line, code, where in cases:
            parsed = parse_line(line, 1)
            self.assertFalse(parsed.syntax_ok, line)
            self.assertEqual(codes(parsed)[-1], ("error", code, where), line)

    def test_bad_header_bytes(self):
        for byte in list(range(0x00, 0x09)) + list(range(0x0A, 0x20)) + [0x7F]:
            parsed = parse_line(b'<a>; title="' + bytes([byte]) + b'"; rel=x', 2)
            self.assertFalse(parsed.syntax_ok)
            self.assertEqual(codes(parsed), [("error", "bad-header-byte", "line 2 col 13")])
            self.assertEqual(parsed.values, ())
        self.assertTrue(parse_line(b'<a>; title="\t"; rel=x', 1).syntax_ok)

    def test_empty_elements(self):
        parsed = parse_line(b", <a>; rel=x,, <b>; rel=y,", 1)
        self.assertTrue(parsed.syntax_ok)
        self.assertEqual([v.target for v in parsed.values], ["a", "b"])
        self.assertEqual(codes(parsed), [("warning", "empty-element", "line 1 col 1"),
                                         ("warning", "empty-element", "line 1 col 14"),
                                         ("warning", "empty-element", "line 1 col 27")])

    def test_lines_and_limits(self):
        data = b"Link: <a>; rel=x\r\n\n  \n<b>; rel=y\n"
        lines = split_lines(data)
        self.assertEqual(lines, [(1, b"Link: <a>; rel=x"), (4, b"<b>; rel=y")])
        parsed = parse_lines(lines)
        self.assertEqual([v.target for v in parsed.values], ["a", "b"])
        self.assertEqual(parsed.values[1].where, "line 4 col 1")
        self.assertEqual(parse_lines([(1, b"<a>; rel=x"), (2, b"<b")]).syntax_ok, False)
        self.assertEqual(parse_line(b"<a>\rx", 1).findings[0].code, "bad-header-byte")
        self.assertEqual(parse_line(b"<a>; rel=x", 1, "page 2 ").values[0].where, "page 2 line 1 col 1")
        with self.assertRaises(InputError):
            parse_line(b"<a>; rel=" + b"x" * MAX_LINE_BYTES, 1)
        with self.assertRaises(InputError):
            split_lines(b"x" * (MAX_INPUT_BYTES + 1))
        with self.assertRaises(InputError):
            split_lines(b"<a>; rel=x\n" * (MAX_LINES + 1))
        self.assertEqual(len(split_lines(b"<a>; rel=x\n" * MAX_LINES)), MAX_LINES)


if __name__ == "__main__":
    unittest.main()
