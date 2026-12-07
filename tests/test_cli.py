import ast
import io
import json
import os
import subprocess
import sys
import unittest

from link_header_check.cli import main, read_file

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = os.path.join(ROOT, "link_header_check")
PROMPT = "$ python3 -B -m link_header_check "
ALLOWED = {
    "__init__.py": set(),
    "__main__.py": {"sys"},
    "findings.py": {"typing"},
    "header.py": {"typing"},
    "links.py": {"re", "typing", "urllib"},
    "walk.py": {"json", "typing"},
    "cli.py": {"argparse", "json", "sys", "typing"},
}


def opener_for(files):
    def opener(path):
        if path not in files:
            raise FileNotFoundError(2, "No such file or directory")
        return files[path]
    return opener


def call(argv, files=None):
    out, err = io.StringIO(), io.StringIO()
    if files is None:
        code = main(argv, out, err, lambda path: read_file(os.path.join(ROOT, path)))
    else:
        code = main(argv, out, err, opener_for(files))
    return code, out.getvalue(), err.getvalue()


def readme_examples():
    with open(os.path.join(ROOT, "README.md"), encoding="ascii") as handle:
        lines = handle.read().split("\n")
    examples = []
    for index, line in enumerate(lines):
        if line.startswith(PROMPT):
            end = lines.index("```", index)
            examples.append((line[len(PROMPT):].split(), "\n".join(lines[index + 1:end]) + "\n"))
    return examples


def imports_of(path):
    with open(path, encoding="ascii") as handle:
        tree = ast.parse(handle.read())
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module.split(".")[0])
    return names


class ReadmeTests(unittest.TestCase):
    def test_readme_examples(self):
        examples = readme_examples()
        self.assertEqual(len(examples), 6)
        exits = []
        for argv, expected in examples:
            with self.subTest(argv=argv):
                code, out, err = call(argv)
                self.assertEqual(out, expected)
                self.assertEqual(err, "")
                exits.append(code)
        self.assertEqual(exits, [0, 0, 1, 0, 1, 1])

    def test_samples(self):
        names = sorted(os.listdir(os.path.join(ROOT, "samples")))
        self.assertEqual(names, ["bad-links.txt", "pages-downgrade.json", "pages-loop.json", "pages-ok.json",
                                 "rfc-examples.txt", "title-comma.txt"])
        for name in names:
            with open(os.path.join(ROOT, "samples", name), "rb") as handle:
                data = handle.read()
            self.assertTrue(all(byte == 0x0A or 0x20 <= byte <= 0x7E for byte in data), name)
            for host in data.split(b"//")[1:]:
                self.assertTrue(host.startswith((b"example.org", b"example.com", b"example.net")), name)


class CliTests(unittest.TestCase):
    def test_parse_json(self):
        files = {"h.txt": b'Link: <?page=2>; rel="next"; title="two"\n<https://example.net/x>; rel=x; anchor="/y"\n'}
        code, out, err = call(["parse", "h.txt", "--url", "https://example.org/items?page=1", "--json"], files)
        self.assertEqual((code, err), (0, ""))
        doc = json.loads(out)
        self.assertEqual(sorted(doc), ["findings", "link_counts", "links", "summary", "syntax_ok", "url"])
        self.assertEqual(doc["link_counts"], {"usable": 2, "ignored": 0})
        self.assertTrue(doc["syntax_ok"])
        self.assertEqual(doc["links"][0], {"anchored": False, "context": "https://example.org/items?page=1",
                                           "rel": "next", "target": "https://example.org/items?page=2",
                                           "title": "two", "title_source": "title", "usable": True,
                                           "where": "line 1 col 7"})
        self.assertEqual(doc["links"][1]["context"], "https://example.org/y")
        self.assertEqual(doc["findings"], [{"code": "anchor-present", "severity": "warning",
                                            "where": "line 2 col 33",
                                            "message": doc["findings"][0]["message"]}])
        self.assertEqual(doc["summary"], {"error": 0, "warning": 1, "info": 0})
        code, out, _err = call(["parse", "h.txt", "--url", "https://example.org/", "--json"], {"h.txt": b"<x"})
        self.assertEqual(code, 1)
        self.assertEqual((json.loads(out)["syntax_ok"], json.loads(out)["links"]), (False, []))
        code, out, _err = call(["parse", "h.txt", "--url", "https://example.org/"], {"h.txt": b"<x"})
        self.assertIn("links: none (syntax error)\n", out)
        self.assertTrue(out.endswith("links: usable=0 ignored=0\nsummary: errors=1 warnings=0 info=0\n"))

    def test_walk_json(self):
        code, out, err = call(["walk", "samples/pages-loop.json", "--json"])
        self.assertEqual((code, err), (1, ""))
        doc = json.loads(out)
        self.assertEqual(sorted(doc), ["end", "findings", "summary", "visited"])
        self.assertEqual(len(doc["visited"]), 3)
        self.assertEqual([f["code"] for f in doc["findings"]], ["cycle"])
        code, out, _err = call(["walk", "samples/pages-ok.json", "--max-pages", "2"])
        self.assertEqual(code, 1)
        self.assertIn("error page 2 too-long: more than 2 pages; the walk stops\n", out)

    def test_usage_and_input_errors(self):
        cases = [
            [],
            ["bogus"],
            ["parse", "samples/rfc-examples.txt"],
            ["parse", "samples/rfc-examples.txt", "--url", "/relative"],
            ["parse", "samples/rfc-examples.txt", "--url", "ftp://example.org/"],
            ["parse", "missing.txt", "--url", "https://example.org/"],
            ["walk", "samples/pages-ok.json", "--max-pages", "0"],
            ["walk", "samples/pages-ok.json", "--max-pages", "10001"],
            ["walk", "samples/pages-ok.json", "--max-pages", "x"],
            ["walk", "missing.json"],
            ["walk", "samples/rfc-examples.txt"],
            ["parse", "samples/pages-ok.json", "--url", "https://example.org/", "--extra"],
            ["walk", "samples/pages-ok.json", "x\ny"],
            ["walk", "samples/pages-ok.json", "--max-pages", "\xe9\u202e"],
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                code, out, err = call(argv)
                self.assertEqual((code, out), (2, ""))
                self.assertTrue(err.startswith("link-header-check: "), err)
                self.assertEqual(err.count("\n"), 1)
                err.encode("ascii")
        code, out, err = call(["parse", "big.txt", "--url", "https://example.org/"], {"big.txt": b"x" * 65537})
        self.assertEqual((code, out), (2, ""))
        self.assertIn("longer than 65536 bytes", err)

    def test_help(self):
        for argv in (["-h"], ["parse", "-h"], ["walk", "--help"]):
            code, out, err = call(argv)
            self.assertEqual((code, err), (0, ""))
            self.assertIn("usage: link-header-check", out)

    def test_output_is_ascii_one_line_per_finding(self):
        files = {"h.txt": b'<a>; rel="caf\xe9"\n<b>; rel=next; title*=UTF-8\'\'%e2%80%ae%0a\n'}
        code, out, _err = call(["parse", "h.txt", "--url", "https://example.org/"], files)
        self.assertEqual(code, 1)
        out.encode("ascii")
        self.assertIn('relation type "caf\\xe9"', out)
        self.assertIn('title="\\u202e\\x0a" (from title*)', out)
        self.assertEqual(len(out.splitlines()), 5)

    def test_module_entry_points(self):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        for module in ("link_header_check", "link_header_check.cli"):
            done = subprocess.run([sys.executable, "-B", "-m", module, "walk", "samples/pages-ok.json"],
                                  cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual((done.returncode, done.stderr), (0, b""), module)
            self.assertTrue(done.stdout.startswith(b"walk: 3 pages followed"), module)

    def test_import_allowlist(self):
        files = sorted(name for name in os.listdir(PACKAGE) if name.endswith(".py"))
        self.assertEqual(files, sorted(ALLOWED))
        for name in files:
            found = imports_of(os.path.join(PACKAGE, name))
            self.assertEqual(found, ALLOWED[name], name)
        for name in os.listdir(os.path.join(ROOT, "tests")):
            if name.endswith(".py"):
                found = imports_of(os.path.join(ROOT, "tests", name))
                self.assertTrue(found <= {"ast", "io", "json", "os", "subprocess", "sys", "unittest",
                                          "link_header_check"}, name)
                self.assertNotIn("requests", found)

    def test_pyproject(self):
        with open(os.path.join(ROOT, "pyproject.toml"), encoding="ascii") as handle:
            text = handle.read()
        for line in ('name = "link-header-check"', 'requires-python = ">=3.9"', 'license = "MIT"',
                     "dependencies = []", 'link-header-check = "link_header_check.cli:main"',
                     'Homepage = "https://github.com/bde-labs/link-header-check"',
                     'Issues = "https://github.com/bde-labs/link-header-check/issues"'):
            self.assertIn(line + "\n", text)
        description = [l for l in text.splitlines() if l.startswith("description = ")][0]
        self.assertLess(len(description) - len('description = ""'), 140)


if __name__ == "__main__":
    unittest.main()
