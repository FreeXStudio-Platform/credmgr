"""Tests for corpus_check's ``counts`` check (stdlib unittest; run: python3 -m unittest discover -s tools/tests)."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tools"))
import corpus_check as cc  # noqa: E402

EXPECTED = {"broker ops": 10, "MCP tools": 4, "error codes": 3, "highest ADR": 7}
GOOD = "broker ops: 10 · MCP tools: 4 · error codes: 3 · highest ADR: 7"


def doc(line: str) -> str:
    return f"# T\n\n{cc._COUNTS_BEGIN}\n{line}\n{cc._COUNTS_END}\n"


class CountsCheck(unittest.TestCase):
    def run_check(self, files: dict[str, str], root_docs: dict[str, str] | None = None) -> list[cc.Finding]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            docs = root / "v2" / "docs"
            docs.mkdir(parents=True)
            for name, text in files.items():
                (docs / name).write_text(text, encoding="utf-8")
            for name, text in (root_docs or {}).items():
                (root / name).write_text(text, encoding="utf-8")
            with mock.patch.object(cc, "REPO_ROOT", root), mock.patch.object(cc, "DOCS_DIR", docs), \
                 mock.patch.object(cc, "computed_counts", return_value=dict(EXPECTED)):
                return cc.check_counts()

    def test_correct_block_passes(self):
        self.assertEqual(self.run_check({"a.md": doc(GOOD)}), [])

    def test_bold_and_a_missing_label_pass(self):
        self.assertEqual(self.run_check({"a.md": doc("**broker ops:** 10 · **highest ADR:** 7")}), [])

    def test_wrong_number_fails_and_names_file_label_found_expected(self):
        findings = self.run_check({"a.md": doc(GOOD.replace("MCP tools: 4", "MCP tools: 15"))})
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual((f.check, f.subject, f.blocking), ("counts", "a.md", True))
        self.assertIn("MCP tools", f.message)
        self.assertIn("15", f.message)
        self.assertIn("4", f.message)

    def test_root_documents_are_checked_when_present(self):
        findings = self.run_check({}, {"OPEN_WORK_REGISTER.md": doc("broker ops: 63")})
        self.assertEqual([f.subject for f in findings], ["OPEN_WORK_REGISTER.md"])

    def test_malformed_blocks_fail(self):
        for bad in ("broker ops 10", "broker ops: ten", "some prose", "", "broker ops: 10 · broker ops: 10", "broker ops: 10 · zebras: 3"):
            with self.subTest(bad=bad):
                self.assertTrue(self.run_check({"a.md": doc(bad)}), bad)

    def test_unclosed_and_unopened_markers_fail(self):
        self.assertTrue(self.run_check({"a.md": f"{cc._COUNTS_BEGIN}\n{GOOD}\n"}))
        self.assertTrue(self.run_check({"a.md": f"{GOOD}\n{cc._COUNTS_END}\n"}))

    def test_markers_in_a_fence_or_a_sentence_are_not_blocks(self):
        text = f"```\n{cc._COUNTS_BEGIN}\nbroker ops: 99\n{cc._COUNTS_END}\n```\nSay `{cc._COUNTS_BEGIN}` then a line.\n"
        self.assertEqual(self.run_check({"a.md": text}), [])

    def test_missing_files_are_skipped(self):
        self.assertEqual(self.run_check({}), [])

    def test_uncomputable_counts_fail_closed(self):
        with mock.patch.object(cc, "computed_counts", side_effect=cc.CountsError("boom")):
            findings = cc.check_counts()
        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0].blocking)

    def test_format_counts_round_trips_through_the_parser(self):
        blocks, problems = cc.parse_counts_blocks(doc(cc.format_counts(EXPECTED)))
        self.assertEqual((blocks, problems), ([EXPECTED], []))


class CountsFromCode(unittest.TestCase):
    def test_error_code_count_reads_the_enum_variants(self):
        src = "pub enum OpError {\n    /// doc, with a comma {and braces}\n    A { x: u32, y: String },\n    B(String),\n    C,\n    D { z: u8 }\n}\n"
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "v2" / "crates" / "brokerd" / "src" / "protocol.rs"
            p.parent.mkdir(parents=True)
            p.write_text(src, encoding="utf-8")
            with mock.patch.object(cc, "REPO_ROOT", Path(tmp)), mock.patch.object(cc, "PROTOCOL_RS", p):
                self.assertEqual(cc.error_code_count(), 4)

    def test_error_code_count_fails_loudly_without_the_enum(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "v2" / "crates" / "brokerd" / "src" / "protocol.rs"
            p.parent.mkdir(parents=True)
            p.write_text("pub enum Other { A }\n", encoding="utf-8")
            with mock.patch.object(cc, "REPO_ROOT", Path(tmp)), mock.patch.object(cc, "PROTOCOL_RS", p):
                with self.assertRaises(cc.CountsError):
                    cc.error_code_count()

    def test_real_counts_are_computable_and_positive(self):
        counts = cc.computed_counts()
        self.assertEqual(sorted(counts), sorted(cc.COUNT_LABELS))
        self.assertTrue(all(n > 0 for n in counts.values()))


if __name__ == "__main__":
    unittest.main()
