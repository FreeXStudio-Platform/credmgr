"""Tests for the ADR index generator and corpus_check's ``adr_index`` check.

Run: python3 -m unittest discover -s tools/tests
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tools"))
import corpus_check as cc  # noqa: E402
import gen_adr_index as gen  # noqa: E402

RECORD = """# Decision log

## ADR-001 · A broker process is the single enforcement point

Body with no status line.

## ADR-002 · ~~Old thing~~ · **SUPERSEDED by `16_X.md` (2026-08-05)**

## ADR-003 · Backoff is capped (2026-10-01; closes a risk)

This supersedes only ADR-001's cap.

## ADR-005 · Licence | with a pipe (2026-11-01)

**Status:** proposed (register row X). Amends ADR-003.

### ADR-005 addendum · a later fix (2026-11-02)

## ADR-006 · New licence (2026-11-03)

1. `ADR-001` is superseded. Nothing else.

## Not an ADR heading

## ADR-009 · Last (2026-11-04)

**Decided (owner, 2026-11-05).** text
"""


class Parse(unittest.TestCase):
    def setUp(self):
        self.adrs, self.by = gen.parse(RECORD)

    def test_numbers_titles_dates(self):
        self.assertEqual(sorted(self.adrs), [1, 2, 3, 5, 6, 9])
        self.assertEqual(self.adrs[1].title, "A broker process is the single enforcement point")
        self.assertEqual(self.adrs[1].date, "-")
        self.assertEqual(self.adrs[3].title, "Backoff is capped")
        self.assertEqual(self.adrs[3].date, "2026-10-01")

    def test_status_is_only_what_the_record_states(self):
        self.assertEqual(self.adrs[2].status, "superseded")
        self.assertEqual(self.adrs[2].superseded_by_doc, "16_X.md")
        self.assertEqual(self.adrs[5].status, "proposed")
        self.assertEqual(self.adrs[3].status, "recorded")
        self.assertEqual(self.adrs[6].status, "recorded")

    def test_supersession_partial_and_full(self):
        self.assertEqual(self.adrs[3].supersedes, [(1, True)])
        self.assertEqual(self.adrs[6].supersedes, [(1, False)])
        self.assertEqual(sorted(self.by[1]), [3, 6])
        # a full "is superseded" statement turns a status-less ADR into superseded
        self.assertEqual(self.adrs[1].status, "superseded")

    def test_amends_and_addenda(self):
        self.assertEqual(self.adrs[5].amends, [3])
        self.assertEqual(len(self.adrs[5].addenda), 1)

    def test_date_falls_back_to_a_decided_line(self):
        self.assertEqual(self.adrs[9].date, "2026-11-04")

    def test_duplicate_heading_is_refused(self):
        with self.assertRaises(ValueError):
            gen.parse("## ADR-001 · a\n\n## ADR-001 · b\n")

    def test_headings_inside_a_code_fence_are_ignored(self):
        adrs, _ = gen.parse("## ADR-001 · a\n\n```\n## ADR-002 · fake\n```\n")
        self.assertEqual(sorted(adrs), [1])


class Render(unittest.TestCase):
    def test_table_gaps_and_pipe_escape(self):
        out = gen.render(RECORD)
        self.assertIn("| 005 | Licence \\| with a pipe | proposed |", out)
        self.assertIn("4, 7–8", out)
        self.assertIn("The next free number is 10", out)
        self.assertIn("ADRs with a heading: 6 · highest: 9", out)

    def test_deterministic(self):
        self.assertEqual(gen.render(RECORD), gen.render(RECORD))


class AdrIndexCheck(unittest.TestCase):
    def run_check(self, record: str, index: str | None) -> list[cc.Finding]:
        with tempfile.TemporaryDirectory() as tmp:
            docs = Path(tmp)
            (docs / "14_DECISIONS.md").write_text(record, encoding="utf-8")
            if index is not None:
                (docs / "14a_ADR_INDEX.md").write_text(index, encoding="utf-8")
            with mock.patch.object(cc, "DECISIONS_MD", docs / "14_DECISIONS.md"), \
                 mock.patch.object(cc, "ADR_INDEX_MD", docs / "14a_ADR_INDEX.md"):
                return cc.check_adr_index()

    def test_current_index_passes(self):
        self.assertEqual(self.run_check(RECORD, gen.render(RECORD)), [])

    def test_stale_index_fails(self):
        findings = self.run_check(RECORD + "\n## ADR-010 · New one (2026-11-30)\n", gen.render(RECORD))
        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0].blocking)
        self.assertIn("stale", findings[0].message)

    def test_missing_index_fails(self):
        self.assertIn("missing", self.run_check(RECORD, None)[0].message)

    def test_the_committed_index_matches_the_committed_record(self):
        self.assertEqual(cc.check_adr_index(), [])


if __name__ == "__main__":
    unittest.main()
