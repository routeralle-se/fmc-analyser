"""End-to-end tests for the human-readable export.

These tests verify that the produced workbook has:
  * the executive 'summary' sheet,
  * an auto-filter and a frozen top row on every data sheet,
  * the Rule Rating column coloured by value,
  * access-rules rows sorted by Risk Score descending,
  * column widths clamped to a sensible maximum.
"""
import importlib.util
import os
import sys
import tempfile
import unittest

parent_dir = os.path.dirname(os.path.realpath(__file__))
pparent_dir = os.path.abspath(os.path.join(parent_dir, os.pardir))
sys.path.append(pparent_dir)

# Load analyser.py as a module so we can call its helpers.
_spec = importlib.util.spec_from_file_location(
    'analyser', os.path.join(pparent_dir, 'analyser.py'),
)
_analyser = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_analyser)

from logic.builder_logic import Builder
from logic.excel_export import Export
from logic.export_data_logic import Data


class _FakeFMCLoader:
    """Realistic-enough payload to exercise the rating + sort pipeline."""

    def __init__(self):
        self.protocol_port_objs = {'items': [
            {'id': 'p-http', 'name': 'HTTP', 'protocol': 'TCP', 'port': '80', 'type': 'ProtocolPortObject'},
            {'id': 'p-https', 'name': 'HTTPS', 'protocol': 'TCP', 'port': '443', 'type': 'ProtocolPortObject'},
        ]}
        self.port_obj_groups = {'items': []}
        # Two networks: small (web tier) and broad (whole campus)
        self.networks = {'items': [
            {'id': 'n-web', 'name': 'web', 'value': '10.0.0.0/30', 'type': 'Network'},
            {'id': 'n-campus', 'name': 'campus', 'value': '10.0.0.0/16', 'type': 'Network'},
        ]}
        self.network_groups = {'items': []}
        self.continents = {'items': []}
        self.countries = {'items': []}
        self.geolocations = {'items': []}
        self.access_policies = {'items': [{'id': 'acp-1', 'name': 'Default_ACP'}]}
        self.access_rules = {
            'Default_ACP': {'items': [
                # CRITICAL / HIGH-ish rule: broad source, broad dest, no ports
                {'id': 'r-bad', 'name': 'allow_any_any', 'action': 'ALLOW', 'enabled': True,
                 'sourceNetworks': {'objects': [{'id': 'n-campus', 'type': 'Network'}]},
                 'destinationNetworks': {'objects': [{'id': 'n-campus', 'type': 'Network'}]}},
                # LOW / NONE-ish rule: tight source + dest + specific port
                {'id': 'r-good', 'name': 'allow_web_to_db', 'action': 'ALLOW', 'enabled': True,
                 'sourceNetworks': {'objects': [{'id': 'n-web', 'type': 'Network'}]},
                 'destinationNetworks': {'objects': [{'id': 'n-web', 'type': 'Network'}]},
                 'destinationPorts': {'objects': [{'id': 'p-https', 'type': 'ProtocolPortObject'}]}},
                # Disabled rule that would otherwise look bad — must NOT be flagged for review
                {'id': 'r-disabled', 'name': 'disabled_any', 'action': 'ALLOW', 'enabled': False,
                 'sourceNetworks': {'objects': [{'id': 'n-campus', 'type': 'Network'}]}},
                # Block rule — also must not be flagged for review
                {'id': 'r-block', 'name': 'block_world', 'action': 'BLOCK', 'enabled': True,
                 'sourceNetworks': {'objects': [{'id': 'n-campus', 'type': 'Network'}]}},
            ]},
        }


class TestRowsSortedAndScored(unittest.TestCase):
    def setUp(self):
        cfg = os.path.join(pparent_dir, 'config.yml')
        self.builder = Builder(_FakeFMCLoader())
        self.data = Data(self.builder, cfg)

    def test_rows_sorted_review_first_then_score_desc(self):
        # The sort key is (needs_review first, score desc, name). That means
        # rows split into two groups: those flagged for review (in score
        # desc order), then the rest (in score desc order). We assert both
        # halves are individually score-desc, not the whole list.
        rows = self.data.access_rules_data['Default_ACP']
        review = [r[1] for r in rows if r[2] == 'Yes']
        non_review = [r[1] for r in rows if r[2] == 'No']
        self.assertEqual(review, sorted(review, reverse=True))
        self.assertEqual(non_review, sorted(non_review, reverse=True))
        # And review rules come before non-review rules in the combined list.
        review_indices = [i for i, r in enumerate(rows) if r[2] == 'Yes']
        non_review_indices = [i for i, r in enumerate(rows) if r[2] == 'No']
        if review_indices and non_review_indices:
            self.assertLess(max(review_indices), min(non_review_indices))

    # NB: row tuple index for 'Name' moved from 3 to 4 when the Position
    # column was inserted between Needs Review and Name.
    NAME_IDX = 4

    def test_first_row_is_the_worst_rule(self):
        rows = self.data.access_rules_data['Default_ACP']
        # The 'allow_any_any' rule (broad src + broad dst + no ports) must
        # score highest. We check by name rather than absolute score because
        # the exact score depends on policy-wide averages.
        self.assertEqual(rows[0][self.NAME_IDX], 'allow_any_any')

    def test_disabled_rule_is_not_flagged_for_review(self):
        rows = self.data.access_rules_data['Default_ACP']
        disabled = next(r for r in rows if r[self.NAME_IDX] == 'disabled_any')
        self.assertEqual(disabled[2], 'No')

    def test_block_rule_is_not_flagged_for_review(self):
        rows = self.data.access_rules_data['Default_ACP']
        blocked = next(r for r in rows if r[self.NAME_IDX] == 'block_world')
        self.assertEqual(blocked[2], 'No')

    def test_active_high_risk_rule_is_flagged(self):
        rows = self.data.access_rules_data['Default_ACP']
        bad = next(r for r in rows if r[self.NAME_IDX] == 'allow_any_any')
        self.assertEqual(bad[2], 'Yes')
        self.assertIn(bad[0], ('MEDIUM', 'HIGH', 'CRITICAL'))


class TestSummarySheetContents(unittest.TestCase):
    def setUp(self):
        cfg = os.path.join(pparent_dir, 'config.yml')
        self.builder = Builder(_FakeFMCLoader())
        self.data = Data(self.builder, cfg)

    def test_rating_counts_match_rows(self):
        counts = self.data.get_rating_counts()
        total = sum(len(rows) for rows in self.data.access_rules_data.values())
        self.assertEqual(counts['total'], total)
        # Sum of buckets equals total.
        bucketed = sum(counts.get(b, 0) for b in ('NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'))
        self.assertEqual(bucketed, total)

    def test_top_rules_returns_at_most_limit(self):
        top = self.data.get_top_rules(limit=2)
        self.assertLessEqual(len(top), 2)
        # First entry is the worst rule.
        self.assertEqual(top[0][4], 'allow_any_any')
        self.assertEqual(top[0][5], 'Default_ACP')


class TestWorkbookUx(unittest.TestCase):
    """End-to-end: write a real xlsx and inspect it via openpyxl."""

    def test_workbook_has_filter_freeze_and_rating_colour(self):
        # Build a synthetic access-rules row tuple matching the new header order.
        # Header prefix: Rule Rating, Risk Score, Needs Review, Position,
        # Name, Action, Enabled.
        access_rule_header = Export().access_rule_header
        row_critical = ('CRITICAL', 18, 'Yes', 1, 'rule_bad', 'ALLOW', True) + ('',) * (len(access_rule_header) - 7)
        row_low = ('LOW', 2, 'No', 2, 'rule_ok', 'ALLOW', True) + ('',) * (len(access_rule_header) - 7)

        with tempfile.TemporaryDirectory() as tmp:
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                exp = Export()
                exp.export_to_excel(
                    [row_critical, row_low], access_rule_header,
                    'out', 'final.xlsx', 'access_rules_01',
                )
                import openpyxl  # noqa: PLC0415
                wb = openpyxl.load_workbook(os.path.join(tmp, 'out', 'final.xlsx'))
                ws = wb['access_rules_01']

                # Auto-filter present and covers the full data range.
                self.assertIsNotNone(ws.auto_filter.ref)
                self.assertTrue(ws.auto_filter.ref.startswith('A1'))

                # Top row frozen so the header stays visible while scrolling.
                self.assertEqual(ws.freeze_panes, 'A2')

                # Rule Rating column should exist and the CRITICAL cell must
                # have a fill set (i.e. it was colour-coded).
                rating_col = None
                for col in range(1, ws.max_column + 1):
                    if ws.cell(row=1, column=col).value == 'Rule Rating':
                        rating_col = col
                        break
                self.assertIsNotNone(rating_col)
                critical_cell = ws.cell(row=2, column=rating_col)
                # PatternFill with any non-default fill_type counts as 'coloured'.
                self.assertIsNotNone(critical_cell.fill.fill_type)
                self.assertEqual(critical_cell.value, 'CRITICAL')

                # Column widths capped at the configured max (60).
                for col_letter, dim in ws.column_dimensions.items():
                    if dim.width is not None:
                        self.assertLessEqual(dim.width, 60.0001, f'column {col_letter} too wide: {dim.width}')

                wb.close()
            finally:
                os.chdir(cwd)


if __name__ == '__main__':
    unittest.main()
