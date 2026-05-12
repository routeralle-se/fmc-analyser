"""Tests for the new sheet naming scheme + policy_index sheet.

The analyser writes one workbook per run. We can't easily test analyser.py
end-to-end without an FMC, but we can:
  * unit-test the helper that builds the policy_index rows,
  * exercise the full multi-sheet export against a temp workbook to confirm
    the resulting file has the expected sheet names and that they all fit
    Excel's 31-character limit.
"""
import importlib.util
import os
import sys
import tempfile
import unittest

parent_dir = os.path.dirname(os.path.realpath(__file__))
pparent_dir = os.path.abspath(os.path.join(parent_dir, os.pardir))
sys.path.append(pparent_dir)

# analyser.py is a top-level script. Load it as a module so we can call its
# helpers (without running the __main__ block).
_spec = importlib.util.spec_from_file_location(
    'analyser', os.path.join(pparent_dir, 'analyser.py'),
)
_analyser = importlib.util.module_from_spec(_spec)
# We import inside a try because importing the script also loads logic.*,
# which is fine in this test env.
_spec.loader.exec_module(_analyser)

from logic.excel_export import Export


class _StubPolicy:
    """Tiny stand-in for AccessPolicy — just the attributes the helper reads."""

    def __init__(self, id, name, rule_count, enabled_count):
        self.id = id
        self.name = name
        self.rules = [object()] * rule_count
        self._enabled_count = enabled_count

    def enabled_rules_count(self):
        return self._enabled_count


class TestPolicyIndexRows(unittest.TestCase):
    def test_index_rows_are_numbered_and_in_order(self):
        policies = [
            _StubPolicy('acp-1', 'Default_Access_Policy', 12, 10),
            _StubPolicy('acp-2', 'A_Really_Long_Policy_Name_That_Used_To_Break_Excel', 5, 3),
            _StubPolicy('acp-3', 'External', 0, 0),
        ]
        # The new signature takes per-policy rating counts (from Data); pass
        # an empty mapping so counts default to 0 and we focus on the layout.
        rows = _analyser._build_policy_index_rows(policies, {})
        self.assertEqual(len(rows), 3)
        # Sheet names are predictable and short.
        self.assertEqual(rows[0][0], 'access_rules_01')
        self.assertEqual(rows[1][0], 'access_rules_02')
        self.assertEqual(rows[2][0], 'access_rules_03')
        # POLICY_INDEX_HEADER:
        #   0 Sheet, 1 Policy Name, 2 Rule Count, 3 Enabled Rules,
        #   4 Needs Review, 5 Critical, 6 High, 7 Medium, 8 Access Policy ID
        self.assertEqual(rows[1][1], 'A_Really_Long_Policy_Name_That_Used_To_Break_Excel')
        self.assertEqual(rows[1][2], 5)   # rule count
        self.assertEqual(rows[1][3], 3)   # enabled count
        # Counts default to 0 when no mapping is supplied.
        self.assertEqual(rows[1][4], 0)   # needs_review
        self.assertEqual(rows[1][5], 0)   # critical
        self.assertEqual(rows[1][6], 0)   # high
        self.assertEqual(rows[1][7], 0)   # medium
        self.assertEqual(rows[1][8], 'acp-2')  # access policy id

    def test_sheet_format_constant_is_short(self):
        # Even the largest two-digit suffix stays well under 31 chars.
        self.assertLessEqual(len(_analyser.ACCESS_RULES_SHEET_FMT.format(99)), 31)


class TestFullExportWorkbookShape(unittest.TestCase):
    """Drive Export the same way analyser.py does and inspect the result."""

    def test_workbook_has_expected_sheets_all_under_31_chars(self):
        # Stand-in data — content doesn't matter for this test.
        policy_summary = [('Default_Access_Policy', 12, 10, '83%', '83%', 256, '/24', 256, '/24', 8)]
        rules_data = [('rule1', 'allow', True)]
        ports_data = [('group', 'http', 'TCP', '80', 1, 'True', '', 1)]
        networks_data = [('grp', 0, 'host', '10.0.0.1', 1, '/32', '', 1)]
        rule_header = ['Name', 'Action', 'Enabled']
        port_header = ['Group', 'Name', 'Protocol', 'Port', 'Size', 'Risky', 'Duplicates', 'Refs']
        network_header = ['Group', 'Depth', 'Name', 'Value', 'Size', 'Size /', 'Duplicates', 'Refs']

        with tempfile.TemporaryDirectory() as tmp:
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                exp = Export()
                # 1) policy summary
                exp.export_to_excel(
                    policy_summary, exp.access_policy_header,
                    'out', 'final.xlsx', _analyser.SHEET_POLICIES,
                )
                # 2) policy_index sheet (mapping). Row shape mirrors the new
                # 9-column POLICY_INDEX_HEADER: Sheet, Policy Name, Rule Count,
                # Enabled, Needs Review, Critical, High, Medium, ACP ID.
                exp.export_to_excel(
                    [
                        ('access_rules_01', 'Default_Access_Policy', 12, 10, 5, 1, 2, 2, 'acp-1'),
                        ('access_rules_02', 'Long_Policy',           5,  3,  1, 0, 0, 1, 'acp-2'),
                    ],
                    _analyser.POLICY_INDEX_HEADER,
                    'out', 'final.xlsx', _analyser.SHEET_POLICY_INDEX,
                )
                # 3) two numbered access_rules sheets
                exp.export_to_excel(rules_data, rule_header, 'out', 'final.xlsx',
                                    _analyser.ACCESS_RULES_SHEET_FMT.format(1))
                exp.export_to_excel(rules_data, rule_header, 'out', 'final.xlsx',
                                    _analyser.ACCESS_RULES_SHEET_FMT.format(2))
                # 4) ports + networks
                exp.export_to_excel(ports_data, port_header, 'out', 'final.xlsx', _analyser.SHEET_PORTS)
                exp.export_to_excel(networks_data, network_header, 'out', 'final.xlsx', _analyser.SHEET_NETWORKS)

                out_path = os.path.join(tmp, 'out', 'final.xlsx')
                self.assertTrue(os.path.exists(out_path))

                import openpyxl  # noqa: PLC0415
                wb = openpyxl.load_workbook(out_path)
                names = wb.sheetnames
                # Expected names, all <= 31 chars.
                for n in names:
                    self.assertLessEqual(len(n), 31, f'sheet {n!r} exceeds 31 chars')
                # Required sheets present.
                for required in ('policies', 'policy_index', 'access_rules_01',
                                 'access_rules_02', 'ports', 'networks'):
                    self.assertIn(required, names)
                # And the policy_index sheet's contents reference the rule sheets.
                idx = wb['policy_index']
                values = [cell.value for row in idx.iter_rows() for cell in row]
                self.assertIn('access_rules_01', values)
                self.assertIn('access_rules_02', values)
                wb.close()
            finally:
                os.chdir(cwd)


if __name__ == '__main__':
    unittest.main()
