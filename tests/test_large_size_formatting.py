"""Tests for the network-size formatting that prevents scientific notation.

Excel stores numeric cells as IEEE 754 doubles. Integers above 2^53 lose
precision and Excel switches to scientific notation in display, producing
hard-to-read values like ``2.64297E+37`` for IPv6-sized networks.

The fix is two-pronged:

1. In ``export_data_logic`` we wrap every emitted size through
   ``_format_size_for_excel``: values that fit in 2^53 stay as integers
   (sortable in Excel), values above that range become thousand-separated
   strings.

2. In ``excel_export`` every numeric data cell gets the ``#,##0`` number
   format so even small sizes read as ``4,294,967,296`` rather than
   ``4294967296``.
"""
import os
import sys
import tempfile
import unittest

parent_dir = os.path.dirname(os.path.realpath(__file__))
pparent_dir = os.path.abspath(os.path.join(parent_dir, os.pardir))
sys.path.append(pparent_dir)

from logic import export_data_logic
from logic.excel_export import Export


class TestFormatSizeHelper(unittest.TestCase):
    def test_small_values_stay_as_int(self):
        for n in (0, 1, 65535, 4294967296):
            out = export_data_logic._format_size_for_excel(n)
            self.assertIsInstance(out, int, f'value {n} should stay int')
            self.assertEqual(out, n)

    def test_value_at_safe_boundary_stays_as_int(self):
        boundary = 2 ** 53
        out = export_data_logic._format_size_for_excel(boundary)
        self.assertIsInstance(out, int)
        self.assertEqual(out, boundary)

    def test_value_just_past_boundary_becomes_separated_string(self):
        big = 2 ** 53 + 1
        out = export_data_logic._format_size_for_excel(big)
        self.assertIsInstance(out, str)
        # Has thousands separators.
        self.assertIn(',', out)
        # And is exactly that integer with commas (no rounding loss).
        self.assertEqual(out.replace(',', ''), str(big))

    def test_ipv6_full_prefix_becomes_readable_string(self):
        # 2^128 is the IPv6 address-space total; this is the value that
        # used to show as "3.4E+38" in the report.
        ipv6_max = 2 ** 128
        out = export_data_logic._format_size_for_excel(ipv6_max)
        self.assertIsInstance(out, str)
        # The exact decimal representation, with thousands separators.
        self.assertEqual(out, '{:,}'.format(ipv6_max))
        # And, critically, no scientific 'E' marker.
        self.assertNotIn('E', out)
        self.assertNotIn('e', out)

    def test_none_and_negatives_collapse_to_zero(self):
        self.assertEqual(export_data_logic._format_size_for_excel(None), 0)
        self.assertEqual(export_data_logic._format_size_for_excel(-1), 0)


class TestExcelNumberFormatting(unittest.TestCase):
    """An actual workbook is written and re-opened to confirm Excel behaviour."""

    def test_numeric_cells_get_thousands_separator_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                exp = Export()
                # Three numeric values: small int, IPv4-max int, huge string.
                exp.export_to_excel(
                    [
                        (1, 4294967296, '{:,}'.format(2 ** 128)),
                    ],
                    ['Position', 'Size', 'Huge Size'],
                    'out', 'final.xlsx', 'demo',
                )
                import openpyxl  # noqa: PLC0415
                wb = openpyxl.load_workbook(os.path.join(tmp, 'out', 'final.xlsx'))
                ws = wb['demo']
                # Find the data row (row 2; row 1 is the header).
                size_col = None
                huge_col = None
                for col in range(1, ws.max_column + 1):
                    h = ws.cell(row=1, column=col).value
                    if h == 'Size':
                        size_col = col
                    elif h == 'Huge Size':
                        huge_col = col
                self.assertIsNotNone(size_col)
                self.assertIsNotNone(huge_col)

                size_cell = ws.cell(row=2, column=size_col)
                huge_cell = ws.cell(row=2, column=huge_col)

                # Small numeric cell gets the #,##0 format and is still an int.
                self.assertEqual(size_cell.value, 4294967296)
                self.assertEqual(size_cell.number_format, '#,##0')

                # Huge value stored as a separated *string* — no scientific.
                self.assertIsInstance(huge_cell.value, str)
                self.assertNotIn('E', huge_cell.value)
                self.assertNotIn('e', huge_cell.value)
                # And has the separator markers we expect.
                self.assertIn(',', huge_cell.value)
                wb.close()
            finally:
                os.chdir(cwd)


if __name__ == '__main__':
    unittest.main()
