"""Writes pandas DataFrames into a styled xlsx workbook."""
import os
import re

import openpyxl
import pandas as pd
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.worksheet import Worksheet


_FORBIDDEN_SHEET_CHARS_RE = re.compile(r'[\\/?*\[\]:]')
_MAX_SHEET_NAME_LEN = 31
_MIN_COL_WIDTH = 10
_MAX_COL_WIDTH = 60

_RATING_FILLS: dict[str, PatternFill] = {
    'NONE':     PatternFill(start_color='E6F4EA', end_color='E6F4EA', fill_type='solid'),
    'LOW':      PatternFill(start_color='F1F8E9', end_color='F1F8E9', fill_type='solid'),
    'MEDIUM':   PatternFill(start_color='FFF3CD', end_color='FFF3CD', fill_type='solid'),
    'HIGH':     PatternFill(start_color='FFE0B2', end_color='FFE0B2', fill_type='solid'),
    'CRITICAL': PatternFill(start_color='F8D7DA', end_color='F8D7DA', fill_type='solid'),
}
_RATING_FONT_COLOURS: dict[str, str] = {
    'NONE':     '1B5E20',
    'LOW':      '33691E',
    'MEDIUM':   '8A6D00',
    'HIGH':     'BF5500',
    'CRITICAL': 'A71D2A',
}


class Export:
    def __init__(self) -> None:
        self.access_policy_header = [
            'Name', 'Count Of Enabled Rules', 'Count Of Allowed Rules',
            'Ratio Of Enabled Rules', 'Ratio Of Allowed Rules',
            'Average Source Network Size', 'Average Source Network Size /',
            'Average Destination Network Size', 'Average Destination Network Size /',
            'Average Destination Port Size',
        ]
        self.access_rule_header = [
            'Rule Rating', 'Risk Score', 'Needs Review',
            'Position', 'Name', 'Action', 'Enabled',
            'Hit Count', 'Last Hit', 'Hit Status',
            'Source Zones', 'Destination Zones',
            'Source Networks', 'Source Geolocations', 'Source Ports',
            'Destination Networks', 'Destination Geolocations', 'Destination Ports',
            'Source Networks Size', 'Source Networks Size /',
            'Destination Networks Size', 'Destination Networks Size /',
            'Destination Ports Size',
            'Source Network Category', 'Relative Source Network Category',
            'Destination Network Category', 'Relative Destination Network Category',
            'Destination Port Category', 'Relative Destination Port Category',
            'Duplicated', 'Reversed', 'Merge Candidates',
        ]
        self.port_header = ['Group Name', 'Name', 'Protocol', 'Port', 'Size', 'Risky', 'Duplicates', 'Reference Count from Rules']
        self.network_header = ['Group Name', 'Group depth', 'Name', 'Value', 'Size', 'Size /', 'Duplicates', 'Reference Count from Rules']
        self._used_sheet_names: dict[str, set[str]] = {}

    def export_to_excel(self, data: list[str], header: list[str], dir: str, file_name: str, sheet_name: str) -> None:
        """Append a DataFrame to ``dir/file_name`` as a styled sheet."""
        df = pd.DataFrame(data, columns=header)
        df.index = range(1, len(df) + 1)
        export_dir = os.path.join(os.getcwd(), dir)
        if not os.path.exists(export_dir):
            os.mkdir(export_dir)
        export_path = os.path.join(export_dir, file_name)
        safe_name = self._unique_sheet_name(export_path, sheet_name)

        if os.path.exists(export_path):
            with pd.ExcelWriter(path=export_path, mode='a', if_sheet_exists='replace', engine='openpyxl') as writer:
                df.to_excel(excel_writer=writer, sheet_name=safe_name)
        else:
            with pd.ExcelWriter(path=export_path) as writer:
                df.to_excel(excel_writer=writer, sheet_name=safe_name)

        wb = openpyxl.load_workbook(export_path)
        ws = wb[safe_name]
        self.__format_column(ws)
        self.__format_row(ws)
        self.__apply_filters_and_freeze(ws)
        self.__colour_rating_column(ws, header)
        wb.save(export_path)

    @staticmethod
    def sanitize_sheet_name(name: str) -> str:
        """Return an Excel-safe variant of ``name`` (31 chars, no forbidden chars)."""
        if name is None:
            return 'Sheet'
        cleaned = _FORBIDDEN_SHEET_CHARS_RE.sub('_', str(name))
        cleaned = cleaned.strip().strip("'")
        if len(cleaned) > _MAX_SHEET_NAME_LEN:
            cleaned = cleaned[:_MAX_SHEET_NAME_LEN]
        return cleaned or 'Sheet'

    def _unique_sheet_name(self, file_path: str, raw_name: str) -> str:
        used = self._used_sheet_names.setdefault(os.path.abspath(file_path), set())
        candidate = self.sanitize_sheet_name(raw_name)
        if candidate not in used:
            used.add(candidate)
            return candidate
        suffix = 2
        while True:
            tail = '_{}'.format(suffix)
            base = candidate[: _MAX_SHEET_NAME_LEN - len(tail)]
            attempt = base + tail
            if attempt not in used:
                used.add(attempt)
                return attempt
            suffix += 1

    def __format_column(self, ws: Worksheet):
        for i, column in enumerate(ws.iter_cols(), start=1):
            max_length = 0
            for cell in column:
                value = str(cell.value) if cell.value is not None else ''
                line_max = max((len(line) for line in value.split('\n')), default=0)
                if line_max > max_length:
                    max_length = line_max
            width = max(_MIN_COL_WIDTH, min(_MAX_COL_WIDTH, max_length + 2))
            ws.column_dimensions[get_column_letter(i)].width = width

    def __format_row(self, ws: Worksheet):
        header_fill = PatternFill(start_color='1F497D', end_color='1F497D', fill_type='solid')
        for i, row in enumerate(ws.iter_rows(), start=1):
            max_line = 0
            for cell in row:
                value = str(cell.value) if cell.value is not None else ''
                lines = value.count('\n') + 1
                if lines > max_line:
                    max_line = lines
                if i == 1:
                    cell.font = Font(size=12, color='FFFFFF', bold=True)
                    cell.fill = header_fill
                    cell.alignment = Alignment(wrapText=True, horizontal='center', vertical='center')
                else:
                    cell.font = Font(size=11)
                    cell.alignment = Alignment(wrapText=True, horizontal='left', vertical='center')
                    if isinstance(cell.value, (int, float)) and not isinstance(cell.value, bool):
                        cell.number_format = '#,##0'
            ws.row_dimensions[i].height = 18 if i == 1 else max(18, 16 * max_line)

    def __apply_filters_and_freeze(self, ws: Worksheet) -> None:
        if ws.max_row < 1 or ws.max_column < 1:
            return
        last_col_letter = get_column_letter(ws.max_column)
        ws.auto_filter.ref = '{}1:{}{}'.format('A', last_col_letter, ws.max_row)
        ws.freeze_panes = 'A2'

    def __colour_rating_column(self, ws: Worksheet, header: list[str]) -> None:
        try:
            rating_col = None
            for col in range(1, ws.max_column + 1):
                if ws.cell(row=1, column=col).value == 'Rule Rating':
                    rating_col = col
                    break
            if rating_col is None:
                return
            for row in range(2, ws.max_row + 1):
                cell = ws.cell(row=row, column=rating_col)
                rating = (cell.value or '').strip() if isinstance(cell.value, str) else cell.value
                fill = _RATING_FILLS.get(rating)
                fg = _RATING_FONT_COLOURS.get(rating)
                if fill is not None:
                    cell.fill = fill
                if fg is not None:
                    cell.font = Font(size=11, color=fg, bold=True)
                cell.alignment = Alignment(horizontal='center', vertical='center')
        except Exception:  # noqa: BLE001
            return
