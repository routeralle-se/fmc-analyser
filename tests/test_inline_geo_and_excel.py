"""Tests for two recent fixes.

1. FMC can place geo references (Country/Continent/Geolocation) directly
   inside a rule's ``sourceNetworks`` / ``destinationNetworks`` rather than
   the dedicated geolocations field. The Builder must route these to the
   rule's geolocation list instead of dropping them.

2. Excel sheet names have hard constraints (31-char limit; certain characters
   forbidden). The Export class must sanitize them so the resulting workbook
   opens without "file has an issue" complaints.
"""
import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr

parent_dir = os.path.dirname(os.path.realpath(__file__))
pparent_dir = os.path.abspath(os.path.join(parent_dir, os.pardir))
sys.path.append(pparent_dir)

from logic.builder_logic import Builder
from logic.excel_export import Export


class _FakeFMCLoader:
    def __init__(self, items):
        self.protocol_port_objs = {'items': []}
        self.port_obj_groups = {'items': []}
        self.networks = items.get('networks', {'items': []})
        self.network_groups = items.get('network_groups', {'items': []})
        self.continents = items.get('continents', {'items': []})
        self.countries = items.get('countries', {'items': []})
        self.geolocations = items.get('geolocations', {'items': []})
        self.access_policies = items.get('access_policies', {'items': []})
        self.access_rules = items.get('access_rules', {})


class TestInlineGeoInNetworks(unittest.TestCase):
    def setUp(self):
        # Country '643' (Russia, ISO 3166 numeric), Continent 'cont-eu', and a
        # custom Geolocation are pulled both via the dedicated catalogue
        # endpoints and inline in the rule's networks fields.
        self.items = {
            'networks': {'items': [
                {'id': 'n-1', 'name': 'web-net', 'value': '10.0.0.0/24', 'type': 'Network'},
            ]},
            'countries': {'items': [
                {'id': '643', 'name': 'Russia', 'iso2': 'RU', 'iso3': 'RUS'},
            ]},
            'continents': {'items': [
                {'id': 'cont-eu', 'name': 'Europe', 'countries': []},
            ]},
            'geolocations': {'items': [
                {'id': 'ffffffff-3847-2947-1294-000000000005', 'name': 'EU+Friends',
                 'continents': {'objects': [{'id': 'cont-eu', 'name': 'Europe'}]},
                 'countries': {'objects': []}},
            ]},
            'access_policies': {'items': [{'id': 'acp-1', 'name': 'Test_ACP'}]},
            'access_rules': {
                'Test_ACP': {'items': [
                    {
                        'id': 'r-mix', 'name': 'mixed_net_and_geo',
                        'action': 'ALLOW', 'enabled': True,
                        # Geos embedded INSIDE sourceNetworks — the case from
                        # the user's traceback.
                        'sourceNetworks': {'objects': [
                            {'id': '643', 'name': 'Russia', 'type': 'Country'},
                            {'id': 'cont-eu', 'name': 'Europe', 'type': 'Continent'},
                        ]},
                        'destinationNetworks': {'objects': [
                            {'id': 'n-1', 'name': 'web-net', 'type': 'Network'},
                            {'id': 'ffffffff-3847-2947-1294-000000000005',
                             'name': 'EU+Friends', 'type': 'Geolocation'},
                        ]},
                    },
                ]},
            },
        }

    def test_inline_country_in_source_networks_routes_to_geolocations(self):
        buf = io.StringIO()
        with redirect_stderr(buf):
            builder = Builder(_FakeFMCLoader(self.items))
        rule = builder.policies[0].rules[0]
        # The Country was NOT lost — it landed on source_geolocations.
        names = {g.name for g in rule.source_geolocations}
        types = {g.geo_type for g in rule.source_geolocations}
        self.assertIn('Russia', names)
        self.assertIn('Country', types)
        # And it is NOT on source_networks (where it would crash later).
        self.assertEqual(rule.source_networks, [])
        # No warning was emitted for these recognised geo types.
        self.assertNotIn('unknown network entry type', buf.getvalue())

    def test_inline_continent_in_source_networks_routes_to_geolocations(self):
        builder = Builder(_FakeFMCLoader(self.items))
        rule = builder.policies[0].rules[0]
        types_and_names = {(g.geo_type, g.name) for g in rule.source_geolocations}
        self.assertIn(('Continent', 'Europe'), types_and_names)

    def test_inline_geolocation_in_destination_networks_routes(self):
        builder = Builder(_FakeFMCLoader(self.items))
        rule = builder.policies[0].rules[0]
        # web-net stayed on destination_networks; EU+Friends moved to geos.
        self.assertEqual([n.name for n in rule.destination_networks], ['web-net'])
        types_and_names = {(g.geo_type, g.name) for g in rule.destination_geolocations}
        self.assertIn(('Geolocation', 'EU+Friends'), types_and_names)

    def test_dedup_when_geo_appears_in_both_fields(self):
        # If the same Country appears in BOTH sourceNetworks AND sourceGeolocations,
        # it should only show up once on the rule.
        items = dict(self.items)
        items['access_rules'] = {
            'Test_ACP': {'items': [
                {
                    'id': 'r-dup', 'name': 'dup_geo', 'action': 'ALLOW', 'enabled': True,
                    'sourceNetworks': {'objects': [
                        {'id': '643', 'name': 'Russia', 'type': 'Country'},
                    ]},
                    'sourceGeolocations': {'objects': [
                        {'id': '643', 'name': 'Russia', 'type': 'Country'},
                    ]},
                },
            ]},
        }
        builder = Builder(_FakeFMCLoader(items))
        rule = builder.policies[0].rules[0]
        russia = [g for g in rule.source_geolocations if g.name == 'Russia']
        self.assertEqual(len(russia), 1)


class TestSanitizeSheetName(unittest.TestCase):
    def setUp(self):
        self.exp = Export()

    def test_short_clean_name_passes_through(self):
        self.assertEqual(self.exp.sanitize_sheet_name('ports'), 'ports')

    def test_long_name_truncated_to_31(self):
        raw = 'access_rules_of_FMC_Internal_Access_Control_Policy'
        out = self.exp.sanitize_sheet_name(raw)
        self.assertLessEqual(len(out), 31)
        self.assertTrue(out.startswith('access_rules_of_FMC_'))

    def test_forbidden_chars_replaced(self):
        raw = 'ACP/with\\bad?chars*[and]:more'
        out = self.exp.sanitize_sheet_name(raw)
        for ch in '/\\?*[]:':
            self.assertNotIn(ch, out)

    def test_empty_becomes_default(self):
        self.assertEqual(self.exp.sanitize_sheet_name(''), 'Sheet')
        self.assertEqual(self.exp.sanitize_sheet_name(None), 'Sheet')

    def test_unique_within_workbook_suffixes_collisions(self):
        # Two policy names that sanitize to the same 31-char string get
        # different suffixes so Excel doesn't reject the workbook.
        long_a = 'access_rules_of_Very_Long_Policy_Name_One'
        long_b = 'access_rules_of_Very_Long_Policy_Name_Two'
        with tempfile.TemporaryDirectory() as tmp:
            fpath = os.path.join(tmp, 'final.xlsx')
            n1 = self.exp._unique_sheet_name(fpath, long_a)
            n2 = self.exp._unique_sheet_name(fpath, long_b)
            self.assertNotEqual(n1, n2)
            self.assertLessEqual(len(n1), 31)
            self.assertLessEqual(len(n2), 31)
            # Second one should end in a '_<n>' suffix.
            self.assertRegex(n2, r'_\d+$')

    def test_end_to_end_export_with_long_name_produces_openable_file(self):
        # Sanity check: write an actual xlsx and re-open it with openpyxl.
        with tempfile.TemporaryDirectory() as tmp:
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                exp = Export()
                exp.export_to_excel(
                    data=[('rule1', 'allow', True)],
                    header=['Name', 'Action', 'Enabled'],
                    dir='out',
                    file_name='final.xlsx',
                    sheet_name='access_rules_of_Some_Really_Long_Policy_Name_That_Overflows',
                )
                out_path = os.path.join(tmp, 'out', 'final.xlsx')
                self.assertTrue(os.path.exists(out_path))
                import openpyxl  # noqa: PLC0415
                wb = openpyxl.load_workbook(out_path)
                # Every sheet name must be <= 31 chars.
                for name in wb.sheetnames:
                    self.assertLessEqual(len(name), 31)
                wb.close()
            finally:
                os.chdir(cwd)


if __name__ == '__main__':
    unittest.main()
