"""End-to-end Builder parse test using a hand-rolled FMC 7.6-shaped payload.

This skips the network entirely — we feed Builder a stand-in FMCLoader whose
attributes mimic what fmcapi.*.get() returns. The goal is to prove that:
  * a rule with ONLY geolocations (no networks) parses without crashing,
  * the geolocations land on the AccessRule, and
  * the export tuple has the new geolocation columns populated.
"""
import os
import sys
import tempfile
import unittest

parent_dir = os.path.dirname(os.path.realpath(__file__))
pparent_dir = os.path.abspath(os.path.join(parent_dir, os.pardir))
sys.path.append(pparent_dir)

from logic.builder_logic import Builder
from logic.export_data_logic import Data


class FakeFMCLoader:
    """Stand-in for FMCLoader carrying canned FMC-shaped dicts."""

    def __init__(self):
        self.protocol_port_objs = {'items': [
            {'id': 'p1', 'name': 'HTTP', 'protocol': 'TCP', 'port': '80', 'type': 'ProtocolPortObject'},
        ]}
        self.port_obj_groups = {'items': []}
        self.networks = {'items': [
            {'id': 'n1', 'name': 'web-net', 'value': '10.0.0.0/24', 'type': 'Network'},
        ]}
        self.network_groups = {'items': []}
        self.continents = {'items': [
            {'id': 'cont-eu', 'name': 'Europe', 'countries': [
                {'id': 'c-se', 'name': 'Sweden', 'iso2': 'SE', 'iso3': 'SWE'},
            ]},
        ]}
        self.countries = {'items': [
            {'id': 'c-se', 'name': 'Sweden', 'iso2': 'SE', 'iso3': 'SWE', 'continent': 'Europe'},
        ]}
        self.geolocations = {'items': [
            {
                'id': 'geo-1', 'name': 'EuropeOnly',
                'continents': {'objects': [{'id': 'cont-eu', 'name': 'Europe'}]},
                'countries': {'objects': []},
            },
        ]}
        self.access_policies = {'items': [
            {'id': 'acp-1', 'name': 'Test_ACP'},
        ]}
        self.access_rules = {
            'Test_ACP': {'items': [
                # Geo-only rule: no networks, only geolocation references.
                {
                    'id': 'r-geo', 'name': 'allow_from_sweden', 'action': 'ALLOW', 'enabled': True,
                    'sourceGeolocations': {'objects': [
                        {'id': 'c-se', 'name': 'Sweden', 'type': 'Country'},
                    ]},
                    'destinationGeolocations': {'objects': [
                        {'id': 'geo-1', 'name': 'EuropeOnly', 'type': 'Geolocation'},
                    ]},
                },
                # Legacy rule: networks, no geo.
                {
                    'id': 'r-net', 'name': 'allow_to_web', 'action': 'ALLOW', 'enabled': True,
                    'destinationNetworks': {'objects': [{'id': 'n1', 'type': 'Network'}]},
                    'destinationPorts': {'objects': [{'id': 'p1', 'type': 'ProtocolPortObject'}]},
                },
            ]},
        }


class TestBuilderGeolocation(unittest.TestCase):
    def setUp(self):
        self.builder = Builder(FakeFMCLoader())

    def test_continents_built(self):
        self.assertIn('cont-eu', self.builder.continents)
        self.assertEqual(self.builder.continents['cont-eu'].name, 'Europe')

    def test_countries_built(self):
        self.assertIn('c-se', self.builder.countries)
        self.assertEqual(self.builder.countries['c-se'].iso2, 'SE')

    def test_custom_geolocations_built(self):
        self.assertIn('geo-1', self.builder.geolocations)
        geo = self.builder.geolocations['geo-1']
        self.assertEqual(geo.name, 'EuropeOnly')
        self.assertEqual(len(geo.continents), 1)

    def test_geo_only_rule_parsed(self):
        policy = self.builder.policies[0]
        rule = next(r for r in policy.rules if r.name == 'allow_from_sweden')
        self.assertEqual(rule.source_networks, [])
        self.assertEqual(rule.destination_networks, [])
        self.assertEqual(len(rule.source_geolocations), 1)
        self.assertEqual(rule.source_geolocations[0].name, 'Sweden')
        self.assertEqual(len(rule.destination_geolocations), 1)
        self.assertEqual(rule.destination_geolocations[0].geo_type, 'Geolocation')

    def test_legacy_rule_still_parses(self):
        policy = self.builder.policies[0]
        rule = next(r for r in policy.rules if r.name == 'allow_to_web')
        self.assertEqual(len(rule.destination_networks), 1)
        self.assertEqual(rule.destination_networks[0].name, 'web-net')
        self.assertEqual(rule.source_geolocations, [])

    def test_export_tuple_has_geolocation_columns(self):
        # Write the project's config.yml to a temp file the Data() ctor can read.
        cfg_src = os.path.join(pparent_dir, 'config.yml')
        with open(cfg_src, encoding='utf-8') as f:
            cfg_text = f.read()
        with tempfile.NamedTemporaryFile('w', suffix='.yml', delete=False) as tmp:
            tmp.write(cfg_text)
            tmp_path = tmp.name
        try:
            data = Data(self.builder, tmp_path)
        finally:
            os.unlink(tmp_path)

        rows = data.access_rules_data['Test_ACP']
        # Column layout after adding the Position column (see access_rule_header):
        #   0 Rule Rating, 1 Risk Score, 2 Needs Review, 3 Position,
        #   4 Name, 5 Action, 6 Enabled,
        #   7 Hit Count, 8 Last Hit, 9 Hit Status,
        #   10 Source Zones, 11 Destination Zones,
        #   12 Source Networks, 13 Source Geolocations, 14 Source Ports,
        #   15 Destination Networks, 16 Destination Geolocations, ...
        geo_row = next(r for r in rows if r[4] == 'allow_from_sweden')
        self.assertIn('Country:Sweden', geo_row[13])
        self.assertIn('Geolocation:EuropeOnly', geo_row[16])
        # Source Networks column should call out the geo restriction explicitly.
        self.assertEqual(geo_row[12], 'Any IP (geo-restricted)')


if __name__ == '__main__':
    unittest.main()
