"""Tests for the Position column.

FMC returns access rules in evaluation order; we surface that order as a
1-based 'Position' column so a reader can re-sort the sheet by policy order
via Excel's auto-filter (in addition to the default risk-first sort).
"""
import os
import sys
import unittest

parent_dir = os.path.dirname(os.path.realpath(__file__))
pparent_dir = os.path.abspath(os.path.join(parent_dir, os.pardir))
sys.path.append(pparent_dir)

from logic.builder_logic import Builder
from logic.excel_export import Export
from logic.export_data_logic import Data


class _FakeFMCLoader:
    """Minimal payload — what matters is the rule order in 'items'."""

    def __init__(self):
        self.protocol_port_objs = {'items': []}
        self.port_obj_groups = {'items': []}
        self.networks = {'items': [
            {'id': 'n1', 'name': 'web', 'value': '10.0.0.0/24', 'type': 'Network'},
        ]}
        self.network_groups = {'items': []}
        self.continents = {'items': []}
        self.countries = {'items': []}
        self.geolocations = {'items': []}
        self.access_policies = {'items': [{'id': 'acp-1', 'name': 'P1'}]}
        # Three rules in deliberate evaluation order.
        self.access_rules = {
            'P1': {'items': [
                {'id': 'r1', 'name': 'first',  'action': 'ALLOW', 'enabled': True,
                 'destinationNetworks': {'objects': [{'id': 'n1', 'type': 'Network'}]}},
                {'id': 'r2', 'name': 'second', 'action': 'ALLOW', 'enabled': True,
                 'destinationNetworks': {'objects': [{'id': 'n1', 'type': 'Network'}]}},
                {'id': 'r3', 'name': 'third',  'action': 'ALLOW', 'enabled': True,
                 'destinationNetworks': {'objects': [{'id': 'n1', 'type': 'Network'}]}},
            ]},
        }
        self.hit_counts = {}


class TestPositionPopulated(unittest.TestCase):
    def setUp(self):
        cfg = os.path.join(pparent_dir, 'config.yml')
        self.builder = Builder(_FakeFMCLoader())
        self.data = Data(self.builder, cfg)

    def test_builder_assigns_1_based_positions_in_fmc_order(self):
        rules = self.builder.policies[0].rules
        # Rules come out of the Builder in FMC's evaluation order, each
        # with a position attribute matching its index+1.
        positions_by_name = {r.name: r.position for r in rules}
        self.assertEqual(positions_by_name, {'first': 1, 'second': 2, 'third': 3})

    def test_export_row_has_position_at_index_3(self):
        # Header order (see Export.access_rule_header):
        #   0 Rule Rating, 1 Risk Score, 2 Needs Review,
        #   3 Position, 4 Name, 5 Action, 6 Enabled, ...
        rows = self.data.access_rules_data['P1']
        by_name = {r[4]: r for r in rows}
        self.assertEqual(by_name['first'][3], 1)
        self.assertEqual(by_name['second'][3], 2)
        self.assertEqual(by_name['third'][3], 3)

    def test_position_column_exists_in_header(self):
        header = Export().access_rule_header
        self.assertIn('Position', header)
        # And it sits at index 3 (so the export tuple line up).
        self.assertEqual(header[3], 'Position')

    def test_default_sort_does_not_clobber_position_values(self):
        # The default sort is by (needs_review, score desc, name); it must
        # not alter the Position cell values themselves.
        rows = self.data.access_rules_data['P1']
        positions = sorted(r[3] for r in rows)
        self.assertEqual(positions, [1, 2, 3])


if __name__ == '__main__':
    unittest.main()
