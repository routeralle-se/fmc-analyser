"""Tests for the per-rule hit-count plumbing.

We exercise the rule-level aggregation, the AccessRule status/iso helpers,
and the Builder threading of pre-aggregated hit data onto rules. We do NOT
contact a real FMC — the FMCLoader's hit_counts dict is fed directly into a
fake loader.
"""
import datetime as _dt
import os
import sys
import tempfile
import unittest

parent_dir = os.path.dirname(os.path.realpath(__file__))
pparent_dir = os.path.abspath(os.path.join(parent_dir, os.pardir))
sys.path.append(pparent_dir)

from logic.builder_logic import Builder
from logic.export_data_logic import Data
from logic.fmc_loader import FMCLoader
from models.access_rule import AccessRule


class TestAccessRuleHitHelpers(unittest.TestCase):
    def _rule(self, **kwargs):
        defaults = dict(
            id='r1', name='r', action='ALLOW', enabled=True,
            source_networks=[], source_zones=[], source_ports=[],
            destination_networks=[], destination_zones=[], destination_ports=[],
        )
        defaults.update(kwargs)
        return AccessRule(**defaults)

    def test_hit_status_na_when_no_data(self):
        # hit_data_available=False -> N/A (not "Unused"); important because
        # "no data" and "zero hits" mean very different things to a reviewer.
        r = self._rule()
        self.assertEqual(r.hit_status(), 'N/A')

    def test_hit_status_unused_with_zero_hits(self):
        r = self._rule(hit_data_available=True, hit_count=0)
        self.assertEqual(r.hit_status(), 'Unused')

    def test_hit_status_used_with_positive_hits(self):
        r = self._rule(hit_data_available=True, hit_count=42)
        self.assertEqual(r.hit_status(), 'Used')

    def test_last_hit_iso_formats_epoch_ms(self):
        # 2026-05-01 00:00:00 UTC = 1777593600000 ms (approximately, this is
        # local-timezone-dependent in our impl; check we get *something*
        # that starts with 2026-).
        ts_ms = int(_dt.datetime(2026, 5, 1, 12, 0).timestamp() * 1000)
        r = self._rule(hit_data_available=True, hit_count=1, last_hit_ts=ts_ms)
        self.assertTrue(r.last_hit_iso().startswith('2026-'))

    def test_last_hit_iso_empty_when_none(self):
        r = self._rule(hit_data_available=True, hit_count=0)
        self.assertEqual(r.last_hit_iso(), '')


class TestHitCountAggregation(unittest.TestCase):
    """The private __merge_hit_count helper folds device-level items together."""

    def test_aggregates_across_two_devices(self):
        per_rule: dict = {}
        FMCLoader._FMCLoader__merge_hit_count(  # noqa: SLF001
            per_rule,
            {'rule': {'id': 'r1'}, 'hitCount': 5,
             'firstHitTimeStamp': 1000, 'lastHitTimeStamp': 2000},
            'device-a',
        )
        FMCLoader._FMCLoader__merge_hit_count(  # noqa: SLF001
            per_rule,
            {'rule': {'id': 'r1'}, 'hitCount': 7,
             'firstHitTimeStamp': 500, 'lastHitTimeStamp': 3000},
            'device-b',
        )
        self.assertEqual(per_rule['r1']['hit_count'], 12)
        self.assertEqual(per_rule['r1']['last_hit_ts'], 3000)   # max
        self.assertEqual(per_rule['r1']['first_hit_ts'], 500)   # min
        self.assertEqual(sorted(per_rule['r1']['devices']), ['device-a', 'device-b'])

    def test_device_with_zero_hits_not_listed_in_devices(self):
        per_rule: dict = {}
        FMCLoader._FMCLoader__merge_hit_count(  # noqa: SLF001
            per_rule,
            {'rule': {'id': 'r1'}, 'hitCount': 0,
             'firstHitTimeStamp': None, 'lastHitTimeStamp': None},
            'device-quiet',
        )
        # data_available is still True (we DID get a response), but the
        # device isn't listed because it didn't actually hit.
        self.assertTrue(per_rule['r1']['available'])
        self.assertEqual(per_rule['r1']['hit_count'], 0)
        self.assertEqual(per_rule['r1']['devices'], [])

    def test_iso_timestamp_strings_are_parsed(self):
        per_rule: dict = {}
        FMCLoader._FMCLoader__merge_hit_count(  # noqa: SLF001
            per_rule,
            {'rule': {'id': 'r1'}, 'hitCount': 1,
             'lastHitTimeStamp': '2026-05-12T10:00:00Z'},
            'device-a',
        )
        self.assertIsNotNone(per_rule['r1']['last_hit_ts'])
        # Sanity-check the year by round-tripping.
        from datetime import datetime
        dt = datetime.fromtimestamp(per_rule['r1']['last_hit_ts'] / 1000)
        self.assertEqual(dt.year, 2026)


class _FakeFMCLoader:
    """Carries a pre-populated hit_counts dict for end-to-end tests."""

    def __init__(self, hit_counts):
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
        self.access_rules = {
            'P1': {'items': [
                {'id': 'r-active', 'name': 'rule_active', 'action': 'ALLOW', 'enabled': True,
                 'destinationNetworks': {'objects': [{'id': 'n1', 'type': 'Network'}]}},
                {'id': 'r-quiet', 'name': 'rule_quiet', 'action': 'ALLOW', 'enabled': True,
                 'destinationNetworks': {'objects': [{'id': 'n1', 'type': 'Network'}]}},
                {'id': 'r-unknown', 'name': 'rule_unknown', 'action': 'ALLOW', 'enabled': True,
                 'destinationNetworks': {'objects': [{'id': 'n1', 'type': 'Network'}]}},
            ]},
        }
        self.hit_counts = hit_counts


class TestBuilderThreadsHitCountsOntoRules(unittest.TestCase):
    def test_rules_pick_up_their_hit_counts(self):
        hit_counts = {
            'acp-1': {
                'r-active': {'hit_count': 123, 'last_hit_ts': 1_700_000_000_000,
                             'first_hit_ts': 1_600_000_000_000,
                             'devices': ['fw-a', 'fw-b'], 'available': True},
                'r-quiet':  {'hit_count': 0, 'last_hit_ts': None, 'first_hit_ts': None,
                             'devices': [], 'available': True},
                # r-unknown is absent → no hit data
            },
        }
        builder = Builder(_FakeFMCLoader(hit_counts))
        rules = {r.name: r for r in builder.policies[0].rules}

        self.assertEqual(rules['rule_active'].hit_count, 123)
        self.assertEqual(rules['rule_active'].hit_status(), 'Used')
        self.assertEqual(sorted(rules['rule_active'].hit_devices), ['fw-a', 'fw-b'])

        self.assertEqual(rules['rule_quiet'].hit_count, 0)
        self.assertEqual(rules['rule_quiet'].hit_status(), 'Unused')

        # No data was reported for r-unknown → N/A (distinct from Unused).
        self.assertFalse(rules['rule_unknown'].hit_data_available)
        self.assertEqual(rules['rule_unknown'].hit_status(), 'N/A')


class TestExportTupleHasHitCounts(unittest.TestCase):
    def test_export_row_contains_hit_columns(self):
        hit_counts = {
            'acp-1': {
                'r-active': {'hit_count': 99, 'last_hit_ts': 1_700_000_000_000,
                             'first_hit_ts': None, 'devices': ['fw-a'], 'available': True},
                'r-quiet':  {'hit_count': 0, 'last_hit_ts': None,
                             'first_hit_ts': None, 'devices': [], 'available': True},
            },
        }
        builder = Builder(_FakeFMCLoader(hit_counts))
        cfg = os.path.join(pparent_dir, 'config.yml')
        data = Data(builder, cfg)
        rows = data.access_rules_data['P1']
        # Row tuple indices match the access_rule_header in excel_export.py:
        #   3 = Position, 4 = Name, 7 = Hit Count, 8 = Last Hit, 9 = Hit Status
        by_name = {r[4]: r for r in rows}
        self.assertEqual(by_name['rule_active'][7], 99)
        self.assertEqual(by_name['rule_active'][9], 'Used')
        self.assertEqual(by_name['rule_quiet'][7], 0)
        self.assertEqual(by_name['rule_quiet'][9], 'Unused')
        self.assertEqual(by_name['rule_unknown'][7], '')      # blank for N/A
        self.assertEqual(by_name['rule_unknown'][9], 'N/A')


if __name__ == '__main__':
    unittest.main()
