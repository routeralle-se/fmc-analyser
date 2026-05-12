"""Tests for tolerating malformed FMC literal values.

FMC has been observed to emit IP literals with trailing/surrounding whitespace
(e.g. '10.134.6.164 ') and similar bulk-import noise. These tests guard the
models and the Builder against those cases:
  * whitespace is stripped at construction,
  * a totally invalid literal does not crash the whole analysis — the entry
    is dropped with a warning to stderr.
"""
import io
import os
import sys
import unittest
from contextlib import redirect_stderr

parent_dir = os.path.dirname(os.path.realpath(__file__))
pparent_dir = os.path.abspath(os.path.join(parent_dir, os.pardir))
sys.path.append(pparent_dir)

from logic.builder_logic import Builder
from models.fqdn_object import FQDNObject
from models.host import Host
from models.network import Network
from models.range import Range


class TestWhitespaceTolerance(unittest.TestCase):
    def test_host_strips_trailing_space(self):
        # Regression for: AddrFormatError: invalid IPNetwork '10.134.6.164 '
        host = Host('1', 'h', '10.134.6.164 ')
        self.assertEqual(host.get_size(), 1)
        self.assertEqual(str(host.value.ip), '10.134.6.164')

    def test_host_strips_leading_and_trailing_space(self):
        host = Host('1', 'h', '  10.134.6.164  ')
        self.assertEqual(str(host.value.ip), '10.134.6.164')

    def test_network_strips_trailing_space(self):
        net = Network('1', 'n', '10.0.0.0/24 ')
        self.assertEqual(net.get_size(), 256)

    def test_range_tolerates_spaces_around_dash(self):
        rng = Range('1', 'r', '192.168.0.1 - 192.168.0.10')
        self.assertEqual(rng.get_size(), 10)

    def test_range_tolerates_canonical_dash_form(self):
        # The legacy form must still work too.
        rng = Range('1', 'r', '192.168.0.1-192.168.0.10')
        self.assertEqual(rng.get_size(), 10)

    def test_fqdn_strips_whitespace(self):
        obj = FQDNObject('1', 'x', '  web.corp.example.com  ')
        self.assertEqual(obj.raw_value, 'web.corp.example.com')


class _FakeFMCLoader:
    """Minimal stand-in carrying just enough to exercise __create_network paths."""

    def __init__(self, items_by_collection):
        self.protocol_port_objs = {'items': []}
        self.port_obj_groups = {'items': []}
        self.networks = items_by_collection.get('networks', {'items': []})
        self.network_groups = items_by_collection.get('network_groups', {'items': []})
        self.continents = {'items': []}
        self.countries = {'items': []}
        self.geolocations = {'items': []}
        self.access_policies = items_by_collection.get('access_policies', {'items': []})
        self.access_rules = items_by_collection.get('access_rules', {})


class TestBuilderSkipsMalformed(unittest.TestCase):
    def test_builder_warns_and_skips_invalid_literal(self):
        # A rule literal with a truly invalid IP must NOT crash the build.
        items = {
            'networks': {'items': [
                {'id': 'n-ok', 'name': 'ok-net', 'value': '10.0.0.0/24', 'type': 'Network'},
            ]},
            'access_policies': {'items': [{'id': 'acp-1', 'name': 'P'}]},
            'access_rules': {
                'P': {'items': [
                    {
                        'id': 'r-bad', 'name': 'rule_with_bad_literal',
                        'action': 'ALLOW', 'enabled': True,
                        'sourceNetworks': {
                            'literals': [
                                {'type': 'Host', 'value': 'this-is-not-an-ip'},
                                {'type': 'Host', 'value': '10.10.10.10 '},
                            ],
                        },
                    },
                ]},
            },
        }
        buf = io.StringIO()
        with redirect_stderr(buf):
            builder = Builder(_FakeFMCLoader(items))
        # Build must succeed.
        rule = builder.policies[0].rules[0]
        # The malformed literal is dropped; the trailing-space one is kept.
        self.assertEqual(len(rule.source_networks), 1)
        self.assertEqual(str(rule.source_networks[0].value.ip), '10.10.10.10')
        # And we logged a warning so the operator notices.
        stderr_text = buf.getvalue()
        self.assertIn('skipping malformed network entry', stderr_text)
        self.assertIn('this-is-not-an-ip', stderr_text)

    def test_builder_skips_invalid_top_level_network(self):
        items = {
            'networks': {'items': [
                {'id': 'n-bad', 'name': 'bad', 'value': 'not-an-ip', 'type': 'Network'},
                {'id': 'n-ok', 'name': 'ok', 'value': '10.0.0.0/24 ', 'type': 'Network'},
            ]},
        }
        buf = io.StringIO()
        with redirect_stderr(buf):
            builder = Builder(_FakeFMCLoader(items))
        # Bad entry skipped; whitespace-only-noise entry kept.
        self.assertNotIn('n-bad', builder.network_objs)
        self.assertIn('n-ok', builder.network_objs)


if __name__ == '__main__':
    unittest.main()
