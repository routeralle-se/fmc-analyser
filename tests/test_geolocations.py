"""Tests for the geolocation-aware access rule behaviour.

The legacy code path treats any rule with empty source/destination networks as
"Any" and flags it HIGH-risk by mask-based static/dynamic risk. With geolocation
support we expect a rule that has empty networks but a non-empty geolocation
list to NOT be flagged HIGH by network-size heuristics.
"""
import os
import sys
import unittest

# Make the project root importable so we can run this file standalone.
parent_dir = os.path.dirname(os.path.realpath(__file__))
pparent_dir = os.path.abspath(os.path.join(parent_dir, os.pardir))
sys.path.append(pparent_dir)

from models.access_rule import AccessRule
from models.continent import Continent
from models.country import Country
from models.geolocation import Geolocation
from models.network import Network


class TestGeolocationRules(unittest.TestCase):
    def setUp(self) -> None:
        self.sweden = Country('c-se', 'Sweden', 'SE', 'SWE', 'Europe')
        self.europe = Continent('cont-eu', 'Europe')
        self.custom_geo = Geolocation('geo-1', 'EU+Sweden', [self.europe], [self.sweden])

        self.geo_only_rule = AccessRule(
            id='g0', name='geo_only', action='allow', enabled='True',
            source_networks=[], source_zones=['Inside'], source_ports=[],
            destination_networks=[], destination_zones=['Outside'], destination_ports=[],
            source_geolocations=[self.sweden],
            destination_geolocations=[self.europe, self.custom_geo],
        )
        self.any_rule = AccessRule(
            id='any0', name='any_rule', action='allow', enabled='True',
            source_networks=[], source_zones=['Inside'], source_ports=[],
            destination_networks=[], destination_zones=['Outside'], destination_ports=[],
        )
        self.mixed_rule = AccessRule(
            id='m0', name='mixed', action='allow', enabled='True',
            source_networks=[Network('n1', 'net1', '10.0.0.0/24')],
            source_zones=['Inside'], source_ports=[],
            destination_networks=[], destination_zones=['Outside'], destination_ports=[],
            destination_geolocations=[self.sweden],
        )

    def test_geo_only_rule_is_not_any(self):
        self.assertTrue(self.geo_only_rule.has_source_geolocation())
        self.assertTrue(self.geo_only_rule.has_destination_geolocation())

    def test_geo_only_rule_not_high_risk_on_static_src(self):
        # Empty source networks but a geolocation restriction -> NONE, not HIGH.
        risk = self.geo_only_rule.risk_category_by_src_network_static(
            {'HIGH': '/16', 'MEDIUM': '/19', 'LOW': '/21'},
        )
        self.assertEqual(risk, 'NONE')

    def test_geo_only_rule_not_high_risk_on_dynamic_src(self):
        risk = self.geo_only_rule.risk_category_by_source_network_dynamic(
            1000, {'HIGH': 10, 'MEDIUM': 5, 'LOW': 3},
        )
        self.assertEqual(risk, 'NONE')

    def test_geo_only_rule_not_high_risk_on_static_dst(self):
        risk = self.geo_only_rule.risk_category_by_dst_network_static(
            {'HIGH': '/22', 'MEDIUM': '/24', 'LOW': '/28'},
        )
        self.assertEqual(risk, 'NONE')

    def test_geo_only_rule_not_high_risk_on_dynamic_dst(self):
        risk = self.geo_only_rule.risk_category_by_dst_network_dynamic(
            60, {'HIGH': 10, 'MEDIUM': 5, 'LOW': 3},
        )
        self.assertEqual(risk, 'NONE')

    def test_truly_any_rule_still_high_risk(self):
        # No networks AND no geolocations -> still flagged HIGH (regression guard).
        risk_src = self.any_rule.risk_category_by_src_network_static(
            {'HIGH': '/16', 'MEDIUM': '/19', 'LOW': '/21'},
        )
        risk_dst = self.any_rule.risk_category_by_dst_network_static(
            {'HIGH': '/22', 'MEDIUM': '/24', 'LOW': '/28'},
        )
        self.assertEqual(risk_src, 'HIGH')
        self.assertEqual(risk_dst, 'HIGH')

    def test_mixed_rule_keeps_network_risk_on_filled_side(self):
        # Source has a network: behave like the legacy network-mask rules.
        # Destination is empty but geolocation-restricted: not HIGH.
        risk_dst = self.mixed_rule.risk_category_by_dst_network_static(
            {'HIGH': '/22', 'MEDIUM': '/24', 'LOW': '/28'},
        )
        self.assertEqual(risk_dst, 'NONE')

    def test_geo_object_equality_uses_id(self):
        # Two Country instances with the same id should compare equal.
        a = Country('c-se', 'Sweden')
        b = Country('c-se', 'Sweden')
        self.assertEqual(a, b)

    def test_rule_equality_considers_geolocations(self):
        # Same in every other respect but different geos -> not equal.
        r1 = AccessRule(
            id='r1', name='r1', action='allow', enabled='True',
            source_networks=[], source_zones=['Z'], source_ports=[],
            destination_networks=[], destination_zones=['Z'], destination_ports=[],
            source_geolocations=[self.sweden],
        )
        r2 = AccessRule(
            id='r2', name='r2', action='allow', enabled='True',
            source_networks=[], source_zones=['Z'], source_ports=[],
            destination_networks=[], destination_zones=['Z'], destination_ports=[],
            source_geolocations=[Country('c-no', 'Norway')],
        )
        self.assertNotEqual(r1, r2)


if __name__ == '__main__':
    unittest.main()
