"""Tests for the bare-hostname-tolerant FQDNObject.

FMC allows hostname-only FQDN objects when the device has a default domain
configured. The upstream python `fqdn` library, by contrast, rejects any value
without a dot — which used to crash the analyser during equality comparison.
These tests guard against regressions of that behaviour.
"""
import os
import sys
import unittest

parent_dir = os.path.dirname(os.path.realpath(__file__))
pparent_dir = os.path.abspath(os.path.join(parent_dir, os.pardir))
sys.path.append(pparent_dir)

from models.fqdn_object import FQDNObject
from models.host import Host
from models.network_group import NetworkGroup


class TestFQDNObject(unittest.TestCase):
    # ---- Construction ------------------------------------------------------
    def test_valid_fqdn_constructs_cleanly(self):
        obj = FQDNObject('1', 'web', 'web.corp.example.com')
        self.assertEqual(obj.raw_value, 'web.corp.example.com')
        self.assertIsNotNone(obj._fqdn)

    def test_bare_hostname_does_not_raise(self):
        # Pre-fix this would not raise at construction either (FQDN is lazy),
        # but later equality work would. Asserting construction succeeds is
        # still a useful baseline.
        obj = FQDNObject('1', 'sw1', 'swe-3337k3z')
        self.assertEqual(obj.raw_value, 'swe-3337k3z')
        # FQDN library could not validate the bare hostname.
        self.assertIsNone(obj._fqdn)

    def test_bare_hostname_eq_does_not_raise(self):
        # The crashing scenario from the user's traceback: equality on a
        # bare-hostname value used to raise ValueError from .absolute.
        a = FQDNObject('1', 'sw1', 'swe-3337k3z')
        b = FQDNObject('2', 'sw1b', 'swe-3337k3z')
        # Must not raise — and must compare equal (same canonical form).
        self.assertEqual(a, b)

    def test_canonical_is_lowercased_and_dot_trimmed(self):
        self.assertEqual(
            FQDNObject('1', 'a', 'Web.CORP.example.com.').canonical(),
            'web.corp.example.com',
        )
        self.assertEqual(
            FQDNObject('1', 'a', 'SWE-3337K3Z').canonical(),
            'swe-3337k3z',
        )

    # ---- default_domain qualification --------------------------------------
    def test_default_domain_qualifies_bare_hostname(self):
        obj = FQDNObject('1', 'sw1', 'swe-3337k3z', default_domain='corp.example.com')
        # Bare hostname now validates as a strict FQDN after the qualifier.
        self.assertIsNotNone(obj._fqdn)
        self.assertEqual(obj.canonical(), 'swe-3337k3z.corp.example.com')

    def test_default_domain_does_not_re_qualify_valid_fqdn(self):
        obj = FQDNObject(
            '1', 'web', 'web.corp.example.com',
            default_domain='other.example.com',
        )
        # Already a strict FQDN — the default domain MUST NOT be appended.
        self.assertEqual(obj.canonical(), 'web.corp.example.com')

    def test_bare_hostname_equals_qualified_when_default_domain_set(self):
        bare = FQDNObject('1', 'sw1', 'swe-3337k3z', default_domain='corp.example.com')
        qualified = FQDNObject('2', 'sw1b', 'swe-3337k3z.corp.example.com')
        self.assertEqual(bare, qualified)

    def test_str_value_is_safe_for_export(self):
        # The export logic does ``str(network.value)``. That must not raise
        # for either valid FQDNs or bare-hostname fallbacks.
        for raw in ('web.corp.example.com', 'swe-3337k3z'):
            obj = FQDNObject('1', 'x', raw)
            # str() of FQDN/string fallback should both succeed.
            self.assertIsInstance(str(obj.value), str)

    def test_eq_non_fqdn_returns_false(self):
        self.assertFalse(FQDNObject('1', 'a', 'a.b.c').__eq__('a.b.c'))
        self.assertFalse(FQDNObject('1', 'a', 'a.b.c').__eq__(None))


class TestNetworkGroupWithBareHostFQDN(unittest.TestCase):
    """Regression for the original crash, which came through NetworkGroup.__eq__."""

    def test_groups_with_bare_hostname_fqdns_compare_safely(self):
        g1 = NetworkGroup('g1', 'grp1')
        g1.networks.append(Host('h1', 'host-a', '10.0.0.1'))
        g1.networks.append(FQDNObject('f1', 'sw1', 'swe-3337k3z'))

        g2 = NetworkGroup('g2', 'grp2')
        g2.networks.append(Host('h2', 'host-b', '10.0.0.1'))
        g2.networks.append(FQDNObject('f2', 'sw1b', 'swe-3337k3z'))

        # Used to raise ValueError("invalid FQDN ...") here.
        self.assertEqual(g1, g2)

    def test_groups_with_different_fqdns_not_equal(self):
        g1 = NetworkGroup('g1', 'grp1')
        g1.networks.append(FQDNObject('f1', 'a', 'swe-3337k3z'))
        g2 = NetworkGroup('g2', 'grp2')
        g2.networks.append(FQDNObject('f2', 'b', 'fin-bbb999'))
        self.assertNotEqual(g1, g2)

    def test_group_compare_is_order_independent_for_fqdns(self):
        g1 = NetworkGroup('g1', 'grp1')
        g1.networks.append(FQDNObject('f1', 'a', 'web.corp.example.com'))
        g1.networks.append(FQDNObject('f2', 'b', 'db.corp.example.com'))

        g2 = NetworkGroup('g2', 'grp2')
        g2.networks.append(FQDNObject('f3', 'b2', 'db.corp.example.com'))
        g2.networks.append(FQDNObject('f4', 'a2', 'web.corp.example.com'))

        self.assertEqual(g1, g2)


if __name__ == '__main__':
    unittest.main()
