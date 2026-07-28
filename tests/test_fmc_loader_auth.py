"""FMCLoader constructor auth branching, with fmcapi mocked out.

No network — a fake `fmcapi` module is injected into sys.modules and we
assert which kwargs reach fmcapi.FMC for on-prem (username/password) vs
cdFMC (api_key) mode, plus the TLS-verification handling around the call.
"""
import os
import sys
import unittest

parent_dir = os.path.dirname(os.path.realpath(__file__))
pparent_dir = os.path.abspath(os.path.join(parent_dir, os.pardir))
sys.path.append(pparent_dir)

from logic.fmc_loader import FMCLoader


class _FakeCollection:
    def __init__(self, fmc, **kwargs):  # noqa: D107, ANN001
        pass

    def get(self):
        return {'items': []}


class _FakeFMC:
    VERIFY_CERT = False
    last_kwargs = None
    verify_at_call = None

    def __init__(self, **kwargs):  # noqa: D107
        type(self).last_kwargs = kwargs
        # VERIFY_CERT is a class attribute fmcapi reads at request time;
        # capture its value as seen when the connection is opened.
        type(self).verify_at_call = type(self).VERIFY_CERT

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _FakeFmcapi:
    def __init__(self):  # noqa: D107
        self.FMC = _FakeFMC
        for name in (
            'ProtocolPortObjects', 'PortObjectGroups', 'Hosts', 'Networks',
            'Ranges', 'FQDNS', 'NetworkGroups', 'Continents', 'Countries',
            'Geolocations', 'AccessPolicies', 'AccessRules',
        ):
            setattr(self, name, _FakeCollection)


class TestFMCLoaderAuth(unittest.TestCase):
    def setUp(self):
        self._saved_module = sys.modules.get('fmcapi')
        sys.modules['fmcapi'] = _FakeFmcapi()
        _FakeFMC.VERIFY_CERT = False
        _FakeFMC.last_kwargs = None
        _FakeFMC.verify_at_call = None

    def tearDown(self):
        if self._saved_module is None:
            sys.modules.pop('fmcapi', None)
        else:
            sys.modules['fmcapi'] = self._saved_module

    def test_on_prem_uses_username_password(self):
        FMCLoader('10.0.0.1', 'admin', 'secret', 'all', include_hit_counts=False)
        kwargs = _FakeFMC.last_kwargs
        self.assertEqual(kwargs['host'], '10.0.0.1')
        self.assertEqual(kwargs['username'], 'admin')
        self.assertEqual(kwargs['password'], 'secret')
        self.assertNotIn('api_key', kwargs)
        self.assertNotIn('cdfmc', kwargs)
        self.assertFalse(_FakeFMC.verify_at_call)

    def test_token_implies_cdfmc_mode(self):
        FMCLoader('tenant.app.eu.cdo.cisco.com', acp_name='all',
                  include_hit_counts=False, api_key='jwt-token')
        kwargs = _FakeFMC.last_kwargs
        self.assertEqual(kwargs['api_key'], 'jwt-token')
        self.assertTrue(kwargs['cdfmc'])
        self.assertNotIn('username', kwargs)
        self.assertNotIn('password', kwargs)

    def test_cdfmc_verifies_tls_and_restores_class_default(self):
        FMCLoader('tenant.app.eu.cdo.cisco.com', acp_name='all',
                  include_hit_counts=False, api_key='jwt-token')
        self.assertTrue(_FakeFMC.verify_at_call)
        # The class attribute is global fmcapi state; it must be restored.
        self.assertFalse(_FakeFMC.VERIFY_CERT)

    def test_insecure_flag_disables_cdfmc_tls_verification(self):
        FMCLoader('tenant.app.eu.cdo.cisco.com', acp_name='all',
                  include_hit_counts=False, api_key='jwt-token', verify_cert=False)
        self.assertFalse(_FakeFMC.verify_at_call)

    def test_missing_credentials_raises(self):
        with self.assertRaises(ValueError):
            FMCLoader('10.0.0.1', acp_name='all', include_hit_counts=False)
        with self.assertRaises(ValueError):
            FMCLoader('10.0.0.1', username='admin', acp_name='all',
                      include_hit_counts=False)


if __name__ == '__main__':
    unittest.main()
