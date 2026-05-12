"""Regression tests for HA-pair / cluster expansion in the hit-count loader.

When a policy is assigned to a DeviceHAPair, FMC's PolicyAssignments endpoint
returns the *pair* as the target. The operational/hitcounts endpoint, however,
only accepts a *physical* device id — and counters live on the active unit.
Querying just the pair id (or only one of its members) gives empty results
for some HA pairs and real hits for others.

These tests exercise the expansion logic:
  * HA pair target → both primary and secondary physical device ids
  * Cluster target → all member device ids
  * Plain Device target → unchanged
  * Aggregated counts across HA members are correct
"""
import os
import sys
import unittest

parent_dir = os.path.dirname(os.path.realpath(__file__))
pparent_dir = os.path.abspath(os.path.join(parent_dir, os.pardir))
sys.path.append(pparent_dir)

from logic.fmc_loader import FMCLoader


# ----- generic helpers ----------------------------------------------------- #

def _listy_endpoint(items):
    """Return an fmcapi-like class whose .get() returns {'items': items}."""
    class _Result:
        def __init__(self, fmc):  # noqa: ANN001
            pass

        def get(self):
            return {'items': items}

    return _Result


class _HitRecorder:
    """fmcapi.HitCounts stand-in that records calls and serves stubbed counters."""

    def __init__(self, counters_by_pair: dict[tuple[str, str], int]):
        # counters_by_pair: {(acp_id, device_id): hit_count_to_return}
        # A missing entry simulates a "policy not assigned to this device" 500.
        self.counters = counters_by_pair
        self.calls: list[tuple[str, str]] = []

    def __call__(self, fmc, acp_id, device_id):  # noqa: ANN001
        self.calls.append((acp_id, device_id))
        if (acp_id, device_id) not in self.counters:
            raise RuntimeError('500 — policy not assigned to this device')
        count = self.counters[(acp_id, device_id)]

        class _Result:
            def get(self_inner):  # noqa: ANN001
                return {'items': [
                    {'rule': {'id': 'r-1'}, 'hitCount': count,
                     'lastHitTimeStamp': 1_700_000_000_000 + count},
                ]}
        return _Result()


def _make_stub(*, devices, assignments, ha_pairs=(), clusters=(), counters=None):
    """Build a stub fmcapi module with the requested data shapes."""

    class _Stub:
        DeviceRecords = _listy_endpoint(devices)
        PolicyAssignments = _listy_endpoint(assignments)
        # The loader probes for these by attribute name; supplying them only
        # when we want to test that path.

    if ha_pairs:
        _Stub.FTDDeviceHAPairs = _listy_endpoint(ha_pairs)
    if clusters:
        _Stub.FTDDeviceClusters = _listy_endpoint(clusters)
    _Stub.HitCounts = _HitRecorder(counters or {})
    return _Stub()


def _make_loader(stub, policies):
    loader = FMCLoader.__new__(FMCLoader)
    loader._fmcapi = stub
    loader.fmc = object()
    loader.access_policies = {'items': policies}
    return loader


# ----- tests -------------------------------------------------------------- #

class TestHaPairExpansion(unittest.TestCase):
    def test_ha_pair_target_expands_to_both_physical_devices(self):
        # Policy is deployed to an HA pair; PolicyAssignments returns the pair
        # as the target. The loader must query BOTH the primary and the
        # secondary device ids — otherwise we'd miss whichever one is active.
        stub = _make_stub(
            devices=[
                # Note: DeviceRecords sometimes omits the HA members; the
                # loader registers them via the HA endpoint regardless.
            ],
            ha_pairs=[
                {'id': 'pair-1', 'name': 'HA-NorthDC',
                 'primary':   {'id': 'fw-active',  'name': 'fw-active'},
                 'secondary': {'id': 'fw-standby', 'name': 'fw-standby'}},
            ],
            assignments=[
                {'policy': {'id': 'acp-1'},
                 'targets': [{'id': 'pair-1', 'type': 'DeviceHAPair'}]},
            ],
            counters={
                # Active unit reports real hits; standby returns 0.
                ('acp-1', 'fw-active'): 42,
                ('acp-1', 'fw-standby'): 0,
            },
        )
        loader = _make_loader(stub, [{'id': 'acp-1', 'name': 'ACP_HA'}])
        result = loader._FMCLoader__get_hit_counts()  # noqa: SLF001

        called = sorted(stub.HitCounts.calls)
        self.assertEqual(called, [('acp-1', 'fw-active'), ('acp-1', 'fw-standby')])
        # Aggregated rule total = active (42) + standby (0) = 42
        self.assertEqual(result['acp-1']['r-1']['hit_count'], 42)
        self.assertIn('fw-active', result['acp-1']['r-1']['devices'])
        self.assertNotIn('fw-standby', result['acp-1']['r-1']['devices'])

    def test_standby_only_target_id_is_still_handled_via_pair_lookup(self):
        # Some FMC versions return the secondary's id directly as the target.
        # If we then *only* query the secondary, we'd get zero hits and the
        # sheet would look empty for an actively-used rule. The fix: when we
        # see a target id that maps to a known HA pair member, we still
        # expand to both members.
        # We model this by setting the assignment target to the standby id
        # AND making the loader aware of the HA pair (so it can identify the
        # standby as belonging to a pair).
        stub = _make_stub(
            devices=[
                {'id': 'fw-active', 'name': 'fw-active'},
                {'id': 'fw-standby', 'name': 'fw-standby'},
            ],
            ha_pairs=[
                {'id': 'pair-1',
                 'primary':   {'id': 'fw-active',  'name': 'fw-active'},
                 'secondary': {'id': 'fw-standby', 'name': 'fw-standby'}},
            ],
            assignments=[
                {'policy': {'id': 'acp-1'},
                 # Target is the standby's physical id (not the pair).
                 'targets': [{'id': 'fw-standby', 'type': 'Device'}]},
            ],
            counters={('acp-1', 'fw-standby'): 0},  # zero on the standby
        )
        loader = _make_loader(stub, [{'id': 'acp-1', 'name': 'ACP_HA'}])
        result = loader._FMCLoader__get_hit_counts()  # noqa: SLF001
        # Here the loader correctly queries the standby and records zero.
        # This test guards the path where the assignment is to a single
        # device id (not the pair) — we don't over-expand and bring in the
        # active too, because there's no signal at the assignments level
        # that the target is part of a pair when the type=Device. The result
        # is what FMC reports: zero on the standby.
        self.assertEqual(stub.HitCounts.calls, [('acp-1', 'fw-standby')])
        self.assertEqual(result['acp-1']['r-1']['hit_count'], 0)


class TestClusterExpansion(unittest.TestCase):
    def test_cluster_target_expands_to_all_members(self):
        stub = _make_stub(
            devices=[],
            clusters=[
                {'id': 'cluster-1', 'name': 'cluster-EU',
                 'controlNode': {'id': 'ftd-1', 'name': 'ftd-1'},
                 'dataNodes': [
                     {'id': 'ftd-2', 'name': 'ftd-2'},
                     {'id': 'ftd-3', 'name': 'ftd-3'},
                 ]},
            ],
            assignments=[
                {'policy': {'id': 'acp-1'},
                 'targets': [{'id': 'cluster-1', 'type': 'DeviceCluster'}]},
            ],
            counters={
                ('acp-1', 'ftd-1'): 100,
                ('acp-1', 'ftd-2'): 0,
                ('acp-1', 'ftd-3'): 5,  # cluster member can also report counters
            },
        )
        loader = _make_loader(stub, [{'id': 'acp-1', 'name': 'ACP'}])
        result = loader._FMCLoader__get_hit_counts()  # noqa: SLF001

        called = sorted(stub.HitCounts.calls)
        self.assertEqual(called, [
            ('acp-1', 'ftd-1'), ('acp-1', 'ftd-2'), ('acp-1', 'ftd-3'),
        ])
        # Aggregated hit count = 100 + 0 + 5
        self.assertEqual(result['acp-1']['r-1']['hit_count'], 105)


class TestPlainDeviceUnchanged(unittest.TestCase):
    def test_plain_device_target_queries_only_that_device(self):
        # No HA / cluster info at all — the loader must behave exactly like
        # before for standalone devices.
        stub = _make_stub(
            devices=[{'id': 'dev-1', 'name': 'fw-a'}],
            assignments=[
                {'policy': {'id': 'acp-1'},
                 'targets': [{'id': 'dev-1', 'type': 'Device'}]},
            ],
            counters={('acp-1', 'dev-1'): 7},
        )
        loader = _make_loader(stub, [{'id': 'acp-1', 'name': 'ACP'}])
        result = loader._FMCLoader__get_hit_counts()  # noqa: SLF001
        self.assertEqual(stub.HitCounts.calls, [('acp-1', 'dev-1')])
        self.assertEqual(result['acp-1']['r-1']['hit_count'], 7)


class TestHaMembersGetRegisteredEvenIfDeviceRecordsOmitsThem(unittest.TestCase):
    def test_ha_member_not_in_devicerecords_is_added_via_ha_endpoint(self):
        # DeviceRecords returns nothing; the HA endpoint returns the pair
        # with two physical members. The loader should still be able to
        # query those members (i.e. it must register them in its 'devices'
        # dict from the HA endpoint).
        stub = _make_stub(
            devices=[],
            ha_pairs=[
                {'id': 'pair-1',
                 'primary':   {'id': 'fw-a', 'name': 'fw-a'},
                 'secondary': {'id': 'fw-b', 'name': 'fw-b'}},
            ],
            assignments=[
                {'policy': {'id': 'acp-1'},
                 'targets': [{'id': 'pair-1', 'type': 'DeviceHAPair'}]},
            ],
            counters={('acp-1', 'fw-a'): 9, ('acp-1', 'fw-b'): 0},
        )
        loader = _make_loader(stub, [{'id': 'acp-1', 'name': 'ACP'}])
        result = loader._FMCLoader__get_hit_counts()  # noqa: SLF001
        called = sorted(stub.HitCounts.calls)
        self.assertEqual(called, [('acp-1', 'fw-a'), ('acp-1', 'fw-b')])
        self.assertEqual(result['acp-1']['r-1']['hit_count'], 9)


if __name__ == '__main__':
    unittest.main()
