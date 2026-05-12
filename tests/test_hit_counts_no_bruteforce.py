"""Regression tests for the hit-count loop's behaviour on real-world FMCs.

Two failure modes the analyser hit in production:

1. ``PolicyAssignments`` returned nothing (or returned only assignments for
   other policies). The old loader fell back to "try every device against
   every policy", producing HTTP 500 storms. We now skip the policy.

2. fmcapi logs failed REST calls via ``logging.error(...)`` on the root
   logger, bypassing our try/except. During hit-count traversal we expect
   intermittent 4xx/5xx (assignments drift, device offline), so we raise the
   root logger's threshold for the duration and restore it afterwards.

These tests don't talk to FMC — they exercise the loader's private methods
with a stub fmcapi module.
"""
import logging
import os
import sys
import unittest

parent_dir = os.path.dirname(os.path.realpath(__file__))
pparent_dir = os.path.abspath(os.path.join(parent_dir, os.pardir))
sys.path.append(pparent_dir)

from logic.fmc_loader import FMCLoader


class _Recorder:
    """Records every (acp_id, device_id) combination the loader actually calls."""

    def __init__(self, allowed: set[tuple[str, str]] | None = None):
        # allowed: set of (acp_id, device_id) pairs that should return data;
        # other combos simulate an FMC "not assigned" 500 and raise.
        self.allowed = allowed
        self.calls: list[tuple[str, str]] = []

    def __call__(self, fmc, acp_id, device_id):  # noqa: ANN001
        self.calls.append((acp_id, device_id))
        if self.allowed is not None and (acp_id, device_id) not in self.allowed:
            raise RuntimeError('500 — not assigned')

        class _Result:
            def get(self_inner):  # noqa: ANN001
                return {'items': [
                    {'rule': {'id': 'r-1'}, 'hitCount': 1, 'lastHitTimeStamp': 100},
                ]}
        return _Result()


class _StubFMCAPI:
    """Minimum surface area of the fmcapi module the loader pokes at."""

    def __init__(self, *, devices=(), assignments=(), allowed=None):
        self._devices = list(devices)
        self._assignments = list(assignments)
        self.HitCounts = _Recorder(allowed=allowed)

        outer = self

        class _DeviceRecords:
            def __init__(self, fmc):  # noqa: ANN001
                pass

            def get(self):
                return {'items': outer._devices}

        class _PolicyAssignments:
            def __init__(self, fmc):  # noqa: ANN001
                pass

            def get(self):
                return {'items': outer._assignments}

        self.DeviceRecords = _DeviceRecords
        self.PolicyAssignments = _PolicyAssignments

    # FMCLoader uses __safe_get / construct via cls(self.fmc); nothing else
    # is needed for these tests.


def _make_loader(stub, policies):
    """Build an FMCLoader without going through __init__'s real FMC flow."""
    loader = FMCLoader.__new__(FMCLoader)
    loader._fmcapi = stub
    loader.fmc = object()  # placeholder; HitCounts stub ignores it
    loader.access_policies = {'items': policies}
    return loader


class TestHitCountAvoidsBruteForce(unittest.TestCase):
    def test_skips_policy_with_no_known_assignments(self):
        # Two policies, one device. PolicyAssignments only mentions ACP "ok",
        # so ACP "orphan" must be skipped entirely — NOT brute-forced against
        # the device (that's what was generating the 500 storm in prod).
        stub = _StubFMCAPI(
            devices=[{'id': 'dev-1', 'name': 'fw-a'}],
            assignments=[
                {'policy': {'id': 'ok'}, 'targets': [{'id': 'dev-1', 'name': 'fw-a'}]},
            ],
            allowed={('ok', 'dev-1')},
        )
        loader = _make_loader(stub, policies=[
            {'id': 'ok', 'name': 'OK_Policy'},
            {'id': 'orphan', 'name': 'No_Assignment_Policy'},
        ])
        result = loader._FMCLoader__get_hit_counts()  # noqa: SLF001

        # Only the assigned pair was queried.
        self.assertEqual(stub.HitCounts.calls, [('ok', 'dev-1')])
        # And the orphan policy isn't in the aggregated result.
        self.assertIn('ok', result)
        self.assertNotIn('orphan', result)

    def test_returns_empty_when_no_assignments_at_all(self):
        # If PolicyAssignments returns an empty list, we must NOT brute-force.
        stub = _StubFMCAPI(
            devices=[{'id': 'dev-1', 'name': 'fw-a'}],
            assignments=[],
        )
        loader = _make_loader(stub, policies=[{'id': 'p1', 'name': 'P1'}])
        result = loader._FMCLoader__get_hit_counts()  # noqa: SLF001
        self.assertEqual(stub.HitCounts.calls, [])
        self.assertEqual(result, {})

    def test_stale_assignment_raises_per_device_but_loop_continues(self):
        # PolicyAssignments says (ok, dev-1) and (ok, dev-2). The FMC stub
        # only "really" has (ok, dev-1) deployed, so the dev-2 call raises.
        # The loop must catch and continue, producing data for dev-1.
        stub = _StubFMCAPI(
            devices=[{'id': 'dev-1', 'name': 'fw-a'}, {'id': 'dev-2', 'name': 'fw-b'}],
            assignments=[
                {'policy': {'id': 'ok'},
                 'targets': [{'id': 'dev-1'}, {'id': 'dev-2'}]},
            ],
            allowed={('ok', 'dev-1')},
        )
        loader = _make_loader(stub, policies=[{'id': 'ok', 'name': 'OK'}])
        result = loader._FMCLoader__get_hit_counts()  # noqa: SLF001
        # Both pairs attempted (we don't know dev-2 is bad until we try).
        self.assertEqual(sorted(stub.HitCounts.calls), [('ok', 'dev-1'), ('ok', 'dev-2')])
        # But we still got data for dev-1.
        self.assertEqual(result['ok']['r-1']['hit_count'], 1)


class TestRootLoggerNoiseSuppression(unittest.TestCase):
    def test_root_logger_level_is_restored_after_hit_counts(self):
        stub = _StubFMCAPI(
            devices=[{'id': 'dev-1', 'name': 'fw-a'}],
            assignments=[
                {'policy': {'id': 'ok'}, 'targets': [{'id': 'dev-1'}]},
            ],
            allowed={('ok', 'dev-1')},
        )
        loader = _make_loader(stub, policies=[{'id': 'ok', 'name': 'OK'}])

        root = logging.getLogger()
        prev = root.level
        try:
            # Deliberately set to INFO so we can prove restoration.
            root.setLevel(logging.INFO)
            loader._FMCLoader__get_hit_counts()  # noqa: SLF001
            self.assertEqual(root.level, logging.INFO,
                             'root logger level must be restored after hit-count loop')
        finally:
            root.setLevel(prev)


if __name__ == '__main__':
    unittest.main()
