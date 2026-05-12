"""Tests for the per-rule rating utility."""
import os
import sys
import unittest

parent_dir = os.path.dirname(os.path.realpath(__file__))
pparent_dir = os.path.abspath(os.path.join(parent_dir, os.pardir))
sys.path.append(pparent_dir)

from models import rule_rating


class TestRiskScore(unittest.TestCase):
    def test_all_none_is_zero(self):
        self.assertEqual(rule_rating.risk_score(['NONE'] * 6), 0)

    def test_all_high_is_eighteen(self):
        self.assertEqual(rule_rating.risk_score(['HIGH'] * 6), 18)

    def test_mixed(self):
        # 2*HIGH + 2*MEDIUM + 2*LOW = 6 + 4 + 2 = 12
        self.assertEqual(
            rule_rating.risk_score(['HIGH', 'HIGH', 'MEDIUM', 'MEDIUM', 'LOW', 'LOW']),
            12,
        )

    def test_unknown_labels_count_as_zero(self):
        self.assertEqual(rule_rating.risk_score([None, '', 'BANANAS', 'NONE']), 0)


class TestRuleRating(unittest.TestCase):
    def test_buckets(self):
        cases = {
            0: 'NONE',
            1: 'LOW', 4: 'LOW',
            5: 'MEDIUM', 9: 'MEDIUM',
            10: 'HIGH', 14: 'HIGH',
            15: 'CRITICAL', 18: 'CRITICAL',
        }
        for score, expected in cases.items():
            self.assertEqual(rule_rating.rule_rating(score), expected,
                             f'score {score} should be {expected}')

    def test_all_high_is_critical(self):
        score = rule_rating.risk_score(['HIGH'] * 6)
        self.assertEqual(rule_rating.rule_rating(score), 'CRITICAL')


class TestNeedsReview(unittest.TestCase):
    def test_disabled_rules_are_never_to_review(self):
        for rating in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NONE'):
            self.assertFalse(rule_rating.needs_review(rating, False, 'ALLOW'))
            self.assertFalse(rule_rating.needs_review(rating, 'False', 'ALLOW'))

    def test_non_allow_rules_are_never_to_review(self):
        # A BLOCK or MONITOR rule isn't expanding the attack surface so it
        # doesn't warrant a service-owner review even if rated.
        for action in ('block', 'BLOCK', 'monitor', 'TRUST'):
            self.assertFalse(rule_rating.needs_review('CRITICAL', True, action))

    def test_enabled_allow_medium_or_worse_is_to_review(self):
        for rating in ('MEDIUM', 'HIGH', 'CRITICAL'):
            self.assertTrue(rule_rating.needs_review(rating, True, 'ALLOW'))
            self.assertTrue(rule_rating.needs_review(rating, 'True', 'allow'))

    def test_enabled_allow_low_or_none_is_not_to_review(self):
        for rating in ('LOW', 'NONE'):
            self.assertFalse(rule_rating.needs_review(rating, True, 'ALLOW'))


if __name__ == '__main__':
    unittest.main()
