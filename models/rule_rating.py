"""Combines the six per-rule risk categories into a single Risk Score + Rule Rating.

Risk Score:   sum of NONE=0 / LOW=1 / MEDIUM=2 / HIGH=3 across all six categories (0..18).
Rule Rating:  NONE / LOW / MEDIUM / HIGH / CRITICAL bucket of the Risk Score.
Needs Review: True for enabled allow-rules whose rating is MEDIUM or worse.
"""

_WEIGHTS: dict[str, int] = {'NONE': 0, 'LOW': 1, 'MEDIUM': 2, 'HIGH': 3}

NONE_MAX = 0
LOW_MAX = 4
MEDIUM_MAX = 9
HIGH_MAX = 14

RATINGS: tuple[str, ...] = ('NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')


def risk_score(categories: list[str]) -> int:
    return sum(_WEIGHTS.get(c or '', 0) for c in categories)


def rule_rating(score: int) -> str:
    if score <= NONE_MAX:
        return 'NONE'
    if score <= LOW_MAX:
        return 'LOW'
    if score <= MEDIUM_MAX:
        return 'MEDIUM'
    if score <= HIGH_MAX:
        return 'HIGH'
    return 'CRITICAL'


def needs_review(rating: str, enabled, action: str) -> bool:
    """True for enabled allow-rules at MEDIUM or worse. Disabled / block rules: False."""
    if not _truthy(enabled):
        return False
    if (action or '').strip().lower() != 'allow':
        return False
    return rating in {'MEDIUM', 'HIGH', 'CRITICAL'}


def _truthy(value) -> bool:  # noqa: ANN001
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {'true', '1', 'yes'}
    return bool(value)
