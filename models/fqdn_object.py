"""Represents the FQDN model.

FMC accepts hostname-only entries (no dot) when the managed firewall has a
default domain configured. The upstream python `fqdn` library validates
strictly and would crash on those, so we lazy-validate and fall back to the
raw string when validation fails. Equality goes through ``canonical()`` to
keep the strict validator out of comparison paths.
"""

from fqdn import FQDN

from models.network_object import NetworkObject


class FQDNObject(NetworkObject):
    def __init__(  # noqa: D107
        self,
        id: str,
        name: str,
        value: str,
        default_domain: str | None = None,
    ) -> None:
        super().__init__(id, name)
        self.raw_value: str = (value or '').strip()
        self.default_domain: str = (default_domain or '').strip().strip('.')
        self._fqdn: FQDN | None = None
        self.value = self._coerce(self.raw_value)

    def _coerce(self, value: str):  # noqa: ANN202
        """Return a validated FQDN, or the raw string if it can't be validated."""
        candidates: list[str] = []
        if value:
            candidates.append(value)
            if self.default_domain and '.' not in value:
                candidates.append('{}.{}'.format(value, self.default_domain))
        for cand in candidates:
            try:
                fq = FQDN(cand)
                _ = fq.absolute
            except (ValueError, AttributeError):
                continue
            else:
                self._fqdn = fq
                return fq
        return value

    def canonical(self) -> str:
        """Lower-case, dot-trimmed form used for equality and de-dup."""
        if self._fqdn is not None:
            try:
                return self._fqdn.absolute.rstrip('.').lower()
            except (ValueError, AttributeError):
                pass
        return self.raw_value.lower()

    def __eq__(self, other: object) -> bool:
        if isinstance(other, FQDNObject):
            return self.canonical() == other.canonical()
        return False

    def __hash__(self) -> int:
        return hash(self.canonical())

    def get_size(self) -> int:
        return 1
