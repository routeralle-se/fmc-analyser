"""Represents the range model."""

from netaddr import IPRange

from models.network_object import NetworkObject


class Range(NetworkObject):
    def __init__(self, id: str, name: str, value: str) -> None:
        super().__init__(id, name)
        parts = [p.strip() for p in (value or '').split('-', 1)]
        if len(parts) != 2:
            raise ValueError('invalid IP range value: {!r}'.format(value))
        self.value = IPRange(parts[0], parts[1])

    def __eq__(self, __value: object) -> bool:
        if isinstance(__value, Range):
            return self.value == __value.value
        return False

    def get_size(self) -> int:
        return self.value.size
