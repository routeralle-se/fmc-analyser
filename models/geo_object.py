"""Base class for geolocation objects used in access rules."""


class GeoObject:
    def __init__(self, id: str, name: str, geo_type: str) -> None:  # noqa: D107
        self.id = id or ''
        self.name = name or ''
        # 'Continent' | 'Country' | 'Geolocation'
        self.geo_type = geo_type

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, GeoObject):
            return False
        if self.id and other.id:
            return self.id == other.id
        return self.geo_type == other.geo_type and self.name == other.name

    def __hash__(self) -> int:
        return hash((self.geo_type, self.id or self.name))

    def __repr__(self) -> str:
        return '{}({})'.format(self.geo_type, self.name)
