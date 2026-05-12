"""Represents an FMC Country geolocation object."""

from models.geo_object import GeoObject


class Country(GeoObject):
    def __init__(
        self,
        id: str,
        name: str,
        iso2: str | None = None,
        iso3: str | None = None,
        continent_name: str | None = None,
    ) -> None:  # noqa: D107
        super().__init__(id, name, 'Country')
        self.iso2 = iso2 or ''
        self.iso3 = iso3 or ''
        self.continent_name = continent_name or ''
