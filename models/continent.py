"""Represents an FMC Continent geolocation object."""

from models.geo_object import GeoObject


class Continent(GeoObject):
    def __init__(self, id: str, name: str, countries: list | None = None) -> None:  # noqa: D107
        super().__init__(id, name, 'Continent')
        self.countries: list = countries or []
