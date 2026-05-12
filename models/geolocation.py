"""Represents a custom FMC Geolocation object — a user-defined set of Continents/Countries."""

from models.continent import Continent
from models.country import Country
from models.geo_object import GeoObject


class Geolocation(GeoObject):
    def __init__(
        self,
        id: str,
        name: str,
        continents: list[Continent] | None = None,
        countries: list[Country] | None = None,
    ) -> None:  # noqa: D107
        super().__init__(id, name, 'Geolocation')
        self.continents: list[Continent] = continents or []
        self.countries: list[Country] = countries or []

    def flat_members(self) -> list[GeoObject]:
        return [*self.continents, *self.countries]
