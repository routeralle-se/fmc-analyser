"""Builds up all the different model classes."""

import sys
from typing import Union

from logic.fmc_loader import FMCLoader
from models.access_policy import AccessPolicy
from models.access_rule import AccessRule
from models.continent import Continent
from models.country import Country
from models.fqdn_object import FQDNObject
from models.geolocation import Geolocation
from models.geo_object import GeoObject
from models.host import Host
from models.icmp_object import ICMPObject
from models.network import Network
from models.network_group import NetworkGroup
from models.network_object import NetworkObject
from models.port import Port
from models.port_group import PortGroup
from models.port_object import PortObject
from models.range import Range


class Builder:
    def __init__(self, fmcloader: FMCLoader, default_domain: str | None = None) -> None:  # noqa: D107
        self.fmcloader = fmcloader
        # Optional fallback domain used to qualify hostname-only FQDN objects.
        self.default_domain: str = default_domain or ''

        self.port_objs: dict[str, PortObject] = {}
        self.port_objs.update(self.create_protocol_ports())
        self.port_objs.update(self.create_port_groups())

        self.network_objs: dict[str, NetworkObject] = {}
        self.network_objs.update(self.create_networks())
        self.network_objs.update(self.create_network_groups())

        self.continents: dict[str, Continent] = self.create_continents()
        self.countries: dict[str, Country] = self.create_countries()
        self.geolocations: dict[str, Geolocation] = self.create_geolocations()

        self.policies: list[AccessPolicy] = self.create_access_policies()

    def create_protocol_ports(self) -> dict[str, Port]:
        port_objs = {}
        for port in self.fmcloader.protocol_port_objs.get('items', []):
            port_id = port.get('id')
            if port_id is not None:
                port_objs[port_id] = self.__create_port(port)
        self.__equal_object_finder(list(port_objs.values()))
        return port_objs

    def create_port_groups(self) -> dict[str, PortGroup]:
        port_grps = {}
        for port in self.fmcloader.port_obj_groups.get('items', []):
            port_id = port.get('id')
            if port_id is not None:
                group_name = port.get('name')
                port_group = PortGroup(port_id, group_name)
                for protocol_port in port.get('objects', []):
                    if protocol_port['id'] not in self.port_objs:
                        self.port_objs[protocol_port['id']] = self.__create_port(protocol_port)
                    port_group.ports.append(self.port_objs[protocol_port['id']])
                port_grps[port_id] = port_group
        self.__equal_object_finder(list(port_grps.values()))
        return port_grps

    def __create_port(self, port_obj: dict) -> Port:
        type = port_obj.get('type', '')
        if type == 'ICMPV4Object':
            return ICMPObject(id=port_obj.get('id', ''), name=port_obj.get('name', ''), icmp_type=port_obj.get('icmpType', ''))
        return Port(
            id=port_obj.get('id', ''),
            name=port_obj.get('name', ''),
            protocol=port_obj.get('protocol', ''),
            port=port_obj.get('port', ''),
        )

    # ------------------------------------------------------------- networks
    def create_networks(self) -> dict[str, Network]:
        network_objs = {}
        for network in self.fmcloader.networks.get('items', []):
            network_id = network.get('id')
            if network_id is not None:
                built = self.__create_network(network)
                if built is not None:
                    network_objs[network_id] = built
        self.__equal_object_finder(list(network_objs.values()))
        return network_objs

    def create_network_groups(self) -> dict[str, NetworkGroup]:
        network_grps = {}
        for network_grp in self.fmcloader.network_groups.get('items', []):
            group_id = network_grp.get('id')
            if group_id is not None:
                network_group = self.__recursive_network_group(network_grp)
                network_grps[group_id] = network_group
        self.__equal_object_finder(list(network_grps.values()))
        return network_grps

    def __recursive_network_group(self, net_group: dict) -> NetworkGroup:
        group_id = net_group.get('id')
        group_name = net_group.get('name')
        network_group = NetworkGroup(group_id, group_name)
        if net_group.get('objects') is not None:
            for network_obj in net_group['objects']:
                network_type = network_obj['type']
                if network_type == 'NetworkGroup':
                    net_grp = self.__find_network_group_by_id(network_obj['id'])
                    if net_grp is not None:
                        group_result = self.__recursive_network_group(net_grp)
                        network_group.networks.append(group_result)
                elif network_obj.get('id') in self.network_objs:
                    network_group.networks.append(self.network_objs[network_obj['id']])
        if net_group.get('literals') is not None:
            for network_literal in net_group['literals']:
                built = self.__create_network(network_literal)
                if built is not None:
                    network_group.networks.append(built)
        network_group.depth = network_group.get_network_depth()
        return network_group

    def __find_network_group_by_id(self, id: str):  # noqa: ANN202
        for network in self.fmcloader.network_groups.get('items', []):
            if network['id'] == id:
                return network
        return None

    _NETWORK_TYPES = frozenset({'Host', 'Range', 'Network', 'FQDN'})
    _GEO_TYPES = frozenset({'Country', 'Continent', 'Geolocation'})

    def __create_network(self, network_obj: dict) -> Network:
        """Build a NetworkObject, or return None if the entry can't be parsed.

        Geolocation entries return None silently — the rule-level code routes
        those to the rule's geolocation list. Malformed literals log a warning
        and are skipped so a single bad row doesn't abort the analysis.
        """
        type = network_obj.get('type', '')
        if type in self._GEO_TYPES:
            return None
        try:
            if type == 'Host':
                return Host(
                    id=network_obj.get('id', ''),
                    name=network_obj.get('name', ''),
                    value=network_obj.get('value', ''),
                )
            if type == 'Range':
                return Range(
                    id=network_obj.get('id', ''),
                    name=network_obj.get('name', ''),
                    value=network_obj.get('value', ''),
                )
            if type == 'Network':
                return Network(
                    id=network_obj.get('id', ''),
                    name=network_obj.get('name', ''),
                    value=network_obj.get('value', ''),
                )
            if type == 'FQDN':
                return FQDNObject(
                    id=network_obj.get('id', ''),
                    name=network_obj.get('name', ''),
                    value=network_obj.get('value', ''),
                    default_domain=self.default_domain or None,
                )
        except Exception as exc:  # noqa: BLE001
            sys.stderr.write(
                '\n[warn] skipping malformed network entry (type={!r}, id={!r}, value={!r}): {}\n'.format(
                    type, network_obj.get('id', ''), network_obj.get('value', ''), exc,
                ),
            )
            return None
        sys.stderr.write(
            '\n[warn] unknown network entry type {!r} (id={!r}); skipping\n'.format(
                type, network_obj.get('id', ''),
            ),
        )
        return None

    def create_continents(self) -> dict[str, Continent]:
        continents: dict[str, Continent] = {}
        for cont in self.fmcloader.continents.get('items', []):
            cid = cont.get('id') or ''
            name = cont.get('name', '')
            countries_refs = cont.get('countries') or []
            country_models = [
                Country(
                    id=cref.get('id', ''),
                    name=cref.get('name', ''),
                    iso2=cref.get('iso2', ''),
                    iso3=cref.get('iso3', ''),
                    continent_name=name,
                )
                for cref in countries_refs
            ]
            continents[cid or name] = Continent(cid, name, country_models)
        return continents

    def create_countries(self) -> dict[str, Country]:
        countries: dict[str, Country] = {}
        for c in self.fmcloader.countries.get('items', []):
            cid = c.get('id') or ''
            name = c.get('name', '')
            cont_field = c.get('continent')
            if isinstance(cont_field, dict):
                continent_name = cont_field.get('name', '')
            else:
                continent_name = cont_field or ''
            countries[cid or name] = Country(
                id=cid,
                name=name,
                iso2=c.get('iso2', ''),
                iso3=c.get('iso3', ''),
                continent_name=continent_name,
            )
        return countries

    def create_geolocations(self) -> dict[str, Geolocation]:
        geos: dict[str, Geolocation] = {}
        for g in self.fmcloader.geolocations.get('items', []):
            gid = g.get('id') or ''
            name = g.get('name', '')
            cont_refs = (g.get('continents') or {}).get('objects', []) if isinstance(g.get('continents'), dict) else (g.get('continents') or [])
            ctry_refs = (g.get('countries') or {}).get('objects', []) if isinstance(g.get('countries'), dict) else (g.get('countries') or [])
            continents = [
                self.continents.get(c.get('id'), Continent(c.get('id', ''), c.get('name', '')))
                for c in cont_refs
            ]
            countries = [
                self.countries.get(
                    c.get('id'),
                    Country(c.get('id', ''), c.get('name', ''), c.get('iso2', ''), c.get('iso3', '')),
                )
                for c in ctry_refs
            ]
            geos[gid or name] = Geolocation(gid, name, continents, countries)
        return geos

    def __reverse_equal_object_finder(self, rules: list[AccessRule]) -> None:
        for i in range(len(rules) - 1):
            for j in range(i + 1, len(rules)):
                if rules[i].reverse_eq(rules[j]):
                    rules[i].rev_eq.append(rules[j])
                    rules[j].rev_eq.append(rules[i])

    def __merge_candidates_object_finder(self, rules: list[AccessRule]) -> None:
        for i in range(len(rules) - 1):
            for j in range(i + 1, len(rules)):
                if rules[i].merge_candidates(rules[j]):
                    rules[i].merge_can.append(rules[j])
                    rules[j].merge_can.append(rules[i])

    def __equal_object_finder(self, objs: list[Union[NetworkObject, PortObject, AccessRule]]) -> None:
        for i in range(len(objs) - 1):
            for j in range(i + 1, len(objs)):
                if objs[i] == objs[j]:
                    objs[i].equal_with.append(objs[j])
                    objs[j].equal_with.append(objs[i])

    def create_access_policies(self) -> list[AccessPolicy]:
        policies = []
        for acp in self.fmcloader.access_policies.get('items', []):
            acp_id = acp.get('id')
            name = acp.get('name')
            rules = self.create_access_rules(name, acp_id=acp_id)
            policies.append(AccessPolicy(acp_id, name, rules))
        return policies

    def create_access_rules(self, acp_name, acp_id: str | None = None) -> list[AccessRule]:  # noqa: ANN001
        rules = []
        hits_by_rule = (
            getattr(self.fmcloader, 'hit_counts', {}).get(acp_id, {}) if acp_id else {}
        )
        for position, rule in enumerate(
            self.fmcloader.access_rules[acp_name].get('items', []),
            start=1,
        ):
            id = rule.get('id')
            name = rule.get('name')
            action = rule.get('action')
            enabled = rule.get('enabled')
            source_zones, destination_zones = self.__get_zones_by_rule(rule)
            source_ports, destination_ports = self.__get_ports_by_rule(rule)
            (
                source_networks,
                source_geos_from_nets,
                destination_networks,
                destination_geos_from_nets,
            ) = self.__get_networks_by_rule(rule)
            source_geos, destination_geos = self.__get_geolocations_by_rule(rule)
            # Geo refs can appear either in the dedicated sourceGeolocations field
            # or inside sourceNetworks; merge + de-dup so each shows up once.
            source_geos = self.__merge_geos(source_geos, source_geos_from_nets)
            destination_geos = self.__merge_geos(destination_geos, destination_geos_from_nets)
            hit_info = hits_by_rule.get(id) or {}
            rules.append(AccessRule(
                id,
                name,
                action,
                enabled,
                source_networks,
                source_zones,
                source_ports,
                destination_networks,
                destination_zones,
                destination_ports,
                source_geolocations=source_geos,
                destination_geolocations=destination_geos,
                hit_count=hit_info.get('hit_count'),
                last_hit_ts=hit_info.get('last_hit_ts'),
                first_hit_ts=hit_info.get('first_hit_ts'),
                hit_devices=hit_info.get('devices'),
                hit_data_available=bool(hit_info.get('available', False)),
                position=position,
            ))
        self.__equal_object_finder(rules)
        self.__reverse_equal_object_finder(rules)
        self.__merge_candidates_object_finder(rules)
        return rules

    def __get_zones_by_rule(self, rule: dict) -> tuple[list[str], list[str]]:
        s_zones = rule.get('sourceZones')
        d_zones = rule.get('destinationZones')
        s_zones_list = []
        d_zones_list = []
        if s_zones is not None:
            s_zones_list = [s_zone['name'] for s_zone in s_zones.get('objects', [])]
            s_zones_list.sort()
        if d_zones is not None:
            d_zones_list = [d_zone['name'] for d_zone in d_zones.get('objects', [])]
            d_zones_list.sort()
        return s_zones_list, d_zones_list

    def __get_ports_by_rule(self, rule: dict) -> tuple[list[PortObject], list[PortObject]]:
        s_ports = rule.get('sourcePorts')
        d_ports = rule.get('destinationPorts')
        s_ports_list = []
        d_ports_list = []
        if s_ports is not None:
            s_objects = s_ports.get('objects')
            s_literals = s_ports.get('literals')
            if s_objects is not None:
                s_ports_list.extend(self.__find_ports(s_objects))
            if s_literals is not None:
                s_ports_list.extend(self.__find_ports(s_literals))
            s_ports_list.sort(key=lambda x: x.name)
        if d_ports is not None:
            d_objects = d_ports.get('objects')
            d_literals = d_ports.get('literals')
            if d_objects is not None:
                d_ports_list.extend(self.__find_ports(d_objects))
            if d_literals is not None:
                d_ports_list.extend(self.__find_ports(d_literals))
            d_ports_list.sort(key=lambda x: x.name)
        return s_ports_list, d_ports_list

    def __find_ports(self, rule_ports: list[dict]) -> list[PortObject]:
        final = []
        for port in rule_ports:
            port_id = port.get('id')
            if port_id is not None:
                if port_id not in self.port_objs:
                    self.port_objs[port_id] = self.__create_port(port)
                final.append(self.port_objs[port_id])
            else:
                final.append(self.__create_port(port))
        return final

    def __get_networks_by_rule(
        self,
        rule: dict,
    ) -> tuple[list[NetworkObject], list[GeoObject], list[NetworkObject], list[GeoObject]]:
        """Returns (s_networks, s_geos_in_networks, d_networks, d_geos_in_networks)."""
        s_networks = rule.get('sourceNetworks')
        d_networks = rule.get('destinationNetworks')
        s_networks_list: list[NetworkObject] = []
        s_geos_from_nets: list[GeoObject] = []
        d_networks_list: list[NetworkObject] = []
        d_geos_from_nets: list[GeoObject] = []
        if s_networks is not None:
            for arr_key in ('objects', 'literals'):
                arr = s_networks.get(arr_key)
                if arr:
                    nets, geos = self.__find_networks(arr)
                    s_networks_list.extend(nets)
                    s_geos_from_nets.extend(geos)
            s_networks_list.sort(key=lambda x: x.name)
        if d_networks is not None:
            for arr_key in ('objects', 'literals'):
                arr = d_networks.get(arr_key)
                if arr:
                    nets, geos = self.__find_networks(arr)
                    d_networks_list.extend(nets)
                    d_geos_from_nets.extend(geos)
            d_networks_list.sort(key=lambda x: x.name)
        return s_networks_list, s_geos_from_nets, d_networks_list, d_geos_from_nets

    def __find_networks(self, rule_networks: list[dict]) -> tuple[list[NetworkObject], list[GeoObject]]:
        """Split an FMC networks array into (network_models, geolocation_models)."""
        net_final: list[NetworkObject] = []
        geo_final: list[GeoObject] = []
        for entry in rule_networks:
            entry_type = entry.get('type', '')
            if entry_type in self._GEO_TYPES:
                geo_final.extend(self.__find_geolocations([entry]))
                continue
            network_id = entry.get('id')
            if network_id is not None:
                if network_id not in self.network_objs:
                    built = self.__create_network(entry)
                    if built is None:
                        continue
                    self.network_objs[network_id] = built
                net_final.append(self.network_objs[network_id])
            else:
                built = self.__create_network(entry)
                if built is not None:
                    net_final.append(built)
        return net_final, geo_final

    def __get_geolocations_by_rule(self, rule: dict) -> tuple[list[GeoObject], list[GeoObject]]:
        s_geos = rule.get('sourceGeolocations')
        d_geos = rule.get('destinationGeolocations')
        s_list: list[GeoObject] = []
        d_list: list[GeoObject] = []
        if s_geos is not None:
            s_list.extend(self.__find_geolocations(s_geos.get('objects', []) or []))
            s_list.extend(self.__find_geo_literals(s_geos.get('literals', []) or []))
            s_list.sort(key=lambda x: x.name)
        if d_geos is not None:
            d_list.extend(self.__find_geolocations(d_geos.get('objects', []) or []))
            d_list.extend(self.__find_geo_literals(d_geos.get('literals', []) or []))
            d_list.sort(key=lambda x: x.name)
        return s_list, d_list

    def __find_geolocations(self, refs: list[dict]) -> list[GeoObject]:
        out: list[GeoObject] = []
        for ref in refs:
            ref_id = ref.get('id', '')
            ref_name = ref.get('name', '')
            ref_type = ref.get('type', '')
            if ref_type == 'Continent':
                out.append(self.continents.get(ref_id) or Continent(ref_id, ref_name))
            elif ref_type == 'Country':
                out.append(self.countries.get(ref_id) or Country(ref_id, ref_name))
            elif ref_type == 'Geolocation':
                out.append(self.geolocations.get(ref_id) or Geolocation(ref_id, ref_name))
            else:
                out.append(GeoObject(ref_id, ref_name, ref_type or 'Geolocation'))
        return out

    def __merge_geos(self, primary: list[GeoObject], extra: list[GeoObject]) -> list[GeoObject]:
        merged: list[GeoObject] = list(primary)
        seen = {(g.geo_type, g.id or g.name) for g in merged}
        for g in extra:
            key = (g.geo_type, g.id or g.name)
            if key not in seen:
                merged.append(g)
                seen.add(key)
        merged.sort(key=lambda x: (x.geo_type, x.name))
        return merged

    def __find_geo_literals(self, literals: list[dict]) -> list[GeoObject]:
        out: list[GeoObject] = []
        for lit in literals:
            name = lit.get('name') or lit.get('countryCode') or lit.get('value') or ''
            lit_type = lit.get('type', 'Country')
            out.append(GeoObject('', name, lit_type or 'Country'))
        return out
