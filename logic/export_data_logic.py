"""Parses data from models into easy-to-use format for Pandas."""

import yaml

from logic.builder_logic import Builder
from models import rule_rating
from models.geo_object import GeoObject
from models.network_group import NetworkGroup
from models.network_object import NetworkObject
from models.port import Port
from models.port_group import PortGroup
from models.port_object import PortObject


# Excel stores numeric cells as IEEE 754 doubles, so anything above 2^53
# loses precision and renders as scientific. Sizes above that are emitted
# as thousand-separated strings instead.
_EXCEL_SAFE_INT_MAX = 2 ** 53


def _format_size_for_excel(n):
    if n is None:
        return 0
    try:
        n_int = int(n)
    except (TypeError, ValueError):
        return n
    if n_int < 0:
        return 0
    if n_int <= _EXCEL_SAFE_INT_MAX:
        return n_int
    return '{:,}'.format(n_int)


class Data:
    def __init__(self, builder: Builder, config) -> None:  # noqa: D107, ANN001
        self.builder = builder
        with open(config, encoding='utf-8') as cfg:
            self.config = yaml.safe_load(cfg)
        self.ports_data = self.get_ports_data()
        self.networks_data = self.get_networks_data()
        self.access_rules_data = self.get_access_rules_data()
        self.access_policies_data = self.get_access_policy_data()

    def get_access_policy_data(self) -> list:
        """Creates the access policy data for export."""
        return [(
            policy.name,
            policy.enabled_rules_count(),
            policy.allowed_rules_count(),
            '{}%'.format(policy.enabled_rules_ratio()),
            '{}%'.format(policy.allowed_rules_ratio()),
            _format_size_for_excel(policy.calculate_avg_src_network_size_of_acp()),
            '/{}'.format(policy._calculate_subnet_mask(policy.calculate_avg_src_network_size_of_acp())),
            _format_size_for_excel(policy.calculate_avg_dst_network_size_of_acp()),
            '/{}'.format(policy._calculate_subnet_mask(policy.calculate_avg_dst_network_size_of_acp())),
            _format_size_for_excel(policy.calculate_avg_dst_port_size_of_acp())) for policy in self.builder.policies]

    def get_access_rules_data(self) -> dict[str, list]:
        """Per-policy access-rule rows, sorted with needs-review + worst-rated first."""
        access_rule_data = {}
        for policy in self.builder.policies:
            avg_src_ip_num = policy.calculate_avg_src_network_size_of_acp()
            avg_dst_ip_num = policy.calculate_avg_dst_network_size_of_acp()
            avg_port_number = policy.calculate_avg_dst_port_size_of_acp()
            rows = []
            for rule in policy.rules:
                src_net_static = rule.risk_category_by_src_network_static(self.config['SOURCE_NETWORK_CATEGORIES'])
                src_net_dyn = rule.risk_category_by_source_network_dynamic(avg_src_ip_num, self.config['RELATIVE_SOURCE_NETWORK_CATEGORIES'])
                dst_net_static = rule.risk_category_by_dst_network_static(self.config['DESTINATION_NETWORK_CATEGORIES'])
                dst_net_dyn = rule.risk_category_by_dst_network_dynamic(avg_dst_ip_num, self.config['RELATIVE_DESTINATION_NETWORK_CATEGORIES'])
                dst_port_static = rule.risk_category_by_dst_port_static(self.config['DESTINATION_PORT_CATEGORIES'])
                dst_port_dyn = rule.risk_category_by_destination_port_dynamic(avg_port_number, self.config['RELATIVE_DESTINATION_PORT_CATEGORIES'])

                categories = [src_net_static, src_net_dyn, dst_net_static, dst_net_dyn, dst_port_static, dst_port_dyn]
                score = rule_rating.risk_score(categories)
                rating = rule_rating.rule_rating(score)
                review = rule_rating.needs_review(rating, rule.enabled, rule.action)

                rows.append((
                    rating,
                    score,
                    'Yes' if review else 'No',
                    rule.position,
                    rule.name,
                    rule.action,
                    rule.enabled,
                    rule.hit_count if rule.hit_data_available else '',
                    rule.last_hit_iso(),
                    rule.hit_status(),
                    self.__get_zones_data_by_rule(rule.source_zones),
                    self.__get_zones_data_by_rule(rule.destination_zones),
                    self.__get_networks_data_by_rule(rule.source_networks, rule.source_geolocations),
                    self.__get_geolocations_data_by_rule(rule.source_geolocations),
                    self.__get_ports_data_by_rule(rule.source_ports),
                    self.__get_networks_data_by_rule(rule.destination_networks, rule.destination_geolocations),
                    self.__get_geolocations_data_by_rule(rule.destination_geolocations),
                    self.__get_ports_data_by_rule(rule.destination_ports),
                    _format_size_for_excel(self.__source_size_for_export(rule)),
                    '/{}'.format(rule._calculate_subnet_mask(rule.get_source_networks_size())),
                    _format_size_for_excel(self.__destination_size_for_export(rule)),
                    '/{}'.format(rule._calculate_subnet_mask(rule.get_destination_network_size())),
                    _format_size_for_excel(
                        rule.get_destination_port_size() if rule.get_destination_port_size() > 0 else 65535,
                    ),
                    src_net_static,
                    src_net_dyn,
                    dst_net_static,
                    dst_net_dyn,
                    dst_port_static,
                    dst_port_dyn,
                    ', '.join(eq.name for eq in rule.equal_with),
                    ', '.join(rev.name for rev in rule.rev_eq),
                    ', '.join(merge.name for merge in rule.merge_can),
                ))
            # Needs-review first, then by Risk Score desc, then by name.
            rows.sort(key=lambda r: (0 if r[2] == 'Yes' else 1, -r[1], r[4] or ''))
            access_rule_data[policy.name] = rows
        return access_rule_data

    def get_rating_counts(self) -> dict:
        out = {label: 0 for label in rule_rating.RATINGS}
        out['total'] = 0
        out['needs_review'] = 0
        for rows in self.access_rules_data.values():
            for row in rows:
                rating = row[0]
                out[rating] = out.get(rating, 0) + 1
                out['total'] += 1
                if row[2] == 'Yes':
                    out['needs_review'] += 1
        return out

    def get_top_rules(self, limit: int = 10) -> list:
        """Highest-scoring rules across all policies, used by the summary sheet."""
        flat = []
        for policy_name, rows in self.access_rules_data.items():
            for row in rows:
                flat.append((row[0], row[1], row[2], row[4], policy_name))
        flat.sort(key=lambda r: (0 if r[2] == 'Yes' else 1, -r[1], r[3] or ''))
        return [
            (i + 1, rating, score, review, name, pol)
            for i, (rating, score, review, name, pol) in enumerate(flat[:limit])
        ]

    def get_policy_rating_counts(self) -> dict[str, dict]:
        per_policy: dict[str, dict] = {}
        for policy_name, rows in self.access_rules_data.items():
            counts = {label: 0 for label in rule_rating.RATINGS}
            counts['needs_review'] = 0
            for row in rows:
                rating = row[0]
                counts[rating] = counts.get(rating, 0) + 1
                if row[2] == 'Yes':
                    counts['needs_review'] += 1
            per_policy[policy_name] = counts
        return per_policy

    def __source_size_for_export(self, rule) -> int:  # noqa: ANN001
        if rule.get_source_networks_size() > 0:
            return rule.get_source_networks_size()
        if rule.has_source_geolocation():
            return 0
        return 4294967296

    def __destination_size_for_export(self, rule) -> int:  # noqa: ANN001
        if rule.get_destination_network_size() > 0:
            return rule.get_destination_network_size()
        if rule.has_destination_geolocation():
            return 0
        return 4294967296

    def __get_zones_data_by_rule(self, zones: list[str]) -> str:
        if len(zones) > 0:
            return ', '.join(zones)
        return 'Any'

    def __get_ports_data_by_rule(self, ports: list[PortObject]) -> str:
        if len(ports) > 0:
            return ', '.join(port.name if port.name != '' else port.port for port in ports)
        return 'Any'

    def __get_networks_data_by_rule(
        self,
        networks: list[NetworkObject],
        geolocations: list[GeoObject] | None = None,
    ) -> str:
        """Render the network side of a rule.

        We say "Any" only when neither a network nor a geolocation restriction is set.
        If only geolocations restrict the rule, show "Any IP (geo-restricted)" so it's
        obvious to the reader that the open IP side is intentional.
        """
        if len(networks) > 0:
            return ', '.join(
                network.name if network.name != '' else str(network.value)
                for network in networks
            )
        if geolocations:
            return 'Any IP (geo-restricted)'
        return 'Any'

    def __get_geolocations_data_by_rule(self, geolocations: list[GeoObject]) -> str:
        """Render the geolocation side of a rule.

        Each entry is prefixed with its type (Continent/Country/Geolocation) so a
        reader can tell a continent rule from a country rule at a glance.
        """
        if not geolocations:
            return 'Any'
        return ', '.join('{}:{}'.format(g.geo_type, g.name) for g in geolocations)

    # ---- ports + networks tables --------------------------------------------
    def get_ports_data(self) -> list:
        ports_data = []
        ports_count = self.get_port_object()
        for port_obj in self.builder.port_objs.values():
            if isinstance(port_obj, PortGroup):
                names, protocols, ports, port_risks = '', '', '', ''
                for port in port_obj.flat_port_object_grp():
                    names += '{}\n'.format(port.name)
                    protocols += '{}\n'.format(port.protocol) if isinstance(port, Port) else '{}\n'.format(port.name)
                    ports += '{}\n'.format(port.port) if isinstance(port, Port) else '{}\n'.format(port.icmp_type)
                    port_risks += '{}\n'.format(port.is_risky_port(self.config['HIGH_RISK_PROTOCOLS']))
                ports_data.append((
                    port_obj.name, names.strip(), protocols.strip(), ports.strip(),
                    _format_size_for_excel(port_obj.get_size()),
                    port_risks.strip(),
                    ', '.join(port.name for port in port_obj.equal_with),
                    ports_count[port_obj.id],
                ))
            else:
                protocol = port_obj.protocol if isinstance(port_obj, Port) else port_obj.name
                port_port = port_obj.port if isinstance(port_obj, Port) else port_obj.icmp_type
                port_risk = str(port_obj.is_risky_port(self.config['HIGH_RISK_PROTOCOLS']))
                ports_data.append((
                    None, port_obj.name, protocol, port_port,
                    _format_size_for_excel(port_obj.get_size()),
                    port_risk,
                    ', '.join(port.name for port in port_obj.equal_with),
                    ports_count[port_obj.id],
                ))
        return ports_data

    def get_port_object(self) -> dict:
        ports = {}
        for port in self.builder.port_objs.values():
            ports[port.id] = 0
        self.port_object_count(ports)
        return ports

    def port_object_count(self, ports: dict[str, int]) -> None:
        for policy in self.builder.policies:
            for rule in policy.rules:
                for key in ports:
                    if rule.port_used_in_rule(key):
                        ports[key] += 1
                        port = self.builder.port_objs.get(key)
                        if isinstance(port, PortGroup):
                            for flat in port.flat_port_object_grp():
                                if flat.id != '':
                                    ports[flat.id] += 1

    def get_networks_data(self) -> list:
        networks_data = []
        networks_count = self.get_network_object()
        for network_obj in self.builder.network_objs.values():
            if isinstance(network_obj, NetworkGroup):
                names, ips = '', ''
                for network in network_obj.flat_network_object_grp():
                    names += '{}\n'.format(network.name)
                    if '/32' in str(network.value):
                        ips += '{}\n'.format(network.value.network)
                    else:
                        ips += '{}\n'.format(network.value)
                networks_data.append((
                    network_obj.name, network_obj.depth, names.strip(), ips.strip(),
                    _format_size_for_excel(network_obj.get_size()),
                    '/{}'.format(network_obj._calculate_subnet_mask(network_obj.get_size())),
                    ', '.join(network.name for network in network_obj.equal_with),
                    networks_count[network_obj.id],
                ))
            else:
                if '/32' in str(network_obj.value):
                    ip = str(network_obj.value.network)
                else:
                    ip = str(network_obj.value)
                subnet = '/{}'.format(network_obj._calculate_subnet_mask(network_obj.get_size()))
                networks_data.append((
                    None, None, network_obj.name, ip,
                    _format_size_for_excel(network_obj.get_size()),
                    subnet,
                    ', '.join(network.name for network in network_obj.equal_with),
                    networks_count[network_obj.id],
                ))
        return networks_data

    def get_network_object(self) -> dict:
        networks = {}
        for network in self.builder.network_objs.values():
            networks[network.id] = 0
        self.network_object_count(networks)
        return networks

    def network_object_count(self, networks: dict[str, int]) -> None:
        for policy in self.builder.policies:
            for rule in policy.rules:
                for key in networks:
                    if rule.network_used_in_rule(key):
                        networks[key] += 1
                        network = self.builder.network_objs.get(key)
                        if isinstance(network, NetworkGroup):
                            for flat in network.flat_network_object_grp():
                                if flat.id != '':
                                    networks[flat.id] += 1
