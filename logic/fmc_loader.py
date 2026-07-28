"""Pulls the data the analyser needs out of an FMC."""


class FMCLoader:
    def __init__(  # noqa: D107
        self,
        fmc_host: str,
        username: str | None = None,
        password: str | None = None,
        acp_name: str = 'all',
        include_hit_counts: bool = True,
        api_key: str | None = None,
        cdfmc: bool | None = None,
        verify_cert: bool | None = None,
    ) -> None:
        import fmcapi
        self._fmcapi = fmcapi
        if cdfmc is None:
            cdfmc = api_key is not None
        if api_key:
            auth_kwargs = {'api_key': api_key, 'cdfmc': cdfmc}
        elif username and password:
            auth_kwargs = {'username': username, 'password': password}
        else:
            raise ValueError(
                'Provide either api_key (cdFMC) or username and password (on-prem FMC).',
            )
        if verify_cert is None:
            # cdFMC presents a publicly trusted certificate; on-prem FMCs
            # are typically self-signed, so keep fmcapi's default there.
            verify_cert = cdfmc
        prev_verify = fmcapi.FMC.VERIFY_CERT
        fmcapi.FMC.VERIFY_CERT = verify_cert
        try:
            self.__load(fmc_host, acp_name, include_hit_counts, auth_kwargs)
        finally:
            fmcapi.FMC.VERIFY_CERT = prev_verify

    def __load(
        self,
        fmc_host: str,
        acp_name: str,
        include_hit_counts: bool,
        auth_kwargs: dict,
    ) -> None:
        with self._fmcapi.FMC(
            host=fmc_host,
            autodeploy=False,
            logging_level='NOTSET',
            timeout=120,
            **auth_kwargs,
        ) as self.fmc:
            self.protocol_port_objs = self.__safe_get(self._fmcapi.ProtocolPortObjects)
            self.port_obj_groups = self.__safe_get(self._fmcapi.PortObjectGroups)
            self.networks = self.__get_networks()
            self.network_groups = self.__safe_get(self._fmcapi.NetworkGroups)
            self.continents = self.__safe_get(self._fmcapi.Continents) if hasattr(self._fmcapi, 'Continents') else {'items': []}
            self.countries = self.__safe_get(self._fmcapi.Countries) if hasattr(self._fmcapi, 'Countries') else {'items': []}
            self.geolocations = self.__safe_get(self._fmcapi.Geolocations) if hasattr(self._fmcapi, 'Geolocations') else {'items': []}
            self.access_policies = self.__get_access_policies(acp_name)
            self.access_rules = self.__get_access_rules()
            self.hit_counts: dict[str, dict[str, dict]] = {}
            if include_hit_counts:
                self.hit_counts = self.__get_hit_counts()

    def __safe_get(self, cls) -> dict:  # noqa: ANN001
        """Best-effort .get() against an fmcapi collection class."""
        try:
            result = cls(self.fmc).get()
        except Exception:  # noqa: BLE001
            return {'items': []}
        if not isinstance(result, dict):
            return {'items': []}
        if 'items' not in result:
            result['items'] = []
        return result

    def __get_networks(self) -> dict[str, list]:
        networks: dict[str, list] = {'items': []}
        hosts = self.__safe_get(self._fmcapi.Hosts)
        networks_ = self.__safe_get(self._fmcapi.Networks)
        ranges = self.__safe_get(self._fmcapi.Ranges)
        fqdn_cls = getattr(self._fmcapi, 'FQDNS', None) or getattr(self._fmcapi, 'FQDNs', None)
        fqdns = self.__safe_get(fqdn_cls) if fqdn_cls is not None else {'items': []}
        networks['items'].extend(hosts['items'])
        networks['items'].extend(networks_['items'])
        networks['items'].extend(ranges['items'])
        networks['items'].extend(fqdns['items'])
        return networks

    def __get_access_policies(self, acp_name: str) -> dict:
        access_policies = {}
        if acp_name == 'all':
            return self.__safe_get(self._fmcapi.AccessPolicies)
        policy = self._fmcapi.AccessPolicies(self.fmc, name=acp_name).get()
        if isinstance(policy, dict) and policy.get('id') is not None:
            access_policies['items'] = [policy]
            return access_policies
        raise NameError('Wrong access policy name')

    def __get_access_rules(self) -> dict:
        access_rules: dict = {}
        for access_policy in self.access_policies.get('items', []):
            try:
                rules = self._fmcapi.AccessRules(self.fmc, acp_id=access_policy['id']).get()
            except Exception:  # noqa: BLE001
                rules = {'items': []}
            if not isinstance(rules, dict):
                rules = {'items': []}
            if 'items' not in rules:
                rules['items'] = []
            access_rules[access_policy['name']] = rules
        return access_rules

    def __get_hit_counts(self) -> dict[str, dict[str, dict]]:
        """Per-rule hit counts, aggregated across devices.

        Only queries (policy, device) pairs that PolicyAssignments confirms.
        HA pair / cluster targets are expanded to their physical members.
        fmcapi logs failed REST calls to the root logger; we mute it for the
        duration so the run isn't flooded by expected 4xx/5xx (e.g. assignment
        drift, device offline).
        """
        import logging

        devices = {}
        for d in self.__safe_get(self._fmcapi.DeviceRecords).get('items', []):
            if d.get('id'):
                devices[d['id']] = d.get('name') or d['id']

        ha_pair_members = self.__build_ha_pair_map(devices)
        cluster_members = self.__build_cluster_map(devices)

        if not devices:
            return {}

        policy_to_devices = self.__build_policy_device_map(devices, ha_pair_members, cluster_members)
        if not policy_to_devices:
            return {}

        hit_count_cls = (
            getattr(self._fmcapi, 'HitCounts', None)
            or getattr(self._fmcapi, 'HitCount', None)
            or getattr(self._fmcapi, 'AccessRuleHitCounts', None)
        )
        if hit_count_cls is None:
            return {}

        aggregated: dict[str, dict[str, dict]] = {}
        root_logger = logging.getLogger()
        prev_level = root_logger.level
        root_logger.setLevel(logging.CRITICAL)
        try:
            for acp in self.access_policies.get('items', []):
                acp_id = acp.get('id')
                if not acp_id:
                    continue
                device_ids = policy_to_devices.get(acp_id)
                if not device_ids:
                    continue
                per_rule: dict[str, dict] = {}
                for device_id in device_ids:
                    device_name = devices.get(device_id, device_id)
                    try:
                        res = hit_count_cls(self.fmc, acp_id=acp_id, device_id=device_id).get()
                    except Exception:  # noqa: BLE001
                        continue
                    if not isinstance(res, dict):
                        continue
                    for item in res.get('items', []) or []:
                        self.__merge_hit_count(per_rule, item, device_name)
                if per_rule:
                    aggregated[acp_id] = per_rule
        finally:
            root_logger.setLevel(prev_level)
        return aggregated

    def __build_policy_device_map(
        self,
        devices: dict[str, str],
        ha_pair_members: dict[str, list[str]],
        cluster_members: dict[str, list[str]],
    ) -> dict[str, list[str]]:
        """Resolve each PolicyAssignments target to its physical device id(s)."""
        out: dict[str, list[str]] = {}
        pa_cls = (
            getattr(self._fmcapi, 'PolicyAssignments', None)
            or getattr(self._fmcapi, 'AccessPolicyAssignments', None)
        )
        if pa_cls is None:
            return out
        try:
            res = pa_cls(self.fmc).get()
        except Exception:  # noqa: BLE001
            return out
        if not isinstance(res, dict):
            return out
        for item in res.get('items', []) or []:
            policy = item.get('policy') or {}
            policy_id = policy.get('id')
            if not policy_id:
                continue
            expanded: list[str] = []
            for t in item.get('targets') or []:
                tid = t.get('id')
                ttype = (t.get('type') or '').strip()
                if not tid:
                    continue
                if ttype == 'DeviceHAPair' or tid in ha_pair_members:
                    expanded.extend(ha_pair_members.get(tid, []))
                elif ttype in {'DeviceCluster', 'DeviceClusterRecord'} or tid in cluster_members:
                    expanded.extend(cluster_members.get(tid, []))
                elif tid in devices:
                    expanded.append(tid)
            seen: set[str] = set()
            deduped = [x for x in expanded if not (x in seen or seen.add(x))]
            if deduped:
                out.setdefault(policy_id, []).extend(deduped)
        return out

    def __build_ha_pair_map(self, devices: dict[str, str]) -> dict[str, list[str]]:
        """{ha_pair_id: [primary, secondary]}. Also registers members in devices."""
        out: dict[str, list[str]] = {}
        for attr in ('FTDDeviceHAPairs', 'FtdDeviceHAPairs', 'DeviceHAPairs'):
            cls = getattr(self._fmcapi, attr, None)
            if cls is None:
                continue
            try:
                res = cls(self.fmc).get()
            except Exception:  # noqa: BLE001
                continue
            if not isinstance(res, dict):
                continue
            for item in res.get('items', []) or []:
                pair_id = item.get('id')
                if not pair_id:
                    continue
                members: list[str] = []
                for role_key in ('primary', 'secondary'):
                    ref = item.get(role_key) or {}
                    mid = ref.get('id')
                    if not mid:
                        continue
                    members.append(mid)
                    devices.setdefault(mid, ref.get('name') or mid)
                if members:
                    out[pair_id] = members
            if out:
                return out
        return out

    def __build_cluster_map(self, devices: dict[str, str]) -> dict[str, list[str]]:
        """{cluster_id: [member_device_id, ...]}. Also registers members in devices."""
        out: dict[str, list[str]] = {}
        for attr in ('FTDDeviceClusters', 'FtdDeviceClusters', 'DeviceClusters'):
            cls = getattr(self._fmcapi, attr, None)
            if cls is None:
                continue
            try:
                res = cls(self.fmc).get()
            except Exception:  # noqa: BLE001
                continue
            if not isinstance(res, dict):
                continue
            for item in res.get('items', []) or []:
                cid = item.get('id')
                if not cid:
                    continue
                members: list[str] = []
                for key in ('controlDevice', 'controlNode'):
                    ref = item.get(key) or {}
                    mid = ref.get('id')
                    if mid:
                        members.append(mid)
                        devices.setdefault(mid, ref.get('name') or mid)
                for key in ('dataDevices', 'dataNodes', 'devices'):
                    for ref in item.get(key) or []:
                        mid = ref.get('id')
                        if mid:
                            members.append(mid)
                            devices.setdefault(mid, ref.get('name') or mid)
                if members:
                    out[cid] = members
            if out:
                return out
        return out

    @staticmethod
    def __merge_hit_count(per_rule: dict[str, dict], item: dict, device_name: str) -> None:
        rule = item.get('rule') or {}
        rule_id = rule.get('id')
        if not rule_id:
            return
        count = int(item.get('hitCount') or 0)

        def _to_ms(v):
            if v is None or v == '':
                return None
            if isinstance(v, (int, float)):
                return int(v)
            if isinstance(v, str):
                try:
                    return int(v)
                except ValueError:
                    pass
                try:
                    import datetime as _dt
                    return int(_dt.datetime.fromisoformat(v.replace('Z', '+00:00')).timestamp() * 1000)
                except Exception:  # noqa: BLE001
                    return None
            return None

        last = _to_ms(item.get('lastHitTimeStamp'))
        first = _to_ms(item.get('firstHitTimeStamp'))

        agg = per_rule.setdefault(rule_id, {
            'hit_count': 0,
            'last_hit_ts': None,
            'first_hit_ts': None,
            'devices': [],
            'available': True,
        })
        agg['hit_count'] += count
        if last is not None:
            agg['last_hit_ts'] = max(agg['last_hit_ts'] or 0, last)
        if first is not None:
            agg['first_hit_ts'] = first if agg['first_hit_ts'] is None else min(agg['first_hit_ts'], first)
        if count > 0 and device_name not in agg['devices']:
            agg['devices'].append(device_name)
