from app.model.request_body import RequestBody
import ipaddress
import logging
import re
import requests
import time
from urllib.parse import urlparse, urljoin

class CiscoMeraki():

    _ALLOWED_MERAKI_HOSTS = {
        'api.meraki.com',
        'api.meraki.ca',
        'api.meraki.cn',
        'api.meraki.in',
        'api.gov-meraki.com',
    }

    def __init__(self) -> None:
        self.logger = logging.getLogger()

    @staticmethod
    def _get_connection(request):
        """Extract connection params from request, falling back to parameters if needed."""
        # If passed a plain dict directly (e.g. test_connection), use it as-is
        if isinstance(request, dict):
            return request
        conn = getattr(request, 'connectionParameters', None)
        if isinstance(conn, dict) and conn.get('api_key'):
            return conn
        # Fall back to parameters if connectionParameters is missing/empty
        params = getattr(request, 'parameters', None)
        if isinstance(params, dict) and params.get('api_key'):
            return params
        raise ValueError(
            f"Cannot find api_key in connectionParameters or parameters. "
            f"Request type: {type(request).__name__}, "
            f"connectionParameters: {conn!r}"
        )

    def _get_base_url(self, connection_parameters):
        base_url = (
            connection_parameters.get('base_url') or 'https://api.meraki.com/api/v1'
        ).rstrip('/')
        parsed = urlparse(base_url)
        if (
            parsed.scheme != 'https'
            or parsed.hostname not in self._ALLOWED_MERAKI_HOSTS
            or parsed.path != '/api/v1'
            or parsed.netloc != parsed.hostname
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError(
                f"Invalid Cisco Meraki API base URL '{base_url}'. "
                f"Allowed hosts: {sorted(self._ALLOWED_MERAKI_HOSTS)}"
            )
        return base_url

    # FQDN: labels of 1-63 chars separated by dots, total ≤ 253 chars.
    _FQDN_RE = re.compile(
        r'^(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)*'
        r'[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?$'
    )
    # Meraki shard hostnames follow the pattern n<digits>.meraki.com
    _MERAKI_SHARD_RE = re.compile(r'^n\d+\.meraki\.com$')

    @classmethod
    def _is_approved_redirect_host(cls, hostname):
        return (
            hostname in cls._ALLOWED_MERAKI_HOSTS
            or bool(cls._MERAKI_SHARD_RE.fullmatch(hostname or ''))
        )

    @classmethod
    def _validate_cidr_or_any(cls, value, field_name, allow_fqdn=False):
        """Validate a comma-separated list of IP/CIDR values, 'Any', or optionally FQDNs."""
        entries = [e.strip() for e in str(value).split(',')]
        for entry in entries:
            if entry.lower() == 'any':
                continue
            # Try IP/CIDR first so dotted-decimal addresses like 999.999.999.999
            # are caught by ipaddress rather than slipping through as FQDN matches.
            try:
                ipaddress.ip_network(entry, strict=False)
                continue
            except ValueError:
                pass
            if (
                allow_fqdn
                and len(entry) <= 253
                and '.' in entry
                and cls._FQDN_RE.fullmatch(entry)
                and not entry.rsplit('.', 1)[-1].isdigit()
            ):
                continue
            raise ValueError(
                f"Invalid {field_name}: '{entry}'. "
                "Expected IP/CIDR, 'Any'" + (", or a valid FQDN" if allow_fqdn else '') + '.'
            )

    @staticmethod
    def _validate_port(value, field_name):
        """Validate a comma-separated list of port values.
        Each entry must be 'Any', a single port 1-65535, or a range like '80-443'.
        Mixing ranges and individual ports in the same value is not supported by Meraki.
        """
        entries = [e.strip() for e in str(value).split(',')]
        has_range = any(re.fullmatch(r'\d+-\d+', e) for e in entries)
        has_single = any(re.fullmatch(r'\d+', e) for e in entries)
        if has_range and has_single:
            raise ValueError(
                f"'{field_name}': mixing port ranges and individual ports "
                "in the same value is not supported."
            )
        for entry in entries:
            if entry.lower() == 'any':
                continue
            range_match = re.fullmatch(r'(\d+)-(\d+)', entry)
            if range_match:
                lo, hi = int(range_match.group(1)), int(range_match.group(2))
                if 1 <= lo <= hi <= 65535:
                    continue
                raise ValueError(
                    f"'{field_name}' range '{entry}' must be between 1 and 65535."
                )
            if re.fullmatch(r'\d+', entry) and 1 <= int(entry) <= 65535:
                continue
            raise ValueError(
                f"'{field_name}' entry '{entry}' must be 'Any', a port 1-65535, "
                "or a range like '80-443'."
            )

    # ---------------------------------------------------------------------
    # Test Connection
    # ---------------------------------------------------------------------
    def test_connection(self, connectionParameters: dict):
        try:
            conn = self._get_connection(connectionParameters)
            base_url = self._get_base_url(conn)
            api_key = conn['api_key']
            headers = {
                "X-Cisco-Meraki-API-Key": api_key,
                "Accept": "application/json",
                "Content-Type": "application/json"
            }
            resp = self._safe_request('GET', f"{base_url}/organizations", headers=headers, timeout=30)
            if resp.status_code >= 300:
                raise Exception(resp.text)
            return {'status': 'success', 'message': 'Connected to Cisco Meraki successfully.'}
        except Exception as e:
            self.logger.error("Exception while testing connection", exc_info=e)
            raise Exception(str(e))

    # ---------------------------------------------------------------------
    # Get Networks
    # ---------------------------------------------------------------------
    def meraki_get_networks(self, request: RequestBody) -> dict:
        try:
            conn = self._get_connection(request)
            base_url = self._get_base_url(conn)
            api_key = conn['api_key']
            
            headers = {
                "X-Cisco-Meraki-API-Key": api_key,
                "Accept": "application/json",
                "Content-Type": "application/json"
            }
            
            org_id = request.parameters['organizationId']

            params = {}
            if request.parameters.get('configTemplateId'):
                params['configTemplateId'] = request.parameters['configTemplateId']
            if request.parameters.get('isBoundToConfigTemplate') is not None:
                params['isBoundToConfigTemplate'] = request.parameters['isBoundToConfigTemplate']
            if request.parameters.get('tags'):
                params['tags[]'] = request.parameters['tags']
            if request.parameters.get('tagsFilterType'):
                params['tagsFilterType'] = request.parameters['tagsFilterType']
            if request.parameters.get('productTypes'):
                params['productTypes[]'] = request.parameters['productTypes']
            if request.parameters.get('perPage'):
                params['perPage'] = request.parameters['perPage']
            if request.parameters.get('startingAfter'):
                params['startingAfter'] = request.parameters['startingAfter']
            if request.parameters.get('endingBefore'):
                params['endingBefore'] = request.parameters['endingBefore']

            resp = self._get_with_retry(f"{base_url}/organizations/{org_id}/networks", params, headers)
            networks = resp.json()
            
            result = {
                "status": "success",
                "networks": networks,
                "count": len(networks)
            }
            
            link_header = resp.headers.get('Link', '')
            if 'rel="next"' in link_header:
                for link in link_header.split(','):
                    if 'rel="next"' in link:
                        result['pagination'] = {'next': link.split(';')[0].strip('<> ')}
                        break

            return result

        except Exception as e:
            self.logger.error("error while running action 'meraki_get_networks'", exc_info=e)
            raise Exception(str(e))

    # ---------------------------------------------------------------------
    # Get Devices
    # ---------------------------------------------------------------------
    def meraki_get_devices(self, request: RequestBody) -> dict:
        try:
            self.logger.error("DEBUG request type=%s connectionParameters=%r parameters=%r", type(request).__name__, getattr(request, 'connectionParameters', 'MISSING'), getattr(request, 'parameters', 'MISSING'))
            conn = self._get_connection(request)
            base_url = self._get_base_url(conn)
            api_key = conn['api_key']
            
            headers = {
                "X-Cisco-Meraki-API-Key": api_key,
                "Accept": "application/json",
                "Content-Type": "application/json"
            }
            
            org_id = request.parameters['organizationId']

            params = {}
            if request.parameters.get('perPage'):
                params['perPage'] = request.parameters['perPage']
            if request.parameters.get('startingAfter'):
                params['startingAfter'] = request.parameters['startingAfter']
            if request.parameters.get('endingBefore'):
                params['endingBefore'] = request.parameters['endingBefore']

            resp = self._get_with_retry(f"{base_url}/organizations/{org_id}/devices", params, headers)
            devices = resp.json()
            
            network_id = request.parameters.get('networkId')
            if network_id:
                devices = [d for d in devices if d.get('networkId') == network_id]
            
            product_type = request.parameters.get('productType')
            if product_type:
                devices = [d for d in devices if d.get('productType') == product_type]

            return {
                "status": "success",
                "message": "Devices fetched successfully.",
                "count": len(devices),
                "devices": devices
            }

        except Exception as e:
            self.logger.error("error while running action 'meraki_get_devices'", exc_info=e)
            raise Exception(str(e))

    # ---------------------------------------------------------------------
    # Get Device Uplink
    # ---------------------------------------------------------------------
    def meraki_get_device_uplink(self, request: RequestBody) -> dict:
        try:
            conn = self._get_connection(request)
            base_url = self._get_base_url(conn)
            api_key = conn['api_key']
            
            headers = {
                "X-Cisco-Meraki-API-Key": api_key,
                "Accept": "application/json",
                "Content-Type": "application/json"
            }
            
            org_id = request.parameters['organizationId']
            serial = request.parameters['serial']

            params = {'serials[]': serial}
            
            if request.parameters.get('networkIds'):
                params['networkIds[]'] = request.parameters['networkIds']
            if request.parameters.get('perPage'):
                params['perPage'] = request.parameters['perPage']
            if request.parameters.get('startingAfter'):
                params['startingAfter'] = request.parameters['startingAfter']
            if request.parameters.get('endingBefore'):
                params['endingBefore'] = request.parameters['endingBefore']

            resp = self._get_with_retry(f"{base_url}/organizations/{org_id}/appliance/uplink/statuses", params, headers)
            uplinks = resp.json()
            
            uplink = uplinks[0] if uplinks else None

            return {
                "status": "success",
                "message": "Device uplink fetched successfully.",
                "serial": serial,
                "uplink": uplink,
                "httpCode": 200
            }

        except Exception as e:
            self.logger.error("error while running action 'meraki_get_device_uplink'", exc_info=e)
            raise Exception(str(e))

    # ---------------------------------------------------------------------
    # Get Clients
    # ---------------------------------------------------------------------
    def meraki_get_clients(self, request: RequestBody) -> dict:
        try:
            conn = self._get_connection(request)
            base_url = self._get_base_url(conn)
            api_key = conn['api_key']
            
            headers = {
                "X-Cisco-Meraki-API-Key": api_key,
                "Accept": "application/json",
                "Content-Type": "application/json"
            }
            
            network_id = request.parameters['networkId']

            params = {}
            
            if request.parameters.get('timespan'):
                params['timespan'] = request.parameters['timespan']
            if request.parameters.get('t0'):
                params['t0'] = request.parameters['t0']
            if request.parameters.get('t1'):
                params['t1'] = request.parameters['t1']
            if request.parameters.get('perPage'):
                params['perPage'] = request.parameters['perPage']
            if request.parameters.get('startingAfter'):
                params['startingAfter'] = request.parameters['startingAfter']
            if request.parameters.get('endingBefore'):
                params['endingBefore'] = request.parameters['endingBefore']

            resp = self._get_with_retry(f"{base_url}/networks/{network_id}/clients", params, headers)
            clients = resp.json()

            return {
                "status": "success",
                "message": "Clients fetched successfully.",
                "count": len(clients),
                "clients": clients
            }

        except Exception as e:
            self.logger.error("error while running action 'meraki_get_clients'", exc_info=e)
            raise Exception(str(e))

    # ---------------------------------------------------------------------
    # Remove Device
    # ---------------------------------------------------------------------
    def meraki_remove_device(self, request: RequestBody) -> dict:
        try:
            conn = self._get_connection(request)
            base_url = self._get_base_url(conn)
            api_key = conn['api_key']
            
            headers = {
                "X-Cisco-Meraki-API-Key": api_key,
                "Accept": "application/json",
                "Content-Type": "application/json"
            }
            
            network_id = request.parameters['networkId']
            serial = request.parameters['serial']

            payload = {"serial": serial}

            resp = self._post_with_retry(
                f"{base_url}/networks/{network_id}/devices/remove",
                headers,
                payload
            )

            return {
                "status": "success",
                "message": "Device removed from network successfully.",
                "networkId": network_id,
                "serial": serial,
                "httpCode": resp.status_code
            }

        except Exception as e:
            self.logger.error("error while running action 'meraki_remove_device'", exc_info=e)
            raise Exception(str(e))

    # ---------------------------------------------------------------------
    # Update Device
    # ---------------------------------------------------------------------
    def meraki_update_device(self, request: RequestBody) -> dict:
        try:
            conn = self._get_connection(request)
            base_url = self._get_base_url(conn)
            api_key = conn['api_key']
            
            headers = {
                "X-Cisco-Meraki-API-Key": api_key,
                "Accept": "application/json",
                "Content-Type": "application/json"
            }
            
            serial = request.parameters['serial']

            payload = {}
            allowed_fields = ['name', 'tags', 'lat', 'lng', 'address', 'notes', 'moveMapMarker', 'switchProfileId', 'floorPlanId']
            
            for field in allowed_fields:
                if field in request.parameters and request.parameters[field] is not None:
                    payload[field] = request.parameters[field]

            resp = self._put_with_retry(
                f"{base_url}/devices/{serial}",
                headers,
                payload
            )

            device = resp.json()

            return {
                "status": "success",
                "message": "Device updated successfully.",
                "serial": serial,
                "device": device
            }

        except Exception as e:
            self.logger.error("error while running action 'meraki_update_device'", exc_info=e)
            raise Exception(str(e))

    # ---------------------------------------------------------------------
    # Block / Quarantine Client
    # ---------------------------------------------------------------------
    def meraki_block_client(self, request: RequestBody) -> dict:
        try:
            conn = self._get_connection(request)
            base_url = self._get_base_url(conn)
            api_key = conn['api_key']
            headers = {
                "X-Cisco-Meraki-API-Key": api_key,
                "Accept": "application/json",
                "Content-Type": "application/json"
            }
            network_id = request.parameters['networkId']
            client_id = request.parameters['clientId']
            group_policy_id = request.parameters.get('groupPolicyId')

            if group_policy_id:
                payload = {"devicePolicy": "Group policy", "groupPolicyId": group_policy_id}
                message = f"Group policy '{group_policy_id}' assigned to client successfully."
            else:
                payload = {"devicePolicy": "Blocked"}
                message = "Client blocked successfully."

            resp = self._put_with_retry(
                f"{base_url}/networks/{network_id}/clients/{client_id}/policy",
                headers,
                payload
            )
            return {
                "status": "success",
                "message": message,
                "networkId": network_id,
                "clientId": client_id,
                "policy": resp.json()
            }
        except Exception as e:
            self.logger.error("error while running action 'meraki_block_client'", exc_info=e)
            raise Exception(str(e))

    # ---------------------------------------------------------------------
    # Unblock Client
    # ---------------------------------------------------------------------
    def meraki_unblock_client(self, request: RequestBody) -> dict:
        try:
            conn = self._get_connection(request)
            base_url = self._get_base_url(conn)
            api_key = conn['api_key']
            headers = {
                "X-Cisco-Meraki-API-Key": api_key,
                "Accept": "application/json",
                "Content-Type": "application/json"
            }
            network_id = request.parameters['networkId']
            client_id = request.parameters['clientId']

            resp = self._put_with_retry(
                f"{base_url}/networks/{network_id}/clients/{client_id}/policy",
                headers,
                {"devicePolicy": "Normal"}
            )
            return {
                "status": "success",
                "message": "Client unblocked successfully.",
                "networkId": network_id,
                "clientId": client_id,
                "policy": resp.json()
            }
        except Exception as e:
            self.logger.error("error while running action 'meraki_unblock_client'", exc_info=e)
            raise Exception(str(e))

    # ---------------------------------------------------------------------
    # Update L3 Firewall Rules
    # ---------------------------------------------------------------------
    def meraki_update_l3_firewall_rules(self, request: RequestBody) -> dict:
        try:
            conn = self._get_connection(request)
            base_url = self._get_base_url(conn)
            api_key = conn['api_key']
            headers = {
                "X-Cisco-Meraki-API-Key": api_key,
                "Accept": "application/json",
                "Content-Type": "application/json"
            }
            network_id = request.parameters['networkId']
            new_rules = request.parameters['rules']
            if not isinstance(new_rules, list) or not new_rules or not all(
                isinstance(r, dict) for r in new_rules
            ):
                raise ValueError("'rules' must be a non-empty list of rule objects.")
            _VALID_PROTOCOLS = {'any', 'tcp', 'udp', 'icmp', 'icmp6'}
            for i, rule in enumerate(new_rules):
                if not rule:
                    raise ValueError(f"Rule at index {i} is empty.")
                policy = rule.get('policy')
                if policy not in ('allow', 'deny'):
                    raise ValueError(f"Rule at index {i}: 'policy' must be 'allow' or 'deny'.")
                protocol = rule.get('protocol')
                if not protocol or str(protocol).lower() not in _VALID_PROTOCOLS:
                    raise ValueError(f"Rule at index {i}: 'protocol' must be one of {sorted(_VALID_PROTOCOLS)}.")
                dest_cidr = rule.get('destCidr')
                if not dest_cidr:
                    raise ValueError(f"Rule at index {i}: 'destCidr' is required.")
                self._validate_cidr_or_any(dest_cidr, 'destCidr', allow_fqdn=True)
                src_cidr = rule.get('srcCidr')
                if not src_cidr:
                    raise ValueError(f"Rule at index {i}: 'srcCidr' is required.")
                self._validate_cidr_or_any(src_cidr, 'srcCidr', allow_fqdn=False)
                if rule.get('destPort') is not None:
                    self._validate_port(rule['destPort'], 'destPort')
                if rule.get('srcPort') is not None:
                    self._validate_port(rule['srcPort'], 'srcPort')

            replace_all = request.parameters.get('replaceAll', False)
            if not isinstance(replace_all, bool):
                raise ValueError("'replaceAll' must be a boolean.")
            url = f"{base_url}/networks/{network_id}/appliance/firewall/l3FirewallRules"

            if replace_all:
                merged_rules = new_rules
            else:
                existing = self._get_with_retry(url, {}, headers).json()
                existing_rules = existing.get('rules', [])
                # GET already excludes Meraki's special default rule — preserve all returned rules.
                # Normalise rule keys for comparison so semantically identical rules that differ
                # only in optional fields (e.g. syslogEnabled omitted vs. false) are treated as
                # duplicates and not added twice.
                existing_keys = {self._rule_key(r) for r in existing_rules}
                deduped_new = []
                for rule in new_rules:
                    key = self._rule_key(rule)
                    if key not in existing_keys:
                        deduped_new.append(rule)
                        existing_keys.add(key)
                # Prepend new rules so they take priority over existing ones
                merged_rules = deduped_new + existing_rules

            payload = {"rules": merged_rules}
            if request.parameters.get('syslogDefaultRule') is not None:
                payload['syslogDefaultRule'] = request.parameters['syslogDefaultRule']

            resp = self._put_with_retry(url, headers, payload)
            return {
                "status": "success",
                "message": "L3 firewall rules updated successfully.",
                "networkId": network_id,
                "rules": resp.json().get('rules', [])
            }
        except Exception as e:
            self.logger.error("error while running action 'meraki_update_l3_firewall_rules'", exc_info=e)
            raise Exception(str(e))

    # ---------------------------------------------------------------------
    # Update Content Filtering
    # ---------------------------------------------------------------------
    def meraki_update_content_filtering(self, request: RequestBody) -> dict:
        try:
            conn = self._get_connection(request)
            base_url = self._get_base_url(conn)
            api_key = conn['api_key']
            headers = {
                "X-Cisco-Meraki-API-Key": api_key,
                "Accept": "application/json",
                "Content-Type": "application/json"
            }
            network_id = request.parameters['networkId']

            url_category_list_size = request.parameters.get('urlCategoryListSize')
            if url_category_list_size and url_category_list_size not in ('topSites', 'fullList'):
                raise ValueError("'urlCategoryListSize' must be 'topSites' or 'fullList'.")

            update_fields = ['blockedUrlPatterns', 'blockedUrlCategories', 'allowedUrlPatterns', 'urlCategoryListSize']
            has_update = any(request.parameters.get(f) is not None for f in update_fields)
            if not has_update:
                raise ValueError("At least one update field is required.")

            for field in ('blockedUrlPatterns', 'allowedUrlPatterns'):
                value = request.parameters.get(field)
                if value is not None:
                    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                        raise ValueError(f"'{field}' must be a list of strings.")

            incoming_cats = request.parameters.get('blockedUrlCategories')
            if incoming_cats is not None:
                if not isinstance(incoming_cats, list) or not all(
                    isinstance(c, str) for c in incoming_cats
                ):
                    raise ValueError("'blockedUrlCategories' must be a list of category ID strings.")

            url = f"{base_url}/networks/{network_id}/appliance/contentFiltering"
            existing = self._get_with_retry(url, {}, headers).json()

            # Normalize existing categories unconditionally: GET returns [{id,name},...],
            # PUT always requires [id_string,...] regardless of which fields are being updated.
            existing_cat_objs = existing.get('blockedUrlCategories') or []
            existing_cat_ids = [
                c['id'] if isinstance(c, dict) else c
                for c in existing_cat_objs
            ]

            payload = {
                'blockedUrlPatterns': existing.get('blockedUrlPatterns') or [],
                'blockedUrlCategories': existing_cat_ids,
                'allowedUrlPatterns': existing.get('allowedUrlPatterns') or [],
                'urlCategoryListSize': existing.get('urlCategoryListSize', 'topSites'),
            }

            if request.parameters.get('blockedUrlPatterns') is not None:
                merged = list(dict.fromkeys(payload['blockedUrlPatterns'] + request.parameters['blockedUrlPatterns']))
                payload['blockedUrlPatterns'] = merged
            if incoming_cats is not None:
                merged_cats = list(dict.fromkeys(existing_cat_ids + incoming_cats))
                payload['blockedUrlCategories'] = merged_cats
            if request.parameters.get('allowedUrlPatterns') is not None:
                merged = list(dict.fromkeys(payload['allowedUrlPatterns'] + request.parameters['allowedUrlPatterns']))
                payload['allowedUrlPatterns'] = merged
            if url_category_list_size:
                payload['urlCategoryListSize'] = url_category_list_size

            resp = self._put_with_retry(url, headers, payload)
            return {
                "status": "success",
                "message": "Content filtering updated successfully.",
                "networkId": network_id,
                "contentFiltering": resp.json()
            }
        except Exception as e:
            self.logger.error("error while running action 'meraki_update_content_filtering'", exc_info=e)
            raise Exception(str(e))

    # ---------------------------------------------------------------------
    # Update Switch Port (disable/enable or change VLAN)
    # ---------------------------------------------------------------------
    def meraki_update_switch_port(self, request: RequestBody) -> dict:
        try:
            conn = self._get_connection(request)
            base_url = self._get_base_url(conn)
            api_key = conn['api_key']
            headers = {
                "X-Cisco-Meraki-API-Key": api_key,
                "Accept": "application/json",
                "Content-Type": "application/json"
            }
            serial = request.parameters['serial']
            port_id = request.parameters['portId']

            payload = {}
            if request.parameters.get('enabled') is not None:
                payload['enabled'] = request.parameters['enabled']
            if request.parameters.get('vlan') is not None:
                payload['vlan'] = request.parameters['vlan']
            if request.parameters.get('voiceVlan') is not None:
                payload['voiceVlan'] = request.parameters['voiceVlan']
            if request.parameters.get('type'):
                payload['type'] = request.parameters['type']
            if request.parameters.get('name'):
                payload['name'] = request.parameters['name']

            if not payload:
                raise ValueError("At least one update field is required (enabled, vlan, voiceVlan, type, name).")

            url = f"{base_url}/devices/{serial}/switch/ports/{port_id}"

            if 'enabled' in payload and not isinstance(payload['enabled'], bool):
                raise ValueError("'enabled' must be a boolean.")

            if 'vlan' in payload:
                vlan = payload['vlan']
                if isinstance(vlan, bool) or not isinstance(vlan, int) or not 1 <= vlan <= 4094:
                    raise ValueError("'vlan' must be an integer between 1 and 4094.")

            if 'voiceVlan' in payload:
                vv = payload['voiceVlan']
                if isinstance(vv, bool) or not isinstance(vv, int) or not 1 <= vv <= 4094:
                    raise ValueError("'voiceVlan' must be an integer between 1 and 4094.")

            if 'type' in payload and payload['type'] not in ('access', 'trunk'):
                raise ValueError("'type' must be 'access' or 'trunk'.")

            allow_infra = request.parameters.get('allowInfrastructureChange', False)
            if not isinstance(allow_infra, bool):
                raise ValueError("'allowInfrastructureChange' must be a boolean.")

            # Read the current port before any containment change to guard against
            # inadvertently affecting non-access ports (trunk, stack, routed, svl, dad).
            if any(k in payload for k in ('enabled', 'vlan', 'voiceVlan', 'type')):
                current_port = self._get_with_retry(url, {}, headers).json()
                current_type = current_port.get('type')
                if not current_type:
                    raise ValueError(
                        f"Unable to determine current type for port {port_id} on {serial}. "
                        "Cannot safely proceed without knowing the port type."
                    )
                target_type = payload.get('type', current_type)
                if not allow_infra and (current_type != 'access' or target_type != 'access'):
                    raise ValueError(
                        f"Port {port_id} on {serial} is a '{current_type}' port or is being "
                        "converted to a non-access type. This change may affect uplink or "
                        "infrastructure traffic. Set 'allowInfrastructureChange': true to override."
                    )

            resp = self._put_with_retry(url, headers, payload)
            return {
                "status": "success",
                "message": "Switch port updated successfully.",
                "serial": serial,
                "portId": port_id,
                "port": resp.json()
            }
        except Exception as e:
            self.logger.error("error while running action 'meraki_update_switch_port'", exc_info=e)
            raise Exception(str(e))

    # =========================
    # Internal helper methods
    # =========================

    def _rule_key(self, rule):
        """Normalised key for firewall rule deduplication.
        Compares the six routing fields case-insensitively so rules that differ
        only in optional fields (e.g. syslogEnabled omitted vs. False) are
        treated as duplicates.
        """
        fields = ('policy', 'protocol', 'srcCidr', 'srcPort', 'destCidr', 'destPort')
        return (
            tuple(str(rule.get(f, '')).strip().lower() for f in fields),
            bool(rule.get('syslogEnabled', False))
        )

    def _parse_retry_after(self, headers, default=2, cap=60):
        try:
            return max(0, min(int(headers.get('Retry-After', default)), cap))
        except (ValueError, TypeError):
            return default

    def _safe_request(self, method, url, headers, timeout=30, **kwargs):
        """Issue a single HTTP request, following redirects only to approved Meraki hosts.
        - Flattens query params into the URL once so they are not duplicated on redirects.
        - Validates redirect destinations: HTTPS, approved host, standard port, no credentials.
        - Rejects 301/302/303 on state-changing methods (POST/PUT) to avoid silent GET conversion.
        - Follows 307/308 on all methods, preserving method and body.
        """
        fn = getattr(requests, method.lower())
        # Flatten params into the URL once; do not re-apply on redirect hops.
        params = kwargs.pop('params', None)
        if params:
            url = requests.Request(method.upper(), url, params=params).prepare().url
        resp = fn(url, headers=headers, timeout=timeout, allow_redirects=False, **kwargs)
        hops = 0
        while resp.status_code in (301, 302, 303, 307, 308) and hops < 5:
            # 301/302/303 on POST/PUT would silently convert to GET — reject them.
            if method.upper() in ('POST', 'PUT') and resp.status_code in (301, 302, 303):
                raise ValueError(
                    f"Unexpected {resp.status_code} redirect on {method.upper()} request."
                )
            location = resp.headers.get('Location', '')
            if not location:
                raise ValueError("Redirect response missing Location header.")
            redirect_url = urljoin(url, location)
            parsed = urlparse(redirect_url)
            if (
                parsed.scheme != 'https'
                or not self._is_approved_redirect_host(parsed.hostname)
                or parsed.port not in (None, 443)
                or parsed.username is not None
                or parsed.password is not None
                or not parsed.path.startswith('/api/v1/')
            ):
                raise ValueError(
                    f"Redirect to untrusted location '{redirect_url}' blocked."
                )
            url = redirect_url
            resp = fn(url, headers=headers, timeout=timeout,
                      allow_redirects=False, **kwargs)
            hops += 1
        return resp

    def _get_with_retry(self, url, params, headers, max_retries=3):
        resp = None
        for attempt in range(max_retries):
            resp = self._safe_request('GET', url, headers=headers, params=params)
            if resp.status_code == 429 and attempt < max_retries - 1:
                time.sleep(self._parse_retry_after(resp.headers))
                continue
            if resp.status_code >= 300:
                raise Exception(f"HTTP {resp.status_code}: {resp.text}")
            return resp
        raise Exception(f"HTTP {resp.status_code}: {resp.text}")

    def _post_with_retry(self, url, headers, payload, max_retries=3):
        resp = None
        for attempt in range(max_retries):
            resp = self._safe_request('POST', url, headers=headers, json=payload)
            if resp.status_code == 429 and attempt < max_retries - 1:
                time.sleep(self._parse_retry_after(resp.headers))
                continue
            if resp.status_code == 204:
                return resp
            if resp.status_code >= 300:
                raise Exception(f"HTTP {resp.status_code}: {resp.text}")
            return resp
        raise Exception(f"HTTP {resp.status_code}: {resp.text}")

    def _put_with_retry(self, url, headers, payload, max_retries=3):
        resp = None
        for attempt in range(max_retries):
            resp = self._safe_request('PUT', url, headers=headers, json=payload)
            if resp.status_code == 429 and attempt < max_retries - 1:
                time.sleep(self._parse_retry_after(resp.headers))
                continue
            if resp.status_code >= 300:
                raise Exception(f"HTTP {resp.status_code}: {resp.text}")
            return resp
        raise Exception(f"HTTP {resp.status_code}: {resp.text}")