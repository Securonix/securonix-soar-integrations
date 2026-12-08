from app.model.request_body import RequestBody
from app.model.response_body import ResponseBody
import base64
import json
import logging
import requests
from typing import Any, Dict, List, Optional


DEFAULT_BASE_URL = "https://api.malwarebytes.com"
DEFAULT_SCOPE = "read write execute"
DEFAULT_PAGE_SIZE = 50


def _require(parameters: dict, name: str) -> str:
    value = parameters.get(name)
    if value is None or (isinstance(value, str) and not value.strip()):
        raise Exception(f"Missing required parameter: {name}")
    return value.strip() if isinstance(value, str) else str(value)


def _to_bool(value, default: bool = True) -> bool:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("true", "1", "yes")


def _parse_uuid_list(raw: str) -> List[str]:
    if not raw or not str(raw).strip():
        return []
    return [part.strip() for part in str(raw).split(",") if part.strip()]


def _optional_int(parameters: dict, name: str, default: int) -> int:
    raw = parameters.get(name)
    if raw in (None, ""):
        return default
    try:
        return int(raw)
    except (TypeError, ValueError):
        raise Exception(f"{name} must be an integer.")


def _status_out(data: Any, **extra) -> ResponseBody:
    out: Dict[str, Any] = {"status": "success", "results": data}
    out.update(extra)
    return out


def _job_issue_out(data: dict) -> ResponseBody:
    out = _status_out(data)
    out["total_count"] = data.get("total_count")
    out["correlation_id"] = data.get("correlation_id")
    jobs = data.get("jobs") or []
    if jobs:
        out["job_id"] = jobs[0].get("job_id")
        out["machine_id"] = jobs[0].get("machine_id")
    return out


def _endpoint_out(data: dict) -> ResponseBody:
    out = _status_out(data)
    for key in (
        "id", "policy_id", "group_id", "name", "online", "is_deleted",
        "os_architecture", "os_platform", "os_release_name", "last_seen_at",
    ):
        if key in data:
            out[key] = data[key]
    return out


def _job_detail_out(data: dict) -> ResponseBody:
    out = _status_out(data)
    for key in (
        "id", "machine_id", "machine_name", "command", "issued_at",
        "issued_by_email", "issued_by_name", "state", "expires_at", "scan_id",
    ):
        if key in data:
            out[key] = data[key]
    return out


class ThreatdownNebulaEdr:
    """
    ThreatDown Nebula (Malwarebytes Nebula) EDR SOAR connector.

    Auth: OAuth2 client credentials (POST /oauth2/token).
    Every Nebula API call also requires the accountid header (Nebula account UUID).
    API base: https://api.malwarebytes.com/nebula/v1
    """

    def __init__(self) -> None:
        self.logger = logging.getLogger()

    def _conn(self, connection_parameters: dict):
        account_id = _require(connection_parameters, "account_id")
        client_id = _require(connection_parameters, "client_id")
        client_secret = _require(connection_parameters, "client_secret")
        base_url = (connection_parameters.get("base_url") or DEFAULT_BASE_URL).rstrip("/")
        scope = (connection_parameters.get("oauth_scope") or DEFAULT_SCOPE).strip()
        verify = _to_bool(connection_parameters.get("verify_ssl"), True)
        return account_id, client_id, client_secret, base_url, scope, verify

    def _get_token(self, client_id, client_secret, base_url, scope, verify) -> str:
        creds = base64.b64encode(f"{client_id}:{client_secret}".encode()).decode()
        headers = {
            "Authorization": f"Basic {creds}",
            "Content-Type": "application/x-www-form-urlencoded",
        }
        data = {"grant_type": "client_credentials", "scope": scope}
        resp = requests.post(f"{base_url}/oauth2/token", headers=headers, data=data, verify=verify, timeout=30)
        resp.raise_for_status()
        body = resp.json()
        token = body.get("access_token")
        if not token:
            raise Exception("Failed to retrieve access token from ThreatDown OAuth response.")
        return token

    def _api_headers(self, token: str, account_id: str) -> dict:
        return {
            "Authorization": f"Bearer {token}",
            "accountid": account_id,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    def _request(
        self,
        method: str,
        path: str,
        connection_parameters: dict,
        body: Optional[dict] = None,
        params: Optional[dict] = None,
    ) -> dict:
        account_id, client_id, client_secret, base_url, scope, verify = self._conn(connection_parameters)
        token = self._get_token(client_id, client_secret, base_url, scope, verify)
        url = f"{base_url}{path}"
        resp = requests.request(
            method,
            url,
            headers=self._api_headers(token, account_id),
            json=body,
            params=params,
            verify=verify,
            timeout=60,
        )
        if resp.status_code >= 400:
            detail = resp.text or resp.reason
            raise Exception(f"ThreatDown Nebula API error HTTP {resp.status_code}: {detail}")
        if resp.status_code == 204 or not resp.content:
            return {}
        return resp.json()

    def _issue_job(
        self,
        connection_parameters: dict,
        machine_ids: List[str],
        command: str,
        data: Optional[dict] = None,
    ) -> dict:
        if not machine_ids:
            raise Exception("At least one machine_id is required.")
        payload: Dict[str, Any] = {"machine_ids": machine_ids, "command": command}
        if data:
            payload["data"] = data
        return self._request("POST", "/nebula/v1/jobs", connection_parameters, body=payload)

    def _isolation_data(self, parameters: dict) -> dict:
        return {
            "desktop": _to_bool(parameters.get("isolate_desktop"), True),
            "network": _to_bool(parameters.get("isolate_network"), True),
            "process": _to_bool(parameters.get("isolate_process"), True),
        }

    def _scan_data(self, parameters: dict, remediate: bool) -> dict:
        scan_type = parameters.get("scan_type") or "ThreatScan"
        return {"scan_settings": {"type": scan_type, "remove": remediate}}

    # ------------------------------------------------------------------
    # Connection test
    # ------------------------------------------------------------------
    def test_connection(self, connection_parameters: dict):
        try:
            data = self._request("GET", "/nebula/v1/account", connection_parameters)
            name = data.get("name") or data.get("id") or connection_parameters.get("account_id")
            return {"status": "success", "message": f"Connected to ThreatDown Nebula account {name}."}
        except Exception as exc:
            self.logger.error("Exception while testing ThreatDown Nebula connection", exc_info=exc)
            raise Exception(str(exc))

    # ------------------------------------------------------------------
    # Investigate
    # ------------------------------------------------------------------
    def search_endpoints(self, request: RequestBody) -> ResponseBody:
        """Search managed endpoints (POST /nebula/v1/endpoints)."""
        try:
            body: Dict[str, Any] = {}
            mapping = (
                ("machine_id", "machine_id"),
                ("host_name", "host_name.keyword"),
                ("name_multi_search", "name_multi_search"),
                ("policy_name", "policy_name"),
                ("policy_id", "policy_id"),
                ("domain_name", "domain_name"),
            )
            for param_key, api_key in mapping:
                val = request.parameters.get(param_key)
                if val not in (None, ""):
                    body[api_key] = val
            if request.parameters.get("is_isolated") not in (None, ""):
                body["is_isolated"] = _to_bool(request.parameters.get("is_isolated"))
            if request.parameters.get("infection_found") not in (None, ""):
                body["infection_found"] = _to_bool(request.parameters.get("infection_found"))
            body["page_size"] = _optional_int(request.parameters, "page_size", DEFAULT_PAGE_SIZE)
            if request.parameters.get("next_cursor"):
                body["next_cursor"] = request.parameters["next_cursor"]
            data = self._request("POST", "/nebula/v1/endpoints", request.connectionParameters, body=body)
            self.logger.debug("search_endpoints response: %s", json.dumps(data))
            return _status_out(
                data,
                total_count=data.get("total_count"),
                next_cursor=data.get("next_cursor"),
            )
        except Exception as exc:
            self.logger.error("Exception in search_endpoints", exc_info=exc)
            raise Exception(str(exc))

    def get_endpoint(self, request: RequestBody) -> ResponseBody:
        """Get one endpoint by ID (GET /nebula/v1/endpoints/{id})."""
        endpoint_id = _require(request.parameters, "endpoint_id")
        try:
            data = self._request(
                "GET",
                f"/nebula/v1/endpoints/{endpoint_id}",
                request.connectionParameters,
            )
            self.logger.debug("get_endpoint response: %s", json.dumps(data))
            return _endpoint_out(data)
        except Exception as exc:
            self.logger.error("Exception in get_endpoint", exc_info=exc)
            raise Exception(str(exc))

    def search_detections(self, request: RequestBody) -> ResponseBody:
        """Search threat detections (POST /nebula/v1/detections)."""
        try:
            body: Dict[str, Any] = {}
            for key in (
                "machine_id", "threat_name", "category", "status", "path",
                "job_id", "protection_status",
            ):
                val = request.parameters.get(key)
                if val not in (None, ""):
                    body[key] = val
            for key in ("scanned_at_after", "scanned_at_before", "reported_at_after", "reported_at_before"):
                val = request.parameters.get(key)
                if val not in (None, ""):
                    body[key] = val
            body["page_size"] = _optional_int(request.parameters, "page_size", DEFAULT_PAGE_SIZE)
            if request.parameters.get("next_cursor"):
                body["next_cursor"] = request.parameters["next_cursor"]
            data = self._request("POST", "/nebula/v1/detections", request.connectionParameters, body=body)
            self.logger.debug("search_detections response: %s", json.dumps(data))
            return _status_out(
                data,
                total_count=data.get("total_count"),
                next_cursor=data.get("next_cursor"),
            )
        except Exception as exc:
            self.logger.error("Exception in search_detections", exc_info=exc)
            raise Exception(str(exc))

    def get_job(self, request: RequestBody) -> ResponseBody:
        """Get job status (GET /nebula/v1/jobs/{id})."""
        job_id = _require(request.parameters, "job_id")
        try:
            data = self._request("GET", f"/nebula/v1/jobs/{job_id}", request.connectionParameters)
            self.logger.debug("get_job response: %s", json.dumps(data))
            return _job_detail_out(data)
        except Exception as exc:
            self.logger.error("Exception in get_job", exc_info=exc)
            raise Exception(str(exc))

    def search_jobs(self, request: RequestBody) -> ResponseBody:
        """Search jobs (POST /nebula/v1/jobs/search)."""
        try:
            body: Dict[str, Any] = {}
            for key in ("id", "command", "machine_id", "issued_at_after", "issued_at_before", "status"):
                val = request.parameters.get(key)
                if val not in (None, ""):
                    body[key] = val
            body["page_size"] = _optional_int(request.parameters, "page_size", DEFAULT_PAGE_SIZE)
            if request.parameters.get("next_cursor"):
                body["next_cursor"] = request.parameters["next_cursor"]
            data = self._request("POST", "/nebula/v1/jobs/search", request.connectionParameters, body=body)
            self.logger.debug("search_jobs response: %s", json.dumps(data))
            return _status_out(
                data,
                total_count=data.get("total_count"),
                next_cursor=data.get("next_cursor"),
            )
        except Exception as exc:
            self.logger.error("Exception in search_jobs", exc_info=exc)
            raise Exception(str(exc))

    def list_endpoint_quarantine(self, request: RequestBody) -> ResponseBody:
        """List quarantined items on one endpoint."""
        endpoint_id = _require(request.parameters, "endpoint_id")
        try:
            params = {}
            if request.parameters.get("next_cursor"):
                params["next_cursor"] = request.parameters["next_cursor"]
            if request.parameters.get("page_size"):
                params["page_size"] = _optional_int(request.parameters, "page_size", DEFAULT_PAGE_SIZE)
            data = self._request(
                "GET",
                f"/nebula/v1/endpoints/{endpoint_id}/quarantine",
                request.connectionParameters,
                params=params or None,
            )
            self.logger.debug("list_endpoint_quarantine response: %s", json.dumps(data))
            return _status_out(data, total_count=data.get("total_count"), next_cursor=data.get("next_cursor"))
        except Exception as exc:
            self.logger.error("Exception in list_endpoint_quarantine", exc_info=exc)
            raise Exception(str(exc))

    # ------------------------------------------------------------------
    # Response actions (jobs)
    # ------------------------------------------------------------------
    def isolate_host(self, request: RequestBody) -> ResponseBody:
        """Isolate endpoint(s) — command.edr.isolation."""
        machine_ids = _parse_uuid_list(_require(request.parameters, "machine_ids"))
        try:
            data = self._issue_job(
                request.connectionParameters,
                machine_ids,
                "command.edr.isolation",
                self._isolation_data(request.parameters),
            )
            return _job_issue_out(data)
        except Exception as exc:
            self.logger.error("Exception in isolate_host", exc_info=exc)
            raise Exception(str(exc))

    def unisolate_host(self, request: RequestBody) -> ResponseBody:
        """Remove endpoint isolation — command.edr.unlock."""
        machine_ids = _parse_uuid_list(_require(request.parameters, "machine_ids"))
        try:
            data = self._issue_job(request.connectionParameters, machine_ids, "command.edr.unlock")
            return _job_issue_out(data)
        except Exception as exc:
            self.logger.error("Exception in unisolate_host", exc_info=exc)
            raise Exception(str(exc))

    def bulk_isolate_hosts(self, request: RequestBody) -> ResponseBody:
        """Isolate many endpoints via POST /nebula/v1/jobs/bulk."""
        machine_ids = _parse_uuid_list(request.parameters.get("machine_ids", ""))
        queries_raw = request.parameters.get("queries_json")
        if not machine_ids and not queries_raw:
            raise Exception("Provide machine_ids and/or queries_json for bulk isolation.")
        body: Dict[str, Any] = {
            "command": "command.edr.isolation",
            "data": self._isolation_data(request.parameters),
        }
        if machine_ids:
            body["endpoints"] = [{"id": mid} for mid in machine_ids]
        if queries_raw:
            try:
                queries = json.loads(queries_raw)
            except json.JSONDecodeError as err:
                raise Exception(f"queries_json must be valid JSON: {err}") from err
            if not isinstance(queries, list):
                raise Exception("queries_json must be a JSON array of endpoint search filters.")
            body["queries"] = queries
        try:
            data = self._request("POST", "/nebula/v1/jobs/bulk", request.connectionParameters, body=body)
            return _job_issue_out(data)
        except Exception as exc:
            self.logger.error("Exception in bulk_isolate_hosts", exc_info=exc)
            raise Exception(str(exc))

    def scan_host(self, request: RequestBody) -> ResponseBody:
        """Scan without automatic remediation — command.threat.scan."""
        machine_ids = _parse_uuid_list(_require(request.parameters, "machine_ids"))
        try:
            data = self._issue_job(
                request.connectionParameters,
                machine_ids,
                "command.threat.scan",
                self._scan_data(request.parameters, remediate=False),
            )
            return _job_issue_out(data)
        except Exception as exc:
            self.logger.error("Exception in scan_host", exc_info=exc)
            raise Exception(str(exc))

    def quarantine_malicious_file(self, request: RequestBody) -> ResponseBody:
        """Scan and remediate (quarantine) — command.threat.scan.remediate."""
        machine_ids = _parse_uuid_list(_require(request.parameters, "machine_ids"))
        try:
            data = self._issue_job(
                request.connectionParameters,
                machine_ids,
                "command.threat.scan.remediate",
                self._scan_data(request.parameters, remediate=True),
            )
            return _job_issue_out(data)
        except Exception as exc:
            self.logger.error("Exception in quarantine_malicious_file", exc_info=exc)
            raise Exception(str(exc))

    def delete_malicious_file(self, request: RequestBody) -> ResponseBody:
        """Delete quarantined items — command.threat.quarantine.remove."""
        machine_ids = _parse_uuid_list(_require(request.parameters, "machine_ids"))
        detection_ids = _parse_uuid_list(_require(request.parameters, "detection_ids"))
        try:
            data = self._issue_job(
                request.connectionParameters,
                machine_ids,
                "command.threat.quarantine.remove",
                {"delete_items": detection_ids},
            )
            return _job_issue_out(data)
        except Exception as exc:
            self.logger.error("Exception in delete_malicious_file", exc_info=exc)
            raise Exception(str(exc))

    def restore_quarantined_file(self, request: RequestBody) -> ResponseBody:
        """Restore quarantined items — command.threat.quarantine.restore."""
        machine_ids = _parse_uuid_list(_require(request.parameters, "machine_ids"))
        detection_ids = _parse_uuid_list(_require(request.parameters, "detection_ids"))
        try:
            data = self._issue_job(
                request.connectionParameters,
                machine_ids,
                "command.threat.quarantine.restore",
                {"restore_items": detection_ids},
            )
            return _job_issue_out(data)
        except Exception as exc:
            self.logger.error("Exception in restore_quarantined_file", exc_info=exc)
            raise Exception(str(exc))

    def reboot_endpoint(self, request: RequestBody) -> ResponseBody:
        """Reboot endpoint — command.asset.reboot."""
        machine_ids = _parse_uuid_list(_require(request.parameters, "machine_ids"))
        try:
            data = self._issue_job(request.connectionParameters, machine_ids, "command.asset.reboot")
            return _job_issue_out(data)
        except Exception as exc:
            self.logger.error("Exception in reboot_endpoint", exc_info=exc)
            raise Exception(str(exc))