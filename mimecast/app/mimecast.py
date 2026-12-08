from app.model.request_body import RequestBody
from app.model.response_body import ResponseBody
import binascii
import logging
import json
import requests
import hmac
import hashlib
import base64
import uuid
from datetime import datetime, timedelta, timezone

_PAGE_SIZE_MIN = 1
_PAGE_SIZE_MAX = 500
_DEFAULT_OAUTH_URL = "https://api.services.mimecast.com/oauth/token"
_DEFAULT_API_V2_BASE_URL = "https://api.services.mimecast.com"


def _api_version(connection_parameters: dict) -> str:
    raw = str(connection_parameters.get("api_version") or "1.0").strip().lower()
    if raw in ("2", "2.0", "v2"):
        return "2.0"
    return "1.0"


def _require_non_empty(connection_parameters: dict, name: str) -> str:
    value = connection_parameters.get(name)
    if value is None or (isinstance(value, str) and not value.strip()):
        raise ValueError(f"Missing required connection parameter: {name}")
    return value.strip() if isinstance(value, str) else str(value)


def _init_client(connectionParameters):
    version = _api_version(connectionParameters)
    base_url = connectionParameters.get("base_url")
    if isinstance(base_url, str):
        base_url = base_url.strip().rstrip("/")
    client = {"api_version": version, "base_url": base_url or ""}
    if version == "2.0":
        if not client["base_url"]:
            client["base_url"] = _DEFAULT_API_V2_BASE_URL
        client["oauth_url"] = (
            connectionParameters.get("oauth_url") or _DEFAULT_OAUTH_URL
        ).strip()
        client["client_id"] = _require_non_empty(connectionParameters, "client_id")
        client["client_secret"] = _require_non_empty(connectionParameters, "client_secret")
        client["_access_token"] = None
        client["_token_expires_at"] = None
        return client
    client["base_url"] = _require_non_empty(connectionParameters, "base_url")
    client["access_key"] = connectionParameters["access_key"]
    client["secret_key"] = connectionParameters["secret_key"]
    client["app_id"] = connectionParameters["app_id"]
    client["app_key"] = connectionParameters["app_key"]
    return client


def _ensure_access_token(client):
    now = datetime.now(timezone.utc)
    token = client.get("_access_token")
    expires_at = client.get("_token_expires_at")
    if token and expires_at and now < expires_at:
        return token
    response = requests.post(
        client["oauth_url"],
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        data={
            "grant_type": "client_credentials",
            "client_id": client["client_id"],
            "client_secret": client["client_secret"],
        },
        timeout=30,
    )
    if response.status_code >= 300:
        raise Exception(
            f"Mimecast OAuth error HTTP {response.status_code}: "
            f"{response.text or '(empty response body)'}"
        )
    body = response.json()
    access_token = body.get("access_token")
    if not access_token:
        raise Exception("Mimecast OAuth response did not include access_token.")
    try:
        expires_in = int(body.get("expires_in", 3600))
    except (TypeError, ValueError):
        expires_in = 3600
    client["_access_token"] = access_token
    client["_token_expires_at"] = now + timedelta(seconds=max(expires_in - 60, 0))
    return access_token


def _headers_for_request(client, uri):
    if client["api_version"] == "2.0":
        return {
            "Authorization": f"Bearer {_ensure_access_token(client)}",
            "Content-Type": "application/json",
        }
    return _headers_v1(client, uri)


def _headers_v1(client, uri):
    request_id = str(uuid.uuid4())
    timestamp = datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S UTC")
    secret = str(client["secret_key"]).strip()
    secret += "=" * (-len(secret) % 4)
    try:
        secret_key_bytes = base64.b64decode(secret, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Mimecast secret_key must be a complete Base64-encoded API secret.") from exc
    data_to_sign = f"{timestamp}:{request_id}:{uri}:{client['app_key']}"
    signature = base64.b64encode(
        hmac.new(secret_key_bytes, data_to_sign.encode(), hashlib.sha1).digest()
    ).decode()
    return {
        "Authorization": f"MC {client['access_key']}:{signature}",
        "x-mc-app-id": client["app_id"],
        "x-mc-date": timestamp,
        "x-mc-req-id": request_id,
        "Content-Type": "application/json",
    }


def _post(client, uri, payload):
    url = f"{client['base_url']}{uri}"
    response = requests.post(url, headers=_headers_for_request(client, uri), json=payload, timeout=30)
    if response.status_code >= 300:
        raise Exception(f"HTTP {response.status_code}: {response.text or '(empty response body)'}")
    body = response.json()
    fail = body.get("fail")
    meta_status = body.get("meta", {}).get("status")
    if fail or (meta_status is not None and str(meta_status) != "200"):
        errors = (fail or [{}])[0].get("errors", [])
        raise Exception(f"Mimecast API error (status={meta_status}): {errors}")
    return body


def _validated_limit(parameters):
    try:
        limit = int(parameters.get("limit", 100))
    except (TypeError, ValueError):
        raise ValueError("limit must be an integer.")
    if not (_PAGE_SIZE_MIN <= limit <= _PAGE_SIZE_MAX):
        raise ValueError(f"limit must be between {_PAGE_SIZE_MIN} and {_PAGE_SIZE_MAX}.")
    return limit


class Mimecast():

    def __init__(self) -> None:
        self.logger = logging.getLogger()

    def test_connection(self, connectionParameters: dict):
        try:
            client = _init_client(connectionParameters)
            now = datetime.now(timezone.utc)
            resp = _post(client, "/api/audit/get-audit-events", {
                "meta": {"pagination": {"pageSize": 1}},
                "data": [{
                    "startDateTime": (now - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%S+0000"),
                    "endDateTime": now.strftime("%Y-%m-%dT%H:%M:%S+0000")
                }]
            })
            self.logger.debug("Mimecast test connection response: %s", json.dumps(resp))
            return {"status": "success", "message": "Connected to Mimecast successfully."}
        except Exception as e:
            self.logger.error("Exception while testing Mimecast connection", exc_info=e)
            raise Exception(str(e))

    def get_threats(self, request: RequestBody) -> ResponseBody:
        """
        Retrieves URL Protection click logs via /api/ttp/url/get-logs.
        Note: this endpoint returns URL Protection logs only, not all threat event types.
        Paginates until all pages are fetched or the limit is reached.
        """
        try:
            client = _init_client(request.connectionParameters)
            limit = _validated_limit(request.parameters)
            now = datetime.now(timezone.utc)
            base_data = {
                "oldestFirst": False,
                "route": "all",
                "scanResult": "all",
                "from": (now - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S+0000"),
                "to": now.strftime("%Y-%m-%dT%H:%M:%S+0000"),
            }
            click_logs = []
            next_page = None
            while True:
                meta = {"pagination": {"pageSize": min(limit - len(click_logs), _PAGE_SIZE_MAX)}}
                if next_page:
                    meta["pagination"]["pageToken"] = next_page
                response = _post(client, "/api/ttp/url/get-logs", {"meta": meta, "data": [base_data]})
                for entry in response.get("data", []):
                    click_logs.extend(entry.get("clickLogs", []))
                next_page = response.get("meta", {}).get("pagination", {}).get("next")
                if not next_page or len(click_logs) >= limit:
                    break
            return {"status": "success", "threats": click_logs[:limit]}
        except Exception as e:
            self.logger.error("error while running action 'get_threats'", exc_info=e)
            raise Exception(str(e))

    def block_sender(self, request: RequestBody) -> ResponseBody:
        try:
            client = _init_client(request.connectionParameters)
            sender = request.parameters["sender_email"]
            recipient = request.parameters["recipient_email"]
            response = _post(client, "/api/managedsender/permit-or-block-sender", {
                "data": [{"sender": sender, "to": recipient, "action": "block"}]
            })
            return {"status": "success", "result": response.get("data", [])}
        except Exception as e:
            self.logger.error("error while running action 'block_sender'", exc_info=e)
            raise Exception(str(e))

    def unblock_sender(self, request: RequestBody) -> ResponseBody:
        """
        Creates a permit override for the sender/recipient pair via action 'permit'.
        This does not remove an existing block policy entry; it adds a permit override.
        """
        try:
            client = _init_client(request.connectionParameters)
            sender = request.parameters["sender_email"]
            recipient = request.parameters["recipient_email"]
            response = _post(client, "/api/managedsender/permit-or-block-sender", {
                "data": [{"sender": sender, "to": recipient, "action": "permit"}]
            })
            return {"status": "success", "result": response.get("data", [])}
        except Exception as e:
            self.logger.error("error while running action 'unblock_sender'", exc_info=e)
            raise Exception(str(e))

    def list_blocked_senders(self, request: RequestBody) -> ResponseBody:
        """
        Returns blocked sender policies via /api/policy/blockedsenders/get-policy.
        Returns policy entries, not individual managed sender entries.
        """
        try:
            client = _init_client(request.connectionParameters)
            response = _post(client, "/api/policy/blockedsenders/get-policy", {"data": []})
            return {"status": "success", "policies": response.get("data", [])}
        except Exception as e:
            self.logger.error("error while running action 'list_blocked_senders'", exc_info=e)
            raise Exception(str(e))

    def remove_message(self, request: RequestBody) -> ResponseBody:
        try:
            client = _init_client(request.connectionParameters)
            message_id = request.parameters["message_id"]
            payload = {"data": [{"messageId": message_id}]}
            _post(client, "/api/message-finder/remove", payload)
            return {"status": "success", "message": "Message removed successfully."}
        except Exception as e:
            self.logger.error("error while running action 'remove_message'", exc_info=e)
            raise Exception(str(e))

    def get_url_reputation(self, request: RequestBody) -> ResponseBody:
        try:
            client = _init_client(request.connectionParameters)
            url = request.parameters["url"]
            payload = {"data": [{"url": url}]}
            response = _post(client, "/api/ttp/url/get-url", payload)
            return {"status": "success", "result": response.get("data", [])}
        except Exception as e:
            self.logger.error("error while running action 'get_url_reputation'", exc_info=e)
            raise Exception(str(e))
