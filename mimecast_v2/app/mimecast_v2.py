from app.model.request_body import RequestBody
from app.model.response_body import ResponseBody
import logging
import json
import requests
from datetime import datetime, timedelta, timezone

_PAGE_SIZE_MIN = 1
_PAGE_SIZE_MAX = 500
_DEFAULT_OAUTH_URL = "https://api.services.mimecast.com/oauth/token"
_DEFAULT_BASE_URL = "https://api.services.mimecast.com"


def _require_non_empty(connection_parameters: dict, name: str) -> str:
    value = connection_parameters.get(name)
    if value is None or (isinstance(value, str) and not value.strip()):
        raise ValueError(f"Missing required connection parameter: {name}")
    return value.strip() if isinstance(value, str) else str(value)


def _init_client(connection_parameters):
    base_url = connection_parameters.get("base_url")
    if isinstance(base_url, str):
        base_url = base_url.strip().rstrip("/")
    return {
        "base_url": base_url or _DEFAULT_BASE_URL,
        "oauth_url": (
            connection_parameters.get("oauth_url") or _DEFAULT_OAUTH_URL
        ).strip(),
        "client_id": _require_non_empty(connection_parameters, "client_id"),
        "client_secret": _require_non_empty(connection_parameters, "client_secret"),
        "_access_token": None,
        "_token_expires_at": None,
    }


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


def _headers(client):
    return {
        "Authorization": f"Bearer {_ensure_access_token(client)}",
        "Content-Type": "application/json",
    }


def _post(client, uri, payload):
    url = f"{client['base_url']}{uri}"
    response = requests.post(url, headers=_headers(client), json=payload, timeout=30)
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


class MimecastV2():

    def __init__(self) -> None:
        self.logger = logging.getLogger()

    def test_connection(self, connection_parameters: dict):
        try:
            client = _init_client(connection_parameters)
            now = datetime.now(timezone.utc)
            resp = _post(client, "/api/audit/get-audit-events", {
                "meta": {"pagination": {"pageSize": 1}},
                "data": [{
                    "startDateTime": (now - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%S+0000"),
                    "endDateTime": now.strftime("%Y-%m-%dT%H:%M:%S+0000")
                }]
            })
            self.logger.debug("Mimecast v2 test connection response: %s", json.dumps(resp))
            return {"status": "success", "message": "Connected to Mimecast successfully."}
        except Exception as e:
            self.logger.error("Exception while testing Mimecast v2 connection", exc_info=e)
            raise Exception(str(e))

    def get_threats(self, request: RequestBody) -> ResponseBody:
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