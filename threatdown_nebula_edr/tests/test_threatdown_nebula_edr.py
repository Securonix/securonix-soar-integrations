import os
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.threatdown_nebula_edr import ThreatdownNebulaEdr


CONNECTION_PARAMS = {
    "account_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
    "client_id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
    "client_secret": "c" * 64,
    "base_url": "https://api.malwarebytes.com",
    "verify_ssl": "true",
}


def make_request(parameters: dict):
    req = MagicMock()
    req.connectionParameters = CONNECTION_PARAMS
    req.parameters = parameters
    return req


def token_response():
    resp = MagicMock()
    resp.json.return_value = {"access_token": "tok-xyz", "token_type": "bearer", "expires_in": 3600}
    resp.raise_for_status = MagicMock()
    return resp


def api_response(data, status_code=200):
    resp = MagicMock()
    resp.status_code = status_code
    resp.content = b"x"
    resp.text = ""
    resp.json.return_value = data
    resp.raise_for_status = MagicMock()
    return resp


class TestThreatdownNebulaEdr(unittest.TestCase):

    def setUp(self):
        self.connector = ThreatdownNebulaEdr()

    @patch("app.threatdown_nebula_edr.requests.post")
    @patch("app.threatdown_nebula_edr.requests.request")
    def test_connection_success(self, mock_request, mock_post):
        mock_post.return_value = token_response()
        mock_request.return_value = api_response({"id": CONNECTION_PARAMS["account_id"], "name": "ACME"})
        result = self.connector.test_connection(CONNECTION_PARAMS)
        self.assertEqual(result["status"], "success")
        self.assertIn("ACME", result["message"])
        headers = mock_request.call_args.kwargs["headers"]
        self.assertEqual(headers["accountid"], CONNECTION_PARAMS["account_id"])
        self.assertTrue(mock_request.call_args.args[1].endswith("/nebula/v1/account"))

    @patch("app.threatdown_nebula_edr.requests.post")
    @patch("app.threatdown_nebula_edr.requests.request")
    def test_get_endpoint_expanded_fields(self, mock_request, mock_post):
        mock_post.return_value = token_response()
        endpoint = {
            "id": "ep-1",
            "policy_id": "pol-1",
            "group_id": "grp-1",
            "name": "WORKSTATION-01",
            "online": True,
            "is_deleted": False,
            "os_platform": "Windows",
            "last_seen_at": "2025-01-01T00:00:00Z",
        }
        mock_request.return_value = api_response(endpoint)
        result = self.connector.get_endpoint(make_request({"endpoint_id": "ep-1"}))
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["name"], "WORKSTATION-01")
        self.assertEqual(result["online"], True)
        self.assertEqual(result["results"], endpoint)

    @patch("app.threatdown_nebula_edr.requests.post")
    @patch("app.threatdown_nebula_edr.requests.request")
    def test_isolate_host_issues_job(self, mock_request, mock_post):
        mock_post.return_value = token_response()
        job_resp = {
            "jobs": [{"machine_id": "m-1", "job_id": "j-1"}],
            "total_count": 1,
            "correlation_id": "corr-1",
        }
        mock_request.return_value = api_response(job_resp)
        result = self.connector.isolate_host(make_request({"machine_ids": "m-1"}))
        self.assertEqual(result["job_id"], "j-1")
        body = mock_request.call_args.kwargs["json"]
        self.assertEqual(body["command"], "command.edr.isolation")
        self.assertEqual(body["data"], {"desktop": True, "network": True, "process": True})

    @patch("app.threatdown_nebula_edr.requests.post")
    @patch("app.threatdown_nebula_edr.requests.request")
    def test_delete_malicious_file_uses_detection_ids(self, mock_request, mock_post):
        mock_post.return_value = token_response()
        mock_request.return_value = api_response({"jobs": [], "total_count": 0, "correlation_id": "c"})
        self.connector.delete_malicious_file(
            make_request({"machine_ids": "m-1", "detection_ids": "d-1,d-2"})
        )
        body = mock_request.call_args.kwargs["json"]
        self.assertEqual(body["command"], "command.threat.quarantine.remove")
        self.assertEqual(body["data"]["delete_items"], ["d-1", "d-2"])

    @patch("app.threatdown_nebula_edr.requests.post")
    @patch("app.threatdown_nebula_edr.requests.request")
    def test_bulk_isolate_with_queries(self, mock_request, mock_post):
        mock_post.return_value = token_response()
        mock_request.return_value = api_response({"jobs": [], "total_count": 0, "correlation_id": "c"})
        self.connector.bulk_isolate_hosts(
            make_request({
                "queries_json": '[{"is_isolated": false}]',
                "isolate_network": "true",
            })
        )
        body = mock_request.call_args.kwargs["json"]
        self.assertEqual(body["queries"], [{"is_isolated": False}])
        self.assertEqual(mock_request.call_args.args[1], "https://api.malwarebytes.com/nebula/v1/jobs/bulk")

    def test_bulk_isolate_requires_target(self):
        with self.assertRaises(Exception) as ctx:
            self.connector.bulk_isolate_hosts(make_request({}))
        self.assertIn("machine_ids", str(ctx.exception))