from unittest.mock import patch, MagicMock
from app.mimecast_v2 import MimecastV2
from app.model.request_body import RequestBody
from pykson import Pykson

pykson = Pykson()
integration_class = MimecastV2()

CONN = {
    "connectionParameters": {
        "client_id": "client-id",
        "client_secret": "client-secret",
        "base_url": "https://api.services.mimecast.com",
    }
}


def make_req(parameters: dict) -> RequestBody:
    import json
    body = {**CONN, "parameters": parameters}
    return pykson.from_json(json.dumps(body), RequestBody, True)


def mock_response(json_data, status_code=200):
    mock = MagicMock()
    mock.status_code = status_code
    mock.json.return_value = json_data
    return mock


@patch("app.mimecast_v2.requests.post")
def test_get_threats(mock_post):
    mock_post.side_effect = [
        mock_response({"access_token": "tok", "expires_in": 3600}),
        mock_response({"data": [{"clickLogs": [{"id": "threat1"}]}], "meta": {"status": 200}}),
    ]
    resp = integration_class.get_threats(make_req({"limit": 1}))
    assert resp["status"] == "success"
    assert len(resp["threats"]) == 1


@patch("app.mimecast_v2.requests.post")
def test_mimecast_v2_test_connection(mock_post):
    mock_post.side_effect = [
        mock_response({"access_token": "tok", "expires_in": 3600}),
        mock_response({"meta": {"status": 200}, "data": []}),
    ]
    resp = integration_class.test_connection(CONN["connectionParameters"])
    assert resp["status"] == "success"
    assert mock_post.call_count == 2
    assert mock_post.call_args_list[1][1]["headers"]["Authorization"] == "Bearer tok"