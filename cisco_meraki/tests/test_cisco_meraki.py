from app.cisco_meraki import CiscoMeraki
from app.model.request_body import RequestBody
from pykson import Pykson
from unittest.mock import patch, Mock
import json

pykson = Pykson()
integration_class = CiscoMeraki()


@patch('requests.get')
def test_cisco_meraki_test_connection(mock_get):
    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = [{"id": "123", "name": "Test Org"}]
    mock_get.return_value = mock_response

    conn_params = {
        "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
    }

    resp = integration_class.test_connection(conn_params)

    assert resp is not None
    assert resp["status"] == "success"
    assert resp["message"] == "Connected to Cisco Meraki successfully."


@patch('requests.get')
def test_meraki_get_networks(mock_get):
    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = [
        {
            "id": "N_123",
            "organizationId": "123456",
            "name": "Main Office",
            "productTypes": ["appliance", "switch"],
            "timeZone": "America/Los_Angeles",
            "tags": ["production"],
            "isBoundToConfigTemplate": False
        },
        {
            "id": "N_456",
            "organizationId": "123456",
            "name": "Branch Office",
            "productTypes": ["wireless"],
            "timeZone": "America/New_York",
            "tags": ["branch"],
            "isBoundToConfigTemplate": True
        }
    ]
    mock_response.headers = {}
    mock_get.return_value = mock_response

    req = """
    {
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "organizationId": "123456",
            "perPage": 50
        }
    }
    """

    req = pykson.from_json(req, RequestBody, True)
    resp = integration_class.meraki_get_networks(req)

    assert resp is not None
    assert resp["status"] == "success"
    assert resp["count"] == 2
    assert len(resp["networks"]) == 2
    assert resp["networks"][0]["id"] == "N_123"
    assert resp["networks"][1]["name"] == "Branch Office"


@patch('requests.get')
def test_meraki_get_devices(mock_get):
    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = [
        {
            "name": "MX-Device-1",
            "serial": "Q2XX-XXXX-XXXX",
            "mac": "00:11:22:33:44:55",
            "networkId": "N_123",
            "productType": "appliance",
            "model": "MX64"
        },
        {
            "name": "MS-Switch-1",
            "serial": "Q3XX-XXXX-XXXX",
            "mac": "00:11:22:33:44:66",
            "networkId": "N_123",
            "productType": "switch",
            "model": "MS120-8"
        },
        {
            "name": "MR-AP-1",
            "serial": "Q4XX-XXXX-XXXX",
            "mac": "00:11:22:33:44:77",
            "networkId": "N_456",
            "productType": "wireless",
            "model": "MR36"
        }
    ]
    mock_response.headers = {}
    mock_get.return_value = mock_response

    req = """
    {
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "organizationId": "123456"
        }
    }
    """

    req = pykson.from_json(req, RequestBody, True)
    resp = integration_class.meraki_get_devices(req)

    assert resp is not None
    assert resp["status"] == "success"
    assert resp["message"] == "Devices fetched successfully."
    assert resp["count"] == 3
    assert len(resp["devices"]) == 3


@patch('requests.get')
def test_meraki_get_devices_with_filters(mock_get):
    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = [
        {
            "name": "MX-Device-1",
            "serial": "Q2XX-XXXX-XXXX",
            "networkId": "N_123",
            "productType": "appliance"
        },
        {
            "name": "MS-Switch-1",
            "serial": "Q3XX-XXXX-XXXX",
            "networkId": "N_123",
            "productType": "switch"
        },
        {
            "name": "MR-AP-1",
            "serial": "Q4XX-XXXX-XXXX",
            "networkId": "N_456",
            "productType": "wireless"
        }
    ]
    mock_response.headers = {}
    mock_get.return_value = mock_response

    req = """
    {
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "organizationId": "123456",
            "networkId": "N_123",
            "productType": "appliance"
        }
    }
    """

    req = pykson.from_json(req, RequestBody, True)
    resp = integration_class.meraki_get_devices(req)

    assert resp is not None
    assert resp["status"] == "success"
    assert resp["count"] == 1
    assert len(resp["devices"]) == 1
    assert resp["devices"][0]["productType"] == "appliance"
    assert resp["devices"][0]["networkId"] == "N_123"


@patch('requests.get')
def test_meraki_get_device_uplink(mock_get):
    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = [
        {
            "networkId": "N_123",
            "serial": "Q2XX-ABCD-5678",
            "model": "MX64",
            "uplinks": [
                {
                    "interface": "wan1",
                    "status": "active",
                    "ip": "192.168.1.1",
                    "gateway": "192.168.1.254",
                    "publicIp": "1.2.3.4",
                    "dns": "8.8.8.8"
                },
                {
                    "interface": "wan2",
                    "status": "ready",
                    "ip": "10.0.0.1"
                }
            ]
        }
    ]
    mock_response.headers = {}
    mock_get.return_value = mock_response

    req = """
    {
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "organizationId": "123456",
            "serial": "Q2XX-ABCD-5678"
        }
    }
    """

    req = pykson.from_json(req, RequestBody, True)
    resp = integration_class.meraki_get_device_uplink(req)

    assert resp is not None
    assert resp["status"] == "success"
    assert resp["message"] == "Device uplink fetched successfully."
    assert resp["serial"] == "Q2XX-ABCD-5678"
    assert resp["uplink"] is not None
    assert resp["uplink"]["serial"] == "Q2XX-ABCD-5678"
    assert resp["uplink"]["model"] == "MX64"
    assert len(resp["uplink"]["uplinks"]) == 2
    assert resp["httpCode"] == 200


@patch('requests.get')
def test_meraki_get_device_uplink_not_found(mock_get):
    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = []  # No uplink found
    mock_response.headers = {}
    mock_get.return_value = mock_response

    req = """
    {
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "organizationId": "123456",
            "serial": "Q2XX-XXXX-XXXX"
        }
    }
    """

    req = pykson.from_json(req, RequestBody, True)
    resp = integration_class.meraki_get_device_uplink(req)

    assert resp is not None
    assert resp["status"] == "success"
    assert resp["serial"] == "Q2XX-XXXX-XXXX"
    assert resp["uplink"] is None


@patch('requests.get')
def test_meraki_get_clients(mock_get):
    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = [
        {
            "id": "client1",
            "mac": "00:11:22:33:44:55",
            "ip": "192.168.1.100",
            "description": "Laptop",
            "firstSeen": 1234567890,
            "lastSeen": 1234567900,
            "status": "Online",
            "usage": {"sent": 1000, "recv": 2000}
        },
        {
            "id": "client2",
            "mac": "00:11:22:33:44:66",
            "ip": "192.168.1.101",
            "description": "Phone",
            "firstSeen": 1234567800,
            "lastSeen": 1234567850,
            "status": "Offline"
        }
    ]
    mock_response.headers = {}
    mock_get.return_value = mock_response

    req = """
    {
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "timespan": 86400
        }
    }
    """

    req = pykson.from_json(req, RequestBody, True)
    resp = integration_class.meraki_get_clients(req)

    assert resp is not None
    assert resp["status"] == "success"
    assert resp["message"] == "Clients fetched successfully."
    assert resp["count"] == 2
    assert len(resp["clients"]) == 2
    assert resp["clients"][0]["mac"] == "00:11:22:33:44:55"
    assert resp["clients"][1]["status"] == "Offline"


@patch('requests.get')
def test_meraki_get_clients_with_t0_t1(mock_get):
    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = [
        {
            "id": "client1",
            "mac": "00:11:22:33:44:55",
            "ip": "192.168.1.100",
            "status": "Online"
        }
    ]
    mock_response.headers = {}
    mock_get.return_value = mock_response

    req = """
    {
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "t0": "2024-01-01T00:00:00Z",
            "t1": "2024-01-02T00:00:00Z"
        }
    }
    """

    req = pykson.from_json(req, RequestBody, True)
    resp = integration_class.meraki_get_clients(req)

    assert resp is not None
    assert resp["status"] == "success"
    assert resp["count"] == 1
    assert resp["clients"][0]["mac"] == "00:11:22:33:44:55"


@patch('requests.post')
def test_meraki_remove_device(mock_post):
    mock_response = Mock()
    mock_response.status_code = 204  # No Content
    mock_post.return_value = mock_response

    req = """
    {
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "serial": "Q2XX-ABCD-5678"
        }
    }
    """

    req = pykson.from_json(req, RequestBody, True)
    resp = integration_class.meraki_remove_device(req)

    assert resp is not None
    assert resp["status"] == "success"
    assert resp["message"] == "Device removed from network successfully."
    assert resp["networkId"] == "N_123"
    assert resp["serial"] == "Q2XX-ABCD-5678"
    assert resp["httpCode"] == 204

    # Verify the POST call was made correctly
    mock_post.assert_called_once()
    call_args = mock_post.call_args
    assert "networks/N_123/devices/remove" in call_args[0][0]
    assert call_args[1]["json"] == {"serial": "Q2XX-ABCD-5678"}


@patch('requests.put')
def test_meraki_update_device(mock_put):
    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "serial": "Q2XX-ABCD-5678",
        "name": "Updated Device",
        "tags": ["production", "updated"],
        "lat": 37.4180951,
        "lng": -122.098531,
        "address": "1600 Pennsylvania Ave",
        "notes": "Updated notes",
        "model": "MX64"
    }
    mock_put.return_value = mock_response

    req = """
    {
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "serial": "Q2XX-ABCD-5678",
            "name": "Updated Device",
            "tags": ["production", "updated"],
            "lat": 37.4180951,
            "lng": -122.098531,
            "address": "1600 Pennsylvania Ave",
            "notes": "Updated notes"
        }
    }
    """

    req = pykson.from_json(req, RequestBody, True)
    resp = integration_class.meraki_update_device(req)

    assert resp is not None
    assert resp["status"] == "success"
    assert resp["message"] == "Device updated successfully."
    assert resp["serial"] == "Q2XX-ABCD-5678"
    assert resp["device"]["name"] == "Updated Device"
    assert len(resp["device"]["tags"]) == 2

    # Verify the PUT call was made correctly
    mock_put.assert_called_once()
    call_args = mock_put.call_args
    assert "devices/Q2XX-ABCD-5678" in call_args[0][0]
    assert call_args[1]["json"]["name"] == "Updated Device"


@patch('requests.put')
def test_meraki_block_client(mock_put):
    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = {"devicePolicy": "Blocked", "clientId": "client1"}
    mock_put.return_value = mock_response

    req = """
    {
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "clientId": "client1"
        }
    }
    """
    req = pykson.from_json(req, RequestBody, True)
    resp = integration_class.meraki_block_client(req)

    assert resp["status"] == "success"
    assert resp["message"] == "Client blocked successfully."
    assert resp["networkId"] == "N_123"
    assert resp["clientId"] == "client1"
    assert resp["policy"]["devicePolicy"] == "Blocked"

    call_args = mock_put.call_args
    assert "networks/N_123/clients/client1/policy" in call_args[0][0]
    assert call_args[1]["json"]["devicePolicy"] == "Blocked"


@patch('requests.put')
def test_meraki_block_client_with_group_policy(mock_put):
    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = {"devicePolicy": "Group policy", "groupPolicyId": "gp_quarantine"}
    mock_put.return_value = mock_response

    req = """
    {
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "clientId": "client1",
            "groupPolicyId": "gp_quarantine"
        }
    }
    """
    req = pykson.from_json(req, RequestBody, True)
    resp = integration_class.meraki_block_client(req)

    assert resp["status"] == "success"
    assert "gp_quarantine" in resp["message"]
    assert "Group policy" in resp["message"]
    call_args = mock_put.call_args
    assert call_args[1]["json"]["devicePolicy"] == "Group policy"
    assert call_args[1]["json"]["groupPolicyId"] == "gp_quarantine"


@patch('requests.put')
def test_meraki_unblock_client(mock_put):
    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = {"devicePolicy": "Normal", "clientId": "client1"}
    mock_put.return_value = mock_response

    req = """
    {
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "clientId": "client1"
        }
    }
    """
    req = pykson.from_json(req, RequestBody, True)
    resp = integration_class.meraki_unblock_client(req)

    assert resp["status"] == "success"
    assert resp["message"] == "Client unblocked successfully."
    assert resp["networkId"] == "N_123"
    assert resp["clientId"] == "client1"
    assert resp["policy"]["devicePolicy"] == "Normal"

    call_args = mock_put.call_args
    assert "networks/N_123/clients/client1/policy" in call_args[0][0]
    assert call_args[1]["json"] == {"devicePolicy": "Normal"}


@patch('requests.put')
@patch('requests.get')
def test_meraki_update_l3_firewall_rules(mock_get, mock_put):
    existing_rules = [
        {"comment": "Existing rule", "policy": "deny", "protocol": "any",
         "srcPort": "Any", "srcCidr": "Any", "destPort": "Any",
         "destCidr": "10.0.0.1/32", "syslogEnabled": False},
    ]
    new_rule = {"comment": "Block malicious IP", "policy": "deny", "protocol": "any",
                "srcPort": "Any", "srcCidr": "Any", "destPort": "Any",
                "destCidr": "192.0.2.1/32", "syslogEnabled": True}

    get_response = Mock()
    get_response.status_code = 200
    get_response.json.return_value = {"rules": existing_rules}
    mock_get.return_value = get_response

    put_response = Mock()
    put_response.status_code = 200
    put_response.json.return_value = {"rules": [new_rule] + existing_rules}
    mock_put.return_value = put_response

    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "rules": [new_rule]
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    resp = integration_class.meraki_update_l3_firewall_rules(req)

    assert resp["status"] == "success"
    assert resp["networkId"] == "N_123"
    assert len(resp["rules"]) == 2

    # Verify GET was called to fetch existing rules
    mock_get.assert_called_once()
    assert "l3FirewallRules" in mock_get.call_args[0][0]

    # Verify PUT contains both new and existing rules (new rule prepended)
    put_payload = mock_put.call_args[1]["json"]["rules"]
    assert put_payload[0]["destCidr"] == "192.0.2.1/32"
    assert put_payload[1]["destCidr"] == "10.0.0.1/32"


@patch('requests.put')
@patch('requests.get')
def test_meraki_update_content_filtering(mock_get, mock_put):
    get_response = Mock()
    get_response.status_code = 200
    get_response.json.return_value = {
        "blockedUrlPatterns": ["existing.com"],
        "blockedUrlCategories": [],
        "allowedUrlPatterns": [],
        "urlCategoryListSize": "topSites"
    }
    mock_get.return_value = get_response

    put_response = Mock()
    put_response.status_code = 200
    put_response.json.return_value = {
        "blockedUrlPatterns": ["existing.com", "evil.com", "*.malware.net"],
        "blockedUrlCategories": [],
        "allowedUrlPatterns": [],
        "urlCategoryListSize": "topSites"
    }
    mock_put.return_value = put_response

    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "blockedUrlPatterns": ["evil.com", "*.malware.net"]
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    resp = integration_class.meraki_update_content_filtering(req)

    assert resp["status"] == "success"
    assert resp["networkId"] == "N_123"
    assert "blockedUrlPatterns" in resp["contentFiltering"]

    # Verify GET was called to fetch existing config
    mock_get.assert_called_once()
    assert "contentFiltering" in mock_get.call_args[0][0]

    # Verify PUT merges existing + new patterns
    put_payload = mock_put.call_args[1]["json"]
    assert "existing.com" in put_payload["blockedUrlPatterns"]
    assert "evil.com" in put_payload["blockedUrlPatterns"]
    assert "*.malware.net" in put_payload["blockedUrlPatterns"]


@patch('requests.put')
@patch('requests.get')
def test_meraki_update_switch_port_disable(mock_get, mock_put):
    get_response = Mock()
    get_response.status_code = 200
    get_response.json.return_value = {"portId": "3", "type": "access", "vlan": 1, "enabled": True}
    mock_get.return_value = get_response

    put_response = Mock()
    put_response.status_code = 200
    put_response.json.return_value = {"portId": "3", "enabled": False, "vlan": 1, "type": "access"}
    mock_put.return_value = put_response

    req = """
    {
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "serial": "Q3XX-ABCD-5678",
            "portId": "3",
            "enabled": false
        }
    }
    """
    req = pykson.from_json(req, RequestBody, True)
    resp = integration_class.meraki_update_switch_port(req)

    assert resp["status"] == "success"
    assert resp["message"] == "Switch port updated successfully."
    assert resp["serial"] == "Q3XX-ABCD-5678"
    assert resp["portId"] == "3"
    assert resp["port"]["enabled"] is False

    call_args = mock_put.call_args
    assert "devices/Q3XX-ABCD-5678/switch/ports/3" in call_args[0][0]
    assert call_args[1]["json"]["enabled"] is False


@patch('requests.put')
@patch('requests.get')
def test_meraki_update_switch_port_vlan(mock_get, mock_put):
    get_response = Mock()
    get_response.status_code = 200
    get_response.json.return_value = {"portId": "5", "type": "access", "vlan": 1, "enabled": True}
    mock_get.return_value = get_response

    put_response = Mock()
    put_response.status_code = 200
    put_response.json.return_value = {"portId": "5", "enabled": True, "vlan": 999, "type": "access"}
    mock_put.return_value = put_response

    req = """
    {
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "serial": "Q3XX-ABCD-5678",
            "portId": "5",
            "vlan": 999
        }
    }
    """
    req = pykson.from_json(req, RequestBody, True)
    resp = integration_class.meraki_update_switch_port(req)

    assert resp["status"] == "success"
    assert resp["port"]["vlan"] == 999

    call_args = mock_put.call_args
    assert "devices/Q3XX-ABCD-5678/switch/ports/5" in call_args[0][0]
    assert call_args[1]["json"]["vlan"] == 999


# ---------------------------------------------------------------------------
# Negative tests
# ---------------------------------------------------------------------------

def test_meraki_update_switch_port_empty_payload_raises():
    req = """
    {
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "serial": "Q3XX-ABCD-5678",
            "portId": "3"
        }
    }
    """
    req = pykson.from_json(req, RequestBody, True)
    try:
        integration_class.meraki_update_switch_port(req)
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "At least one update field" in str(e)


def test_meraki_update_content_filtering_empty_payload_raises():
    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123"
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    try:
        integration_class.meraki_update_content_filtering(req)
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "At least one update field" in str(e)


def test_meraki_update_content_filtering_invalid_category_size_raises():
    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "urlCategoryListSize": "invalidValue"
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    try:
        integration_class.meraki_update_content_filtering(req)
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "topSites" in str(e) or "fullList" in str(e)


def test_meraki_update_l3_firewall_rules_empty_rules_raises():
    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "rules": []
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    try:
        integration_class.meraki_update_l3_firewall_rules(req)
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "non-empty" in str(e)


# ---------------------------------------------------------------------------
# 429 retry tests
# ---------------------------------------------------------------------------

@patch('time.sleep')
@patch('requests.put')
def test_put_retries_on_429(mock_put, mock_sleep):
    rate_limited = Mock()
    rate_limited.status_code = 429
    rate_limited.headers = {'Retry-After': '1'}

    success = Mock()
    success.status_code = 200
    success.json.return_value = {"devicePolicy": "Blocked"}

    mock_put.side_effect = [rate_limited, success]

    req = """
    {
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "clientId": "client1"
        }
    }
    """
    req = pykson.from_json(req, RequestBody, True)
    resp = integration_class.meraki_block_client(req)

    assert resp["status"] == "success"
    assert mock_put.call_count == 2
    mock_sleep.assert_called_once_with(1)


@patch('time.sleep')
@patch('requests.put')
def test_put_raises_after_max_retries_exhausted(mock_put, mock_sleep):
    rate_limited = Mock()
    rate_limited.status_code = 429
    rate_limited.headers = {'Retry-After': '1'}
    rate_limited.text = 'Too Many Requests'

    mock_put.return_value = rate_limited
    # Use a direct call to the helper to test exhaustion cleanly
    try:
        integration_class._put_with_retry(
            "https://api.meraki.com/api/v1/networks/N_123/clients/client1/policy",
            {"X-Cisco-Meraki-API-Key": "key"},
            {"devicePolicy": "Blocked"},
            max_retries=3
        )
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "429" in str(e)


@patch('time.sleep')
@patch('requests.put')
def test_retry_after_malformed_header_uses_default(mock_put, mock_sleep):
    rate_limited = Mock()
    rate_limited.status_code = 429
    rate_limited.headers = {'Retry-After': 'not-a-number'}

    success = Mock()
    success.status_code = 200
    success.json.return_value = {"devicePolicy": "Blocked"}

    mock_put.side_effect = [rate_limited, success]

    req = """
    {
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "clientId": "client1"
        }
    }
    """
    req = pykson.from_json(req, RequestBody, True)
    resp = integration_class.meraki_block_client(req)

    assert resp["status"] == "success"
    # Should fall back to default=2 when header is malformed
    mock_sleep.assert_called_once_with(2)


# ---------------------------------------------------------------------------
# Preservation / dedup tests
# ---------------------------------------------------------------------------

@patch('requests.put')
@patch('requests.get')
def test_meraki_update_l3_firewall_rules_deduplicates_exact_duplicate(mock_get, mock_put):
    """An exactly identical rule object should not be added twice."""
    existing_rule = {"comment": "Already blocked", "policy": "deny", "protocol": "any",
                     "srcPort": "Any", "srcCidr": "Any", "destPort": "Any",
                     "destCidr": "192.0.2.1/32", "syslogEnabled": False}
    get_response = Mock()
    get_response.status_code = 200
    get_response.json.return_value = {"rules": [existing_rule]}
    mock_get.return_value = get_response

    put_response = Mock()
    put_response.status_code = 200
    put_response.json.return_value = {"rules": [existing_rule]}
    mock_put.return_value = put_response

    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "rules": [existing_rule]  # exact same object
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    integration_class.meraki_update_l3_firewall_rules(req)

    put_payload_rules = mock_put.call_args[1]["json"]["rules"]
    assert len(put_payload_rules) == 1


@patch('requests.put')
@patch('requests.get')
def test_meraki_update_l3_firewall_rules_same_cidr_different_protocol_not_deduped(mock_get, mock_put):
    """A new rule with same destCidr but different protocol is NOT a duplicate and must be included."""
    existing_rule = {"comment": "Block TCP", "policy": "deny", "protocol": "tcp",
                     "srcPort": "Any", "srcCidr": "Any", "destPort": "Any",
                     "destCidr": "192.0.2.1/32", "syslogEnabled": False}
    new_rule = {"comment": "Block UDP", "policy": "deny", "protocol": "udp",
                "srcPort": "Any", "srcCidr": "Any", "destPort": "Any",
                "destCidr": "192.0.2.1/32", "syslogEnabled": False}

    get_response = Mock()
    get_response.status_code = 200
    get_response.json.return_value = {"rules": [existing_rule]}
    mock_get.return_value = get_response

    put_response = Mock()
    put_response.status_code = 200
    put_response.json.return_value = {"rules": [new_rule, existing_rule]}
    mock_put.return_value = put_response

    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "rules": [new_rule]
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    integration_class.meraki_update_l3_firewall_rules(req)

    put_payload_rules = mock_put.call_args[1]["json"]["rules"]
    assert len(put_payload_rules) == 2
    assert put_payload_rules[0]["protocol"] == "udp"
    assert put_payload_rules[1]["protocol"] == "tcp"


@patch('requests.put')
@patch('requests.get')
def test_meraki_update_content_filtering_categories_string_format(mock_get, mock_put):
    """GET returns [{id, name}] objects; PUT must send [id_string] — verify conversion."""
    get_response = Mock()
    get_response.status_code = 200
    get_response.json.return_value = {
        "blockedUrlPatterns": [],
        "blockedUrlCategories": [
            {"id": "meraki:contentFiltering/category/1", "name": "Real Estate"}
        ],
        "allowedUrlPatterns": [],
        "urlCategoryListSize": "topSites"
    }
    mock_get.return_value = get_response

    put_response = Mock()
    put_response.status_code = 200
    put_response.json.return_value = {
        "blockedUrlPatterns": [],
        "blockedUrlCategories": [
            "meraki:contentFiltering/category/1",
            "meraki:contentFiltering/category/2"
        ],
        "allowedUrlPatterns": [],
        "urlCategoryListSize": "topSites"
    }
    mock_put.return_value = put_response

    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "blockedUrlCategories": ["meraki:contentFiltering/category/2"]
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    integration_class.meraki_update_content_filtering(req)

    put_cats = mock_put.call_args[1]["json"]["blockedUrlCategories"]
    # All entries must be strings (not dicts)
    assert all(isinstance(c, str) for c in put_cats)
    assert "meraki:contentFiltering/category/1" in put_cats
    assert "meraki:contentFiltering/category/2" in put_cats
    assert len(put_cats) == 2


@patch('requests.get')
def test_meraki_update_content_filtering_categories_must_be_strings(mock_get):
    """Passing category dicts instead of ID strings must raise ValueError."""
    get_response = Mock()
    get_response.status_code = 200
    get_response.json.return_value = {
        "blockedUrlPatterns": [], "blockedUrlCategories": [],
        "allowedUrlPatterns": [], "urlCategoryListSize": "topSites"
    }
    mock_get.return_value = get_response

    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "blockedUrlCategories": [{"id": "meraki:contentFiltering/category/1", "name": "Real Estate"}]
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    try:
        integration_class.meraki_update_content_filtering(req)
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "list of category ID strings" in str(e)


@patch('requests.get')
def test_meraki_update_switch_port_trunk_vlan_raises(mock_get):
    """Any containment change on a non-access port must be rejected without the override flag."""
    get_response = Mock()
    get_response.status_code = 200
    get_response.json.return_value = {"portId": "1", "type": "trunk", "vlan": 1, "enabled": True}
    mock_get.return_value = get_response

    req = """
    {
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "serial": "Q3XX-ABCD-5678",
            "portId": "1",
            "vlan": 999
        }
    }
    """
    req = pykson.from_json(req, RequestBody, True)
    try:
        integration_class.meraki_update_switch_port(req)
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "allowInfrastructureChange" in str(e)


@patch('requests.get')
def test_meraki_update_switch_port_stack_port_raises(mock_get):
    """Stack ports must also be protected, not just trunk ports."""
    get_response = Mock()
    get_response.status_code = 200
    get_response.json.return_value = {"portId": "2", "type": "stack", "vlan": 1, "enabled": True}
    mock_get.return_value = get_response

    req = """
    {
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "serial": "Q3XX-ABCD-5678",
            "portId": "2",
            "enabled": false
        }
    }
    """
    req = pykson.from_json(req, RequestBody, True)
    try:
        integration_class.meraki_update_switch_port(req)
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "allowInfrastructureChange" in str(e)


@patch('requests.get')
def test_meraki_update_switch_port_access_to_trunk_raises(mock_get):
    """Converting an access port to trunk must be rejected without the override flag."""
    get_response = Mock()
    get_response.status_code = 200
    get_response.json.return_value = {"portId": "3", "type": "access", "vlan": 10, "enabled": True}
    mock_get.return_value = get_response

    req = """
    {
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "serial": "Q3XX-ABCD-5678",
            "portId": "3",
            "type": "trunk"
        }
    }
    """
    req = pykson.from_json(req, RequestBody, True)
    try:
        integration_class.meraki_update_switch_port(req)
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "allowInfrastructureChange" in str(e)


def test_meraki_update_switch_port_allow_infra_string_raises():
    """allowInfrastructureChange='false' (string) must be rejected."""
    req = """
    {
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "serial": "Q3XX-ABCD-5678",
            "portId": "1",
            "enabled": false,
            "allowInfrastructureChange": "false"
        }
    }
    """
    req = pykson.from_json(req, RequestBody, True)
    try:
        integration_class.meraki_update_switch_port(req)
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "boolean" in str(e).lower()


@patch('requests.get')
def test_meraki_update_switch_port_trunk_disable_raises(mock_get):
    """Disabling a trunk port must also be rejected without the override flag."""
    get_response = Mock()
    get_response.status_code = 200
    get_response.json.return_value = {"portId": "1", "type": "trunk", "vlan": 1, "enabled": True}
    mock_get.return_value = get_response

    req = """
    {
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "serial": "Q3XX-ABCD-5678",
            "portId": "1",
            "enabled": false
        }
    }
    """
    req = pykson.from_json(req, RequestBody, True)
    try:
        integration_class.meraki_update_switch_port(req)
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "allowInfrastructureChange" in str(e)


@patch('requests.put')
@patch('requests.get')
def test_meraki_update_switch_port_trunk_with_override_succeeds(mock_get, mock_put):
    """allowInfrastructureChange=True must bypass the trunk port protection."""
    get_response = Mock()
    get_response.status_code = 200
    get_response.json.return_value = {"portId": "1", "type": "trunk", "vlan": 1, "enabled": True}
    mock_get.return_value = get_response

    put_response = Mock()
    put_response.status_code = 200
    put_response.json.return_value = {"portId": "1", "type": "trunk", "vlan": 1, "enabled": False}
    mock_put.return_value = put_response

    req = """
    {
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "serial": "Q3XX-ABCD-5678",
            "portId": "1",
            "enabled": false,
            "allowInfrastructureChange": true
        }
    }
    """
    req = pykson.from_json(req, RequestBody, True)
    resp = integration_class.meraki_update_switch_port(req)
    assert resp["status"] == "success"


def test_meraki_update_switch_port_invalid_vlan_raises():
    """VLAN values outside 1-4094 must be rejected."""
    for bad_vlan in [0, 4095, -1]:
        req = json.dumps({
            "connectionParameters": {
                "base_url": "https://api.meraki.com/api/v1",
                "api_key": "sample_api_key"
            },
            "parameters": {
                "serial": "Q3XX-ABCD-5678",
                "portId": "3",
                "vlan": bad_vlan
            }
        })
        req = pykson.from_json(req, RequestBody, True)
        try:
            integration_class.meraki_update_switch_port(req)
            assert False, f"Expected exception for vlan={bad_vlan}"
        except Exception as e:
            assert "1 and 4094" in str(e)


def test_parse_retry_after_negative_value_clamped_to_zero():
    """A negative Retry-After value must be clamped to 0, not passed to time.sleep."""
    result = integration_class._parse_retry_after({'Retry-After': '-50'})
    assert result == 0


@patch('requests.put')
@patch('requests.get')
def test_meraki_update_content_filtering_deduplicates_patterns(mock_get, mock_put):
    """Appending a URL already in the blocked list should not create a duplicate."""
    get_response = Mock()
    get_response.status_code = 200
    get_response.json.return_value = {
        "blockedUrlPatterns": ["evil.com"],
        "blockedUrlCategories": [],
        "allowedUrlPatterns": [],
        "urlCategoryListSize": "topSites"
    }
    mock_get.return_value = get_response

    put_response = Mock()
    put_response.status_code = 200
    put_response.json.return_value = {
        "blockedUrlPatterns": ["evil.com"],
        "blockedUrlCategories": [],
        "allowedUrlPatterns": [],
        "urlCategoryListSize": "topSites"
    }
    mock_put.return_value = put_response

    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "blockedUrlPatterns": ["evil.com"]
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    integration_class.meraki_update_content_filtering(req)

    put_payload = mock_put.call_args[1]["json"]
    assert put_payload["blockedUrlPatterns"].count("evil.com") == 1




@patch('requests.put')
@patch('requests.get')
def test_meraki_update_content_filtering_preserves_unrelated_settings(mock_get, mock_put):
    """Updating blockedUrlPatterns must not wipe out existing allowedUrlPatterns."""
    get_response = Mock()
    get_response.status_code = 200
    get_response.json.return_value = {
        "blockedUrlPatterns": [],
        "blockedUrlCategories": [],
        "allowedUrlPatterns": ["trusted.com"],
        "urlCategoryListSize": "fullList"
    }
    mock_get.return_value = get_response

    put_response = Mock()
    put_response.status_code = 200
    put_response.json.return_value = {
        "blockedUrlPatterns": ["evil.com"],
        "blockedUrlCategories": [],
        "allowedUrlPatterns": ["trusted.com"],
        "urlCategoryListSize": "fullList"
    }
    mock_put.return_value = put_response

    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "blockedUrlPatterns": ["evil.com"]
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    integration_class.meraki_update_content_filtering(req)

    put_payload = mock_put.call_args[1]["json"]
    assert "trusted.com" in put_payload["allowedUrlPatterns"]
    assert put_payload["urlCategoryListSize"] == "fullList"


@patch('requests.put')
@patch('requests.get')
def test_meraki_update_l3_firewall_rules_replace_all(mock_get, mock_put):
    """replaceAll=True should skip the GET and send only the provided rules."""
    new_rules = [
        {"comment": "Full replace", "policy": "deny", "protocol": "any",
         "srcPort": "Any", "srcCidr": "Any", "destPort": "Any",
         "destCidr": "10.99.99.0/24", "syslogEnabled": False}
    ]
    put_response = Mock()
    put_response.status_code = 200
    put_response.json.return_value = {"rules": new_rules}
    mock_put.return_value = put_response

    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "rules": new_rules,
            "replaceAll": True
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    resp = integration_class.meraki_update_l3_firewall_rules(req)

    assert resp["status"] == "success"
    mock_get.assert_not_called()
    assert mock_put.call_args[1]["json"]["rules"] == new_rules


def test_meraki_update_l3_firewall_rules_replace_all_string_raises():
    """replaceAll='false' (string) must be rejected — truthy string would silently replace all rules."""
    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "rules": [{"policy": "deny", "protocol": "any", "srcCidr": "Any",
                       "destCidr": "192.0.2.1/32", "srcPort": "Any", "destPort": "Any"}],
            "replaceAll": "false"
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    try:
        integration_class.meraki_update_l3_firewall_rules(req)
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "boolean" in str(e).lower()


def test_meraki_update_l3_firewall_rules_string_input_raises():
    """Passing a string as rules must be rejected before any API call."""
    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "rules": "hello"
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    try:
        integration_class.meraki_update_l3_firewall_rules(req)
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "list of rule objects" in str(e)


def test_meraki_update_content_filtering_url_pattern_string_raises():
    """Passing a single string instead of a list for blockedUrlPatterns must raise ValueError."""
    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "blockedUrlPatterns": "evil.com"
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    try:
        integration_class.meraki_update_content_filtering(req)
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "list of strings" in str(e)


@patch('requests.put')
@patch('requests.get')
def test_meraki_update_content_filtering_categories_normalized_when_not_updated(mock_get, mock_put):
    """When only blockedUrlPatterns is updated, existing category objects must still be
    sent as ID strings (not dicts) in the PUT payload."""
    get_response = Mock()
    get_response.status_code = 200
    get_response.json.return_value = {
        "blockedUrlPatterns": [],
        "blockedUrlCategories": [
            {"id": "meraki:contentFiltering/category/1", "name": "Real Estate"}
        ],
        "allowedUrlPatterns": [],
        "urlCategoryListSize": "topSites"
    }
    mock_get.return_value = get_response

    put_response = Mock()
    put_response.status_code = 200
    put_response.json.return_value = {
        "blockedUrlPatterns": ["malicious.example"],
        "blockedUrlCategories": ["meraki:contentFiltering/category/1"],
        "allowedUrlPatterns": [],
        "urlCategoryListSize": "topSites"
    }
    mock_put.return_value = put_response

    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "blockedUrlPatterns": ["malicious.example"]
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    integration_class.meraki_update_content_filtering(req)

    put_cats = mock_put.call_args[1]["json"]["blockedUrlCategories"]
    # Must be strings, not dicts, even though blockedUrlCategories was not in the request
    assert all(isinstance(c, str) for c in put_cats)
    assert put_cats == ["meraki:contentFiltering/category/1"]


@patch('requests.put')
@patch('requests.get')
def test_meraki_update_l3_firewall_rules_normalised_dedup(mock_get, mock_put):
    """A rule that differs from an existing rule only in syslogEnabled (omitted vs. False)
    must be treated as a duplicate and not added again."""
    existing_rule = {
        "comment": "Block bad IP", "policy": "deny", "protocol": "any",
        "srcPort": "Any", "srcCidr": "Any", "destPort": "Any",
        "destCidr": "192.0.2.1/32", "syslogEnabled": False
    }
    # Incoming rule is semantically identical but omits syslogEnabled
    incoming_rule = {
        "comment": "Block bad IP", "policy": "deny", "protocol": "any",
        "srcPort": "Any", "srcCidr": "Any", "destPort": "Any",
        "destCidr": "192.0.2.1/32"
    }

    get_response = Mock()
    get_response.status_code = 200
    get_response.json.return_value = {"rules": [existing_rule]}
    mock_get.return_value = get_response

    put_response = Mock()
    put_response.status_code = 200
    put_response.json.return_value = {"rules": [existing_rule]}
    mock_put.return_value = put_response

    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "rules": [incoming_rule]
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    integration_class.meraki_update_l3_firewall_rules(req)

    put_rules = mock_put.call_args[1]["json"]["rules"]
    assert len(put_rules) == 1


def test_meraki_update_switch_port_invalid_voice_vlan_raises():
    """voiceVlan values outside 1-4094 must be rejected."""
    for bad_vlan in [0, 4095, -1]:
        req = json.dumps({
            "connectionParameters": {
                "base_url": "https://api.meraki.com/api/v1",
                "api_key": "sample_api_key"
            },
            "parameters": {
                "serial": "Q3XX-ABCD-5678",
                "portId": "3",
                "voiceVlan": bad_vlan
            }
        })
        req = pykson.from_json(req, RequestBody, True)
        try:
            integration_class.meraki_update_switch_port(req)
            assert False, f"Expected exception for voiceVlan={bad_vlan}"
        except Exception as e:
            assert "voiceVlan" in str(e)


def test_meraki_update_switch_port_invalid_type_raises():
    """type values other than 'access' or 'trunk' must be rejected."""
    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "serial": "Q3XX-ABCD-5678",
            "portId": "3",
            "type": "routed"
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    try:
        integration_class.meraki_update_switch_port(req)
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "'type' must be" in str(e)


# ---------------------------------------------------------------------------
# Intra-batch firewall rule deduplication
# ---------------------------------------------------------------------------
@patch('requests.put')
@patch('requests.get')
def test_meraki_update_l3_firewall_rules_intra_batch_dedup(mock_get, mock_put):
    """Duplicate rules within the same request must be submitted only once."""
    get_response = Mock()
    get_response.status_code = 200
    get_response.json.return_value = {"rules": []}
    mock_get.return_value = get_response

    put_response = Mock()
    put_response.status_code = 200
    put_response.json.return_value = {"rules": [
        {"policy": "deny", "protocol": "tcp", "srcCidr": "any", "srcPort": "any",
         "destCidr": "192.168.1.0/24", "destPort": "80"}
    ]}
    mock_put.return_value = put_response

    duplicate_rule = {
        "policy": "deny", "protocol": "tcp", "srcCidr": "any", "srcPort": "any",
        "destCidr": "192.168.1.0/24", "destPort": "80"
    }
    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "rules": [duplicate_rule, duplicate_rule]
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    result = integration_class.meraki_update_l3_firewall_rules(req)
    assert result["status"] == "success"
    submitted = mock_put.call_args[1]["json"]["rules"]
    assert len(submitted) == 1, f"Expected 1 rule after dedup, got {len(submitted)}"


# ---------------------------------------------------------------------------
# Firewall rule field-level validation
# ---------------------------------------------------------------------------
def test_meraki_update_l3_firewall_rules_empty_rule_object_raises():
    """An empty rule dict {} must be rejected before reaching the API."""
    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "rules": [{}]
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    try:
        integration_class.meraki_update_l3_firewall_rules(req)
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "empty" in str(e).lower() or "policy" in str(e).lower()


def test_meraki_update_l3_firewall_rules_invalid_policy_raises():
    """A rule with an invalid policy value must be rejected."""
    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "rules": [{
                "policy": "block", "protocol": "tcp",
                "srcCidr": "any", "destCidr": "10.0.0.0/8"
            }]
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    try:
        integration_class.meraki_update_l3_firewall_rules(req)
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "policy" in str(e).lower()


def test_meraki_update_l3_firewall_rules_missing_dest_cidr_raises():
    """A rule missing destCidr must be rejected."""
    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "rules": [{
                "policy": "deny", "protocol": "tcp",
                "srcCidr": "any"
            }]
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    try:
        integration_class.meraki_update_l3_firewall_rules(req)
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "destCidr" in str(e)


# ---------------------------------------------------------------------------
# Switch port: fail-closed on unknown port type
# ---------------------------------------------------------------------------
@patch('requests.get')
def test_meraki_update_switch_port_unknown_type_raises(mock_get):
    """GET response missing 'type' must raise rather than defaulting to 'access'."""
    get_response = Mock()
    get_response.status_code = 200
    get_response.json.return_value = {}  # no 'type' field
    mock_get.return_value = get_response

    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "serial": "Q3XX-ABCD-5678",
            "portId": "5",
            "enabled": False
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    try:
        integration_class.meraki_update_switch_port(req)
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "Unable to determine" in str(e) or "type" in str(e).lower()


# ---------------------------------------------------------------------------
# Base URL validation
# ---------------------------------------------------------------------------
def test_invalid_base_url_raises():
    """A base_url pointing to a non-Meraki host must be rejected."""
    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://evil.example.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "organizationId": "org_123"
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    try:
        integration_class.meraki_get_networks(req)
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "Invalid Cisco Meraki API base URL" in str(e)


def test_http_base_url_raises():
    """A base_url using plain HTTP must be rejected."""
    req = json.dumps({
        "connectionParameters": {
            "base_url": "http://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "organizationId": "org_123"
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    try:
        integration_class.meraki_get_networks(req)
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "Invalid Cisco Meraki API base URL" in str(e)


@patch('requests.get')
def test_regional_base_url_accepted(mock_get):
    """Regional Meraki endpoints (e.g. api.meraki.ca) must be accepted."""
    get_response = Mock()
    get_response.status_code = 200
    get_response.json.return_value = []
    get_response.headers = {}
    mock_get.return_value = get_response

    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.ca/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "organizationId": "org_123"
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    result = integration_class.meraki_get_networks(req)
    assert result["status"] == "success"
    called_url = mock_get.call_args[0][0]
    assert "api.meraki.ca" in called_url


# ---------------------------------------------------------------------------
# Firewall CIDR / port validation
# ---------------------------------------------------------------------------
def test_meraki_update_l3_firewall_rules_invalid_src_cidr_raises():
    """A rule with a non-CIDR, non-'Any' srcCidr must be rejected."""
    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "rules": [{
                "policy": "deny", "protocol": "tcp",
                "srcCidr": "not-a-cidr", "srcPort": "any",
                "destCidr": "203.0.113.0/24", "destPort": "80"
            }]
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    try:
        integration_class.meraki_update_l3_firewall_rules(req)
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "srcCidr" in str(e)


def test_meraki_update_l3_firewall_rules_invalid_dest_port_raises():
    """Port 0 and negative ports must be rejected (Meraki ports are 1-65535)."""
    for bad_port in ["-999", "0", "65536", "99999"]:
        req = json.dumps({
            "connectionParameters": {
                "base_url": "https://api.meraki.com/api/v1",
                "api_key": "sample_api_key"
            },
            "parameters": {
                "networkId": "N_123",
                "rules": [{
                    "policy": "deny", "protocol": "tcp",
                    "srcCidr": "any", "srcPort": "any",
                    "destCidr": "203.0.113.0/24", "destPort": bad_port
                }]
            }
        })
        req = pykson.from_json(req, RequestBody, True)
        try:
            integration_class.meraki_update_l3_firewall_rules(req)
            assert False, f"Expected exception for destPort={bad_port}"
        except Exception as e:
            assert "destPort" in str(e), f"Wrong error for destPort={bad_port}: {e}"


@patch('requests.put')
@patch('requests.get')
def test_meraki_update_l3_firewall_rules_fqdn_dest_accepted(mock_get, mock_put):
    """destCidr as an FQDN must be accepted (Meraki supports domain names there)."""
    get_response = Mock()
    get_response.status_code = 200
    get_response.json.return_value = {"rules": []}
    mock_get.return_value = get_response

    put_response = Mock()
    put_response.status_code = 200
    put_response.json.return_value = {"rules": []}
    mock_put.return_value = put_response

    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "rules": [{
                "policy": "deny", "protocol": "tcp",
                "srcCidr": "any", "srcPort": "any",
                "destCidr": "malware.example.com", "destPort": "443"
            }]
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    result = integration_class.meraki_update_l3_firewall_rules(req)
    assert result["status"] == "success"


@patch('requests.put')
@patch('requests.get')
def test_meraki_update_l3_firewall_rules_port_range_accepted(mock_get, mock_put):
    """Port ranges like '8080-8090' must be accepted."""
    get_response = Mock()
    get_response.status_code = 200
    get_response.json.return_value = {"rules": []}
    mock_get.return_value = get_response

    put_response = Mock()
    put_response.status_code = 200
    put_response.json.return_value = {"rules": []}
    mock_put.return_value = put_response

    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "rules": [{
                "policy": "allow", "protocol": "tcp",
                "srcCidr": "10.0.0.0/8", "srcPort": "any",
                "destCidr": "192.168.1.0/24", "destPort": "8080-8090"
            }]
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    result = integration_class.meraki_update_l3_firewall_rules(req)
    assert result["status"] == "success"


# ---------------------------------------------------------------------------
# Comma-separated CIDR and port values
# ---------------------------------------------------------------------------
@patch('requests.put')
@patch('requests.get')
def test_meraki_update_l3_firewall_rules_comma_separated_cidr_accepted(mock_get, mock_put):
    """Comma-separated srcCidr and destCidr values must be accepted."""
    get_response = Mock()
    get_response.status_code = 200
    get_response.json.return_value = {"rules": []}
    mock_get.return_value = get_response

    put_response = Mock()
    put_response.status_code = 200
    put_response.json.return_value = {"rules": []}
    mock_put.return_value = put_response

    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "rules": [{
                "policy": "deny", "protocol": "tcp",
                "srcCidr": "192.168.1.0/24,10.0.0.0/8",
                "srcPort": "any",
                "destCidr": "203.0.113.10/32",
                "destPort": "443"
            }]
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    result = integration_class.meraki_update_l3_firewall_rules(req)
    assert result["status"] == "success"


@patch('requests.put')
@patch('requests.get')
def test_meraki_update_l3_firewall_rules_comma_separated_ports_accepted(mock_get, mock_put):
    """Comma-separated port values like '80,443' must be accepted."""
    get_response = Mock()
    get_response.status_code = 200
    get_response.json.return_value = {"rules": []}
    mock_get.return_value = get_response

    put_response = Mock()
    put_response.status_code = 200
    put_response.json.return_value = {"rules": []}
    mock_put.return_value = put_response

    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "rules": [{
                "policy": "allow", "protocol": "tcp",
                "srcCidr": "any", "srcPort": "80,443",
                "destCidr": "10.0.0.0/8", "destPort": "8080,8443"
            }]
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    result = integration_class.meraki_update_l3_firewall_rules(req)
    assert result["status"] == "success"


# ---------------------------------------------------------------------------
# Safe redirect handling
# ---------------------------------------------------------------------------
@patch('requests.get')
def test_safe_redirect_to_approved_meraki_host_followed(mock_get):
    """A 302 redirect to another approved Meraki host must be followed."""
    redirect_response = Mock()
    redirect_response.status_code = 302
    redirect_response.headers = {"Location": "https://api.meraki.ca/api/v1/organizations"}

    final_response = Mock()
    final_response.status_code = 200
    final_response.json.return_value = []
    final_response.headers = {}

    mock_get.side_effect = [redirect_response, final_response]

    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "organizationId": "org_123"
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    result = integration_class.meraki_get_networks(req)
    assert result["status"] == "success"
    assert mock_get.call_count == 2


@patch('requests.get')
def test_safe_redirect_to_meraki_shard_followed(mock_get):
    """A 302 redirect to a Meraki shard (n<digits>.meraki.com) must be followed."""
    redirect_response = Mock()
    redirect_response.status_code = 302
    redirect_response.headers = {"Location": "https://n123.meraki.com/api/v1/organizations"}

    final_response = Mock()
    final_response.status_code = 200
    final_response.json.return_value = []
    final_response.headers = {}

    mock_get.side_effect = [redirect_response, final_response]

    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "organizationId": "org_123"
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    result = integration_class.meraki_get_networks(req)
    assert result["status"] == "success"
    assert mock_get.call_count == 2


@patch('requests.get')
def test_safe_redirect_nonstandard_port_blocked(mock_get):
    """A redirect to an approved host on a non-443 port must be blocked."""
    redirect_response = Mock()
    redirect_response.status_code = 302
    redirect_response.headers = {"Location": "https://api.meraki.com:4443/api/v1/organizations"}
    mock_get.return_value = redirect_response

    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "organizationId": "org_123"
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    try:
        integration_class.meraki_get_networks(req)
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "blocked" in str(e).lower() or "untrusted" in str(e).lower()


@patch('requests.get')
def test_safe_redirect_to_untrusted_host_blocked(mock_get):
    """A redirect to a non-Meraki host must be blocked and raise an error."""
    redirect_response = Mock()
    redirect_response.status_code = 302
    redirect_response.headers = {"Location": "https://evil.example.com/steal"}
    mock_get.return_value = redirect_response

    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "organizationId": "org_123"
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    try:
        integration_class.meraki_get_networks(req)
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "untrusted" in str(e).lower() or "blocked" in str(e).lower()


# ---------------------------------------------------------------------------
# FQDN validation — invalid inputs that must be rejected
# ---------------------------------------------------------------------------
def test_meraki_update_l3_firewall_rules_invalid_ip_as_fqdn_rejected():
    """999.999.999.999 is not a valid IP or FQDN and must be rejected."""
    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "rules": [{
                "policy": "deny", "protocol": "tcp",
                "srcCidr": "any", "srcPort": "any",
                "destCidr": "999.999.999.999", "destPort": "443"
            }]
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    try:
        integration_class.meraki_update_l3_firewall_rules(req)
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "destCidr" in str(e)


def test_meraki_update_l3_firewall_rules_bare_label_fqdn_rejected():
    """A single-label value like 'not-a-cidr' (no dot) must be rejected as destCidr."""
    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "rules": [{
                "policy": "deny", "protocol": "tcp",
                "srcCidr": "any", "srcPort": "any",
                "destCidr": "not-a-cidr", "destPort": "443"
            }]
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    try:
        integration_class.meraki_update_l3_firewall_rules(req)
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "destCidr" in str(e)


# ---------------------------------------------------------------------------
# Mixed port range + individual port rejection
# ---------------------------------------------------------------------------
def test_meraki_update_l3_firewall_rules_mixed_port_range_rejected():
    """Mixing a port range and individual ports like '1024-5000,5004' must be rejected."""
    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "rules": [{
                "policy": "deny", "protocol": "tcp",
                "srcCidr": "any", "srcPort": "any",
                "destCidr": "10.0.0.0/8", "destPort": "1024-5000,5004"
            }]
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    try:
        integration_class.meraki_update_l3_firewall_rules(req)
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "destPort" in str(e) or "mixing" in str(e).lower()


# ---------------------------------------------------------------------------
# POST/PUT 301/302/303 redirect rejection
# ---------------------------------------------------------------------------
@patch('requests.put')
def test_safe_request_put_302_rejected(mock_put):
    """A 302 on a PUT request must be rejected to prevent silent GET conversion."""
    redirect_response = Mock()
    redirect_response.status_code = 302
    redirect_response.headers = {"Location": "https://api.meraki.com/api/v1/some/resource"}
    mock_put.return_value = redirect_response

    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "networkId": "N_123",
            "rules": [{
                "policy": "deny", "protocol": "tcp",
                "srcCidr": "any", "srcPort": "any",
                "destCidr": "10.0.0.0/8", "destPort": "443"
            }],
            "replaceAll": True
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    try:
        integration_class.meraki_update_l3_firewall_rules(req)
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "302" in str(e) or "redirect" in str(e).lower() or "unexpected" in str(e).lower()


# ---------------------------------------------------------------------------
# Relative redirect handling
# ---------------------------------------------------------------------------
@patch('requests.get')
def test_safe_redirect_relative_location_followed(mock_get):
    """A relative Location header must be resolved against the current URL and followed."""
    redirect_response = Mock()
    redirect_response.status_code = 302
    redirect_response.headers = {"Location": "/api/v1/organizations"}

    final_response = Mock()
    final_response.status_code = 200
    final_response.json.return_value = []
    final_response.headers = {}

    mock_get.side_effect = [redirect_response, final_response]

    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "organizationId": "org_123"
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    result = integration_class.meraki_get_networks(req)
    assert result["status"] == "success"
    assert mock_get.call_count == 2
    # Second call must use the fully resolved absolute URL
    second_call_url = mock_get.call_args_list[1][0][0]
    assert second_call_url.startswith("https://api.meraki.com")


@patch('requests.get')
def test_safe_redirect_non_api_path_blocked(mock_get):
    """A redirect to an approved host but outside /api/v1/ must be blocked."""
    redirect_response = Mock()
    redirect_response.status_code = 302
    redirect_response.headers = {"Location": "https://api.meraki.com/login"}
    mock_get.return_value = redirect_response

    req = json.dumps({
        "connectionParameters": {
            "base_url": "https://api.meraki.com/api/v1",
            "api_key": "sample_api_key"
        },
        "parameters": {
            "organizationId": "org_123"
        }
    })
    req = pykson.from_json(req, RequestBody, True)
    try:
        integration_class.meraki_get_networks(req)
        assert False, "Expected exception not raised"
    except Exception as e:
        assert "blocked" in str(e).lower() or "untrusted" in str(e).lower()
