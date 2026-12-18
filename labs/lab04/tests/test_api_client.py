"""Test the real HTTP client with mocked Requests calls."""

from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client

CVE = "CVE-2099-10001"


@pytest.mark.parametrize("key", [None, "", "   ", " fake-key "])
def test_headers(monkeypatch, key):
    if key is not None:
        monkeypatch.setenv("NVD_API_KEY", key)
    expected = {"Accept": "application/json"}
    if key == " fake-key ":
        expected["apiKey"] = "fake-key"
    assert api_client.build_headers() == expected


def response_mock(status=200):
    response = Mock(spec=requests.Response)
    response.status_code = status
    return response


def test_fetch_uses_expected_request(monkeypatch, payload):
    response = response_mock()
    response.json.return_value = payload
    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)
    assert api_client.fetch_response(CVE) == payload
    fake_get.assert_called_once_with(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params={"cveId": CVE},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


@pytest.mark.parametrize(
    "exc", [requests.Timeout("secret"), requests.ConnectionError("secret")]
)
def test_network_error(monkeypatch, exc):
    monkeypatch.setattr(api_client.requests, "get", Mock(side_effect=exc))
    with pytest.raises(api_client.APIError) as error:
        api_client.fetch_response(CVE)
    assert "secret" not in str(error.value)


@pytest.mark.parametrize("status", [404, 429, 500])
def test_http_error(monkeypatch, status):
    response = response_mock(status)
    response.raise_for_status.side_effect = requests.HTTPError(
        "secret", response=response
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))
    with pytest.raises(api_client.APIError, match=str(status)) as error:
        api_client.fetch_response(CVE)
    assert "secret" not in str(error.value)
    response.json.assert_not_called()


@pytest.mark.parametrize("status", [201, 302])
def test_unexpected_status(monkeypatch, status):
    response = response_mock(status)
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))
    with pytest.raises(api_client.APIError, match=str(status)):
        api_client.fetch_response(CVE)
    response.json.assert_not_called()


def test_invalid_json(monkeypatch):
    response = response_mock()
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))
    with pytest.raises(api_client.APIError, match="Invalid JSON"):
        api_client.fetch_response(CVE)
