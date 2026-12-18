"""NVD HTTP client with sanitized error messages."""

import os
from typing import Any

import requests

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class APIError(ValueError):
    """A safe-to-display API error."""


def build_headers() -> dict[str, str]:
    """Read the optional key at call time."""
    headers = {"Accept": "application/json"}
    key = os.getenv("NVD_API_KEY", "").strip()
    if key:
        headers["apiKey"] = key
    return headers


def fetch_response(cve_id: str) -> Any:
    """Make one GET request and decode its response."""
    try:
        response = requests.get(
            URL,
            params={"cveId": cve_id},
            headers=build_headers(),
            timeout=(3.05, 10),
            allow_redirects=False,
        )
        response.raise_for_status()
    except requests.exceptions.Timeout:
        raise APIError("NVD request timed out") from None
    except requests.exceptions.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "unknown"
        raise APIError(f"NVD HTTP error: {status}") from None
    except requests.exceptions.ConnectionError:
        raise APIError("NVD connection failed") from None
    except requests.exceptions.RequestException:
        raise APIError("NVD request failed") from None
    if response.status_code != 200:
        raise APIError(f"Unexpected NVD HTTP status: {response.status_code}")
    try:
        return response.json()
    except ValueError:
        raise APIError("Invalid JSON from NVD") from None
