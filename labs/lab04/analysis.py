"""Pure validation, CVSS selection and variant-specific reporting."""

from typing import Any

RULES = {
    1: (7.0, "attackVector", "NETWORK"),
    2: (8.0, "attackComplexity", "LOW"),
    3: (7.0, "privilegesRequired", "NONE"),
    4: (8.0, "userInteraction", "NONE"),
    5: (7.0, "confidentialityImpact", "HIGH"),
    6: (7.0, "integrityImpact", "HIGH"),
    7: (7.0, "availabilityImpact", "HIGH"),
    8: (9.0, "scope", "CHANGED"),
    9: (5.0, "attackVector", "LOCAL"),
    10: (6.0, "privilegesRequired", "LOW"),
    11: (6.0, "userInteraction", "REQUIRED"),
    12: (6.0, "confidentialityImpact", "LOW"),
    13: (6.0, "integrityImpact", "LOW"),
    14: (6.0, "availabilityImpact", "LOW"),
    15: (8.0, "attackComplexity", "HIGH"),
}
ALLOWED = {
    "attackVector": {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"},
    "attackComplexity": {"LOW", "HIGH"},
    "privilegesRequired": {"NONE", "LOW", "HIGH"},
    "userInteraction": {"NONE", "REQUIRED"},
    "scope": {"UNCHANGED", "CHANGED"},
    "confidentialityImpact": {"NONE", "LOW", "HIGH"},
    "integrityImpact": {"NONE", "LOW", "HIGH"},
    "availabilityImpact": {"NONE", "LOW", "HIGH"},
}


class DataValidationError(ValueError):
    """Invalid NVD response data."""


def _object(value: Any, field: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise DataValidationError(f"{field} must be an object")
    return value


def _array(value: Any, field: str) -> list[Any]:
    if not isinstance(value, list):
        raise DataValidationError(f"{field} must be an array")
    return value


def _optional_text(data: dict[str, Any], field: str) -> str | None:
    if field not in data:
        return None
    value = data[field]
    if not isinstance(value, str) or not value.strip():
        raise DataValidationError(f"{field} must be a nonempty string")
    return value


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Return description, status, score metadata and selected CVSS data, or None."""
    items = _array(
        _object(payload, "payload").get("vulnerabilities"), "vulnerabilities"
    )
    if not items:
        return None
    if len(items) != 1:
        raise DataValidationError("Expected at most one CVE record")
    cve = _object(_object(items[0], "entry").get("cve"), "cve")
    if cve.get("id") != cve_id:
        raise DataValidationError("CVE identifier mismatch")
    status = _optional_text(cve, "vulnStatus")
    description = None
    for entry in _array(cve.get("descriptions", []), "descriptions"):
        item = _object(entry, "description")
        lang, value = item.get("lang"), item.get("value")
        if not isinstance(lang, str) or not isinstance(value, str):
            raise DataValidationError("Description lang and value must be strings")
        if description is None and lang == "en" and value.strip():
            description = value
    record = {
        "description": description,
        "vuln_status": status,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "cvss_data": {},
    }
    if status is None or status == "Rejected":
        return record
    metrics = _object(cve.get("metrics", {}), "metrics")
    entries = _array(metrics.get("cvssMetricV31", []), "cvssMetricV31")
    if not entries:
        return record
    entries = [_object(entry, "CVSS metric") for entry in entries]
    selected = next(
        (entry for entry in entries if entry.get("type") == "Primary"), entries[0]
    )
    data = _object(selected.get("cvssData"), "cvssData")
    score = data.get("baseScore")
    if (
        isinstance(score, bool)
        or not isinstance(score, (int, float))
        or not 0 <= score <= 10
    ):
        raise DataValidationError("Invalid CVSS baseScore")
    version = _optional_text(data, "version")
    if version is not None and version != "3.1":
        raise DataValidationError("Expected CVSS version 3.1")
    record.update(
        cvss_version=version,
        score=score,
        score_source=_optional_text(selected, "source"),
        vector=_optional_text(data, "vectorString"),
        cvss_data=dict(data),
    )
    return record


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    """Apply the selected rule and return the fixed JSON report contract."""
    if (
        isinstance(variant, bool)
        or not isinstance(variant, int)
        or variant not in RULES
    ):
        raise DataValidationError("Variant must be an integer from 1 to 15")
    threshold, field, expected = RULES[variant]
    report = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": threshold, "field": field, "expected": expected},
        "observed": None,
        "decision": "not_found",
    }
    if record is None:
        return report
    for key in (
        "description",
        "vuln_status",
        "cvss_version",
        "score",
        "score_source",
        "vector",
    ):
        report[key] = record[key]
    if record["vuln_status"] == "Rejected":
        report["decision"] = "rejected"
    elif (
        record["vuln_status"] is None
        or record["score"] is None
        or field not in record["cvss_data"]
    ):
        report["decision"] = "insufficient_data"
    else:
        observed = record["cvss_data"][field]
        if not isinstance(observed, str) or observed not in ALLOWED[field]:
            raise DataValidationError(f"Invalid CVSS field: {field}")
        report["observed"] = observed
        report["decision"] = (
            "review"
            if record["score"] >= threshold and observed == expected
            else "other"
        )
    return report
