"""Tests of the variant 14 rule and data contract."""

from copy import deepcopy

import pytest

from labs.lab04.analysis import build_report, extract_record

CVE = "CVE-2099-10001"


def cve(payload):
    return payload["vulnerabilities"][0]["cve"]


def metrics(payload):
    return cve(payload)["metrics"]["cvssMetricV31"]


def report(payload):
    return build_report(extract_record(payload, CVE), CVE, 14)


@pytest.mark.parametrize(
    ("score", "impact", "decision"),
    [
        (5.9, "LOW", "other"),
        (6.0, "LOW", "review"),
        (6.1, "LOW", "review"),
        (9.8, "HIGH", "other"),
    ],
)
def test_threshold(payload, score, impact, decision):
    metrics(payload)[0]["cvssData"].update(baseScore=score, availabilityImpact=impact)
    original = deepcopy(payload)
    assert report(payload)["decision"] == decision
    assert payload == original


def test_not_found():
    result = report({"vulnerabilities": []})
    assert result == {
        "cve_id": CVE,
        "variant": 14,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": 6.0, "field": "availabilityImpact", "expected": "LOW"},
        "observed": None,
        "decision": "not_found",
    }


@pytest.mark.parametrize("status", ["Rejected", None])
def test_no_metric_analysis(payload, status):
    item = cve(payload)
    if status is None:
        del item["vulnStatus"]
    else:
        item["vulnStatus"] = status
    item["metrics"] = None
    result = report(payload)
    assert result["decision"] == (
        "rejected" if status == "Rejected" else "insufficient_data"
    )
    assert result["vuln_status"] == status
    assert result["description"] == "Synthetic vulnerability for offline API testing."
    assert all(
        result[key] is None
        for key in ("score", "observed", "vector", "cvss_version", "score_source")
    )


@pytest.mark.parametrize("mode", ["metrics", "v31", "empty", "field"])
def test_missing_data(payload, mode):
    if mode == "metrics":
        del cve(payload)["metrics"]
    elif mode == "v31":
        del cve(payload)["metrics"]["cvssMetricV31"]
    elif mode == "empty":
        metrics(payload).clear()
    else:
        del metrics(payload)[0]["cvssData"]["availabilityImpact"]
    result = report(payload)
    assert result["decision"] == "insufficient_data"
    assert result["observed"] is None
    assert result["score"] == (9.8 if mode == "field" else None)


@pytest.mark.parametrize("impact", [None, 1, [], "MEDIUM", "low"])
def test_bad_impact(payload, impact):
    metrics(payload)[0]["cvssData"]["availabilityImpact"] = impact
    record = extract_record(payload, CVE)
    with pytest.raises(ValueError, match="availabilityImpact"):
        build_report(record, CVE, 14)


@pytest.mark.parametrize(
    "score", [True, "9.8", None, -1, 11, float("nan"), float("inf")]
)
def test_bad_score(payload, score):
    metrics(payload)[0]["cvssData"]["baseScore"] = score
    with pytest.raises(ValueError, match="baseScore"):
        report(payload)


def test_primary_priority(payload):
    primary = metrics(payload)[0]
    secondary = deepcopy(primary)
    secondary.update(type="Secondary", source="secondary@example.invalid")
    secondary["cvssData"].update(baseScore=6.0, availabilityImpact="LOW")
    metrics(payload).insert(0, secondary)
    result = report(payload)
    assert (
        result["score"],
        result["observed"],
        result["score_source"],
        result["decision"],
    ) == (9.8, "HIGH", "nvd@nist.gov", "other")
    primary["type"] = "Secondary"
    result = report(payload)
    assert (
        result["score"],
        result["observed"],
        result["score_source"],
        result["decision"],
    ) == (6.0, "LOW", "secondary@example.invalid", "review")


@pytest.mark.parametrize(
    "bad",
    [
        None,
        [],
        {},
        {"vulnerabilities": None},
        {"vulnerabilities": [{}, {}]},
        {"vulnerabilities": [{}]},
    ],
)
def test_invalid_structure(bad):
    with pytest.raises(ValueError):
        report(bad)


def test_mismatched_id(payload):
    with pytest.raises(ValueError, match="identifier"):
        extract_record(payload, "CVE-2099-10002")


@pytest.mark.parametrize("field", ["metrics", "descriptions", "vulnStatus"])
def test_present_null(payload, field):
    cve(payload)[field] = None
    with pytest.raises(ValueError):
        report(payload)


@pytest.mark.parametrize("field", ["version", "vectorString", "source"])
def test_invalid_metadata(payload, field):
    metric = metrics(payload)[0]
    (metric if field == "source" else metric["cvssData"])[field] = None
    with pytest.raises(ValueError):
        report(payload)
