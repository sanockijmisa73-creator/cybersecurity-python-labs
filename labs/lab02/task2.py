"""Aggregate educational EDR alerts for variant 14."""

import csv
import json
import logging
from collections import defaultdict
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)

SEVERITIES = ("Low", "Medium", "High", "Critical")
RESOLVED_ACTIONS = {"Quarantined", "Deleted"}
REQUIRED_FIELDS = (
    "AlertID",
    "Timestamp",
    "Hostname",
    "ThreatName",
    "Severity",
    "ActionTaken",
)


def load_alerts(path: Path):
    """Read and validate the entire JSON dataset."""
    with path.open(encoding="utf-8-sig") as source:
        alerts = json.load(source)
    if not isinstance(alerts, list):
        raise TypeError("Expected a JSON array of alerts")
    for index, alert in enumerate(alerts, 1):
        if not isinstance(alert, dict) or any(
            not isinstance(alert.get(field), str) or not alert[field].strip()
            for field in REQUIRED_FIELDS
        ):
            raise ValueError(f"Invalid fields in alert #{index}")
        if alert["Severity"] not in SEVERITIES:
            raise ValueError(f"Invalid severity in alert #{index}")
        try:
            datetime.fromisoformat(alert["Timestamp"])
        except ValueError as error:
            raise ValueError(f"Invalid timestamp in alert #{index}") from error
    return alerts


def aggregate(alerts, minimum):
    """Group selected alerts by host and threat; identify unresolved events."""
    distribution = defaultdict(int)
    hosts = defaultdict(int)
    threats = defaultdict(int)
    groups = defaultdict(
        lambda: {"Total": 0, "Unresolved": 0, **dict.fromkeys(SEVERITIES, 0)}
    )
    unresolved = []
    selected_count = 0
    for alert in alerts:
        severity = alert["Severity"]
        distribution[severity] += 1
        if SEVERITIES.index(severity) < SEVERITIES.index(minimum):
            continue
        selected_count += 1
        host = alert["Hostname"]
        threat = alert["ThreatName"]
        hosts[host] += 1
        threats[threat] += 1
        group = groups[host, threat]
        group["Total"] += 1
        group[severity] += 1
        if alert["ActionTaken"] not in RESOLVED_ACTIONS:
            group["Unresolved"] += 1
            unresolved.append(alert)
    return distribution, hosts, threats, groups, unresolved, selected_count


def export_csv(path, groups):
    """Write one row per host and threat, including severity counts."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as output:
        fields = ["Hostname", "ThreatName", *SEVERITIES, "Total", "Unresolved"]
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        for (host, threat), counts in sorted(groups.items()):
            writer.writerow({"Hostname": host, "ThreatName": threat, **counts})


def analyze(edr_log: Path, min_severity: str, out_csv: Path, log_file: Path):
    """Run the analysis, print statistics, save CSV and audit log."""
    if len({p.resolve() for p in (edr_log, out_csv, log_file)}) != 3:
        raise ValueError("Input, CSV and log paths must be different")
    log_file.parent.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="[%(levelname)s] %(message)s",
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler(log_file, encoding="utf-8", mode="w"),
        ],
        force=True,
    )
    logger.info("Aggregating EDR alerts from %s", edr_log)
    alerts = load_alerts(edr_log)
    distribution, hosts, threats, groups, unresolved, selected = aggregate(
        alerts, min_severity
    )
    print(f"Total events: {len(alerts)}")
    print(f"Minimum severity: {min_severity}")
    print(f"Selected events: {selected}")
    print("\n=== Severity distribution (all events) ===")
    for severity in reversed(SEVERITIES):
        print(f"{severity}: {distribution[severity]}")
    print("\n=== Unresolved threats (selected events) ===")
    for alert in unresolved:
        logger.error(
            "%s | %s | %s | %s | %s",
            alert["AlertID"],
            alert["Severity"],
            alert["Hostname"],
            alert["ThreatName"],
            alert["ActionTaken"],
        )
    print(f"Unresolved: {len(unresolved)}")
    print("\n=== Affected hosts ===")
    for name, count in sorted(hosts.items(), key=lambda item: (-item[1], item[0])):
        print(f"{name}: {count}")
    print("\n=== Threat types ===")
    for name, count in sorted(threats.items(), key=lambda item: (-item[1], item[0])):
        print(f"{name}: {count}")
    export_csv(out_csv, groups)
    logger.info("CSV report saved to %s", out_csv)
    logger.info("Audit log: %s", log_file)
