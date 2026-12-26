import json
from pathlib import Path
from datetime import datetime, timezone
from collections import defaultdict


def _parse_time(value):
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        return datetime.min.replace(tzinfo=timezone.utc)


def load_events(path):
    path = Path(path)
    if not path.exists():
        return []
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        return payload if isinstance(payload, list) else []
    except (json.JSONDecodeError, OSError):
        return []


def score_cluster(events):
    severity_points = {"critical": 40, "high": 30, "medium": 18, "low": 8, "info": 2}
    score = min(60, max((severity_points.get(str(e.get("severity", "low")).lower(), 5)
                         for e in events), default=0))
    score += min(25, max(0, (len(events) - 1) * 8))
    unique_destinations = len({e.get("dest", "unknown") for e in events})
    if unique_destinations > 1:
        score += min(15, (unique_destinations - 1) * 5)
    return min(100, score)


def correlate_events(events, window_minutes=30):
    """Group events by source IP when their timestamps fall within a rolling window."""
    by_ip = defaultdict(list)
    for event in events:
        by_ip[event.get("src_ip", "unknown")].append(event)

    clusters = []
    index = 1
    for source_ip, ip_events in by_ip.items():
        ordered = sorted(ip_events, key=lambda e: _parse_time(e.get("timestamp")))
        current = []
        current_start = None

        def emit(group):
            nonlocal index
            if not group:
                return
            times = [_parse_time(e.get("timestamp")) for e in group]
            destinations = sorted({e.get("dest", "unknown") for e in group})
            risk = score_cluster(group)
            clusters.append({
                "cluster_id": f"SOC-{index:03d}",
                "source_ip": source_ip,
                "events": group,
                "event_count": len(group),
                "first_seen": min(times).isoformat() if times else "unknown",
                "last_seen": max(times).isoformat() if times else "unknown",
                "destinations": destinations,
                "risk_score": risk,
                "summary": (
                    f"{len(group)} event(s) from {source_ip} affect "
                    f"{len(destinations)} destination(s). Demo risk score: {risk}/100."
                ),
            })
            index += 1

        for event in ordered:
            event_time = _parse_time(event.get("timestamp"))
            if current_start is None or (event_time - current_start).total_seconds() <= window_minutes * 60:
                if current_start is None:
                    current_start = event_time
                current.append(event)
            else:
                emit(current)
                current = [event]
                current_start = event_time
        emit(current)

    return clusters


def summarize_alert(cluster):
    event_types = sorted({e.get("event_type", "unknown") for e in cluster["events"]})
    severities = sorted({str(e.get("severity", "unknown")).upper() for e in cluster["events"]})
    return (
        f"Source {cluster['source_ip']} generated {cluster['event_count']} related "
        f"event(s). Observed event types: {', '.join(event_types)}. "
        f"Reported severities: {', '.join(severities)}. "
        f"Review the source, affected destinations, and raw event evidence before taking action. "
        f"This is a rule-based demo summary, not an LLM-generated conclusion."
    )


def save_decision(path, cluster_id, decision):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        records = json.loads(path.read_text(encoding="utf-8")) if path.exists() else []
        if not isinstance(records, list):
            records = []
    except (json.JSONDecodeError, OSError):
        records = []
    records.append({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "cluster_id": cluster_id,
        "decision": decision,
    })
    path.write_text(json.dumps(records, indent=2), encoding="utf-8")
