import uuid
import re
from datetime import datetime, timedelta
from typing import List, Optional
from collections import defaultdict
from analyser.parser import LogEvent
from analyser.incident import Incident


def parse_timestamp(ts: Optional[str]) -> Optional[datetime]:
    """Parse timestamp string to datetime."""
    if not ts:
        return None

    # Try multiple timestamp formats
    formats = [
        "%Y-%m-%d %H:%M:%S",
        "%d/%b/%Y:%H:%M:%S %z",  # Apache format: 10/Jun/2026:14:32:10 +0000
        "%d/%b/%Y:%H:%M:%S",
        "%b %d %H:%M:%S",  # Syslog: Jun 10 14:32:10
        "%Y-%m-%dT%H:%M:%S",  # ISO format
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%SZ",
    ]

    for fmt in formats:
        try:
            return datetime.strptime(ts, fmt)
        except ValueError:
            continue

    return None


def extract_error_signature(message: str) -> str:
    """Extract a normalized signature from error message for grouping."""
    normalized = message.lower()

    # Remove variable parts (IDs, numbers, paths)
    normalized = re.sub(r'\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b', '<UUID>', normalized)
    normalized = re.sub(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', '<IP>', normalized)
    normalized = re.sub(r'\b\d+\b', '<NUM>', normalized)
    normalized = re.sub(r'/[^\s]+', '<PATH>', normalized)

    # Extract key error patterns
    error_patterns = [
        (r'connection.*refused', 'connection_refused'),
        (r'connection.*timeout', 'connection_timeout'),
        (r'connection.*reset', 'connection_reset'),
        (r'out of memory|oom', 'out_of_memory'),
        (r'disk.*full|no space', 'disk_full'),
        (r'permission denied|access denied|forbidden', 'permission_denied'),
        (r'authentication.*fail|401|unauthorized', 'auth_failure'),
        (r'null pointer|nullpointer|none.*attribute', 'null_reference'),
        (r'deadlock', 'deadlock'),
        (r'pool.*exhaust|too many connections', 'pool_exhausted'),
        (r'rate.*limit|throttl', 'rate_limited'),
        (r'ssl|tls|certificate', 'ssl_error'),
        (r'dns.*fail|resolve.*fail', 'dns_failure'),
        (r'500|server error|internal error', 'server_error'),
        (r'suspicious|scanner|hydra|nikto|sqlmap', 'security_scan'),
        (r'wp-login|wp-admin|phpmyadmin', 'security_probe'),
    ]

    for pattern, signature in error_patterns:
        if re.search(pattern, normalized):
            return signature

    # Fallback: use first few significant words
    words = [w for w in normalized.split() if len(w) > 3][:3]
    return '_'.join(words) if words else 'unknown_error'


def detect_anomaly_spike(events: List[LogEvent], window_seconds: int = 60) -> bool:
    """Detect if there's an unusual spike in error rate."""
    error_events = [e for e in events if e.level == "ERROR"]
    if len(error_events) < 3:
        return False

    timestamps = [parse_timestamp(e.timestamp) for e in error_events]
    timestamps = [t for t in timestamps if t]

    if len(timestamps) < 3:
        return False

    timestamps.sort()

    # Check if multiple errors in short window
    for i in range(len(timestamps) - 2):
        window_start = timestamps[i]
        window_end = window_start + timedelta(seconds=window_seconds)
        errors_in_window = sum(1 for t in timestamps if window_start <= t <= window_end)
        if errors_in_window >= 3:
            return True

    return False


def cluster_by_time(events: List[LogEvent], gap_seconds: int = 30) -> List[List[LogEvent]]:
    """Cluster events that occur within gap_seconds of each other."""
    if not events:
        return []

    # Sort by timestamp
    sorted_events = sorted(events, key=lambda e: e.timestamp or "")

    clusters = []
    current_cluster = [sorted_events[0]]
    last_time = parse_timestamp(sorted_events[0].timestamp)

    for event in sorted_events[1:]:
        event_time = parse_timestamp(event.timestamp)

        if event_time and last_time:
            gap = (event_time - last_time).total_seconds()
            if gap <= gap_seconds:
                current_cluster.append(event)
            else:
                clusters.append(current_cluster)
                current_cluster = [event]
        else:
            current_cluster.append(event)

        if event_time:
            last_time = event_time

    if current_cluster:
        clusters.append(current_cluster)

    return clusters


def determine_severity(events: List[LogEvent], is_spike: bool) -> str:
    """Determine incident severity based on event characteristics."""
    error_count = sum(1 for e in events if e.level == "ERROR")

    # Check for critical keywords
    critical_keywords = ['fatal', 'crash', 'unrecoverable', 'data loss', 'corruption']
    security_keywords = ['scanner', 'hydra', 'nikto', 'sqlmap', 'security', 'suspicious']

    has_critical = any(
        any(kw in e.message.lower() for kw in critical_keywords)
        for e in events
    )

    has_security = any(
        any(kw in e.message.lower() for kw in security_keywords)
        for e in events
    )

    if has_critical:
        return "CRITICAL"
    elif has_security:
        return "HIGH"
    elif is_spike and error_count >= 5:
        return "HIGH"
    elif error_count >= 3:
        return "HIGH"
    elif error_count >= 1:
        return "MEDIUM"
    else:
        return "LOW"


def generate_summary(events: List[LogEvent], signature: str) -> str:
    """Generate a descriptive summary for the incident."""
    error_count = len([e for e in events if e.level == "ERROR"])

    signature_descriptions = {
        'connection_refused': 'Connection refused errors',
        'connection_timeout': 'Connection timeout errors',
        'connection_reset': 'Connection reset errors',
        'out_of_memory': 'Out of memory errors',
        'disk_full': 'Disk space exhausted',
        'permission_denied': 'Permission denied errors',
        'auth_failure': 'Authentication failures',
        'null_reference': 'Null reference errors',
        'deadlock': 'Database deadlock detected',
        'pool_exhausted': 'Connection pool exhausted',
        'rate_limited': 'Rate limiting triggered',
        'ssl_error': 'SSL/TLS errors',
        'dns_failure': 'DNS resolution failures',
        'server_error': 'HTTP 500 Server errors',
        'security_scan': 'Security scanner detected',
        'security_probe': 'Security probe attempt',
    }

    description = signature_descriptions.get(signature, f'Errors: {signature}')
    return f"{description} ({error_count} occurrence{'s' if error_count != 1 else ''})"


def detect_incidents(events: List[LogEvent]) -> List[Incident]:
    """
    Detect incidents using:
    - Temporal clustering (group errors close in time)
    - Error signature extraction (group similar errors)
    - Anomaly spike detection
    """
    error_events = [e for e in events if e.level in ("ERROR", "FATAL")]
    warn_events = [e for e in events if e.level == "WARN"]

    if not error_events:
        return []

    # Detect if there's an anomaly spike
    is_spike = detect_anomaly_spike(events)

    # Cluster errors by time
    time_clusters = cluster_by_time(error_events, gap_seconds=30)

    incidents = []

    for cluster in time_clusters:
        # Group by error signature within each time cluster
        signature_groups = defaultdict(list)
        for event in cluster:
            sig = extract_error_signature(event.message)
            signature_groups[sig].append(event)

        # Create incident for each signature group
        for signature, sig_events in signature_groups.items():
            # Include relevant warnings that occurred around the same time
            first_error_time = parse_timestamp(sig_events[0].timestamp)
            relevant_warns = []

            if first_error_time:
                for warn in warn_events:
                    warn_time = parse_timestamp(warn.timestamp)
                    if warn_time:
                        diff = abs((warn_time - first_error_time).total_seconds())
                        if diff <= 60:  # Warnings within 60 seconds
                            relevant_warns.append(warn)

            all_events = sig_events + relevant_warns
            all_events.sort(key=lambda e: e.timestamp or "")

            incident = Incident(
                id=str(uuid.uuid4()),
                summary=generate_summary(sig_events, signature),
                severity=determine_severity(all_events, is_spike),
                events=all_events,
            )
            incidents.append(incident)

    # Sort by severity
    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    incidents.sort(key=lambda i: severity_order.get(i.severity, 99))

    return incidents
