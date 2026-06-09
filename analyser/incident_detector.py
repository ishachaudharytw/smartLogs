import uuid
from typing import List
from analyser.parser import LogEvent
from analyser.incident import Incident


def detect_incidents(events: List[LogEvent]) -> List[Incident]:
    """
    Naive v1:
    - Group all ERROR events into a single incident
    """
    error_events = [e for e in events if e.level == "ERROR"]

    if not error_events:
        return []

    return [
        Incident(
            id=str(uuid.uuid4()),
            summary=f"{len(error_events)} error(s) detected",
            severity="HIGH",
            events=error_events,
        )
    ]