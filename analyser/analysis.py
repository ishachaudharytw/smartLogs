from collections import Counter
from typing import List
from analyser.parser import LogEvent


def count_by_level(events: List[LogEvent]) -> Counter:
    """
    Count log events by level (INFO, WARN, ERROR, UNKNOWN).
    """
    return Counter(event.level for event in events)


def filter_by_level(events: List[LogEvent], level: str) -> List[LogEvent]:
    """
    Return only events of a given level.
    """
    return [event for event in events if event.level == level]