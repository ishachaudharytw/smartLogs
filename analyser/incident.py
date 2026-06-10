from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional
from analyser.parser import LogEvent


@dataclass
class Incident:
    id: str
    summary: str
    severity: str
    events: List[LogEvent]
    root_cause: Optional[str] = None
    suggested_fix: Optional[str] = None
    confidence: Optional[float] = None
    category: Optional[str] = None
    severity_assessment: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "summary": self.summary,
            "severity": self.severity,
            "events": [
                e.to_dict() if hasattr(e, "to_dict") else str(e)
                for e in self.events
            ],
            "root_cause": self.root_cause,
            "suggested_fix": self.suggested_fix,
            "confidence": self.confidence,
            "category": self.category,
            "severity_assessment": self.severity_assessment,
        }