from dataclasses import dataclass


@dataclass
class RCAResult:
    root_cause: str
    suggested_fix: str
    confidence: float  # 0.0 - 1.0