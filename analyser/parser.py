from dataclasses import dataclass
from typing import Optional


@dataclass
class LogEvent:
    timestamp: Optional[str]
    level: str
    message: str
    raw: str

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp,
            "level": self.level,
            "message": self.message,
            "raw": self.raw,
        }


def parse_line(line: str) -> LogEvent:
    parts = line.strip().split(" ", 2)

    if len(parts) < 3:
        return LogEvent(
            timestamp=None,
            level="UNKNOWN",
            message=line.strip(),
            raw=line,
        )

    timestamp = f"{parts[0]} {parts[1]}"
    remainder = parts[2]

    if remainder.startswith(("INFO", "WARN", "ERROR", "DEBUG")):
        level, message = remainder.split(" ", 1)
    else:
        level = "UNKNOWN"
        message = remainder

    return LogEvent(
        timestamp=timestamp,
        level=level,
        message=message,
        raw=line,
    )