from pathlib import Path
from typing import List


def load_log_lines(logs_dir: str) -> List[str]:
    """
    Load all log lines from files in a directory.
    """
    lines: List[str] = []

    path = Path(logs_dir)

    if not path.exists() or not path.is_dir():
        raise ValueError(f"Log directory does not exist: {logs_dir}")

    for file in path.iterdir():
        if file.is_file():
            with file.open(encoding="utf-8", errors="ignore") as f:
                lines.extend(f.readlines())

    return lines