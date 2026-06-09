import json
from pathlib import Path
from typing import Optional

STORE_PATH = Path("knowledge_store/incidents.json")


def load_incidents():
    if not STORE_PATH.exists():
        return []

    try:
        content = STORE_PATH.read_text().strip()
        if not content:
            return []
        return json.loads(content)
    except json.JSONDecodeError:
        return []


def save_incident(incident):
    STORE_PATH.parent.mkdir(exist_ok=True)

    incidents = load_incidents()
    incidents.append(incident.to_dict())

    STORE_PATH.write_text(json.dumps(incidents, indent=2))


def find_similar_incident(summary: str) -> Optional[dict]:
    """
    Naive similarity check (v1):
    - Exact match on summary
    """
    incidents = load_incidents()

    for incident in incidents:
        if incident.get("summary") == summary:
            return incident

    return None