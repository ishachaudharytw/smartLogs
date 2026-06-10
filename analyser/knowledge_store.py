import json
import re
from pathlib import Path
from typing import Optional, List
from difflib import SequenceMatcher

STORE_PATH = Path("knowledge_store/incidents.json")


def normalize_text(text: str) -> str:
    """Normalize text for comparison."""
    text = text.lower()
    text = re.sub(r'\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b', '', text)
    text = re.sub(r'\b\d+\b', '', text)
    text = re.sub(r'\s+', ' ', text)
    return text.strip()


def extract_keywords(text: str) -> set:
    """Extract significant keywords from text."""
    stopwords = {'the', 'a', 'an', 'is', 'are', 'was', 'were', 'to', 'from', 'for', 'with', 'on', 'at', 'by', 'in', 'of'}
    words = re.findall(r'\b[a-z]{3,}\b', text.lower())
    return set(w for w in words if w not in stopwords)


def compute_similarity(text1: str, text2: str) -> float:
    """Compute similarity between two texts using multiple methods."""
    norm1 = normalize_text(text1)
    norm2 = normalize_text(text2)

    # Sequence similarity
    seq_ratio = SequenceMatcher(None, norm1, norm2).ratio()

    # Keyword overlap (Jaccard)
    kw1 = extract_keywords(text1)
    kw2 = extract_keywords(text2)

    if kw1 and kw2:
        jaccard = len(kw1 & kw2) / len(kw1 | kw2)
    else:
        jaccard = 0.0

    # Weighted average
    return 0.4 * seq_ratio + 0.6 * jaccard


def build_incident_text(incident_dict: dict) -> str:
    """Build searchable text from incident for comparison."""
    parts = [incident_dict.get("summary", "")]

    if incident_dict.get("root_cause"):
        parts.append(incident_dict["root_cause"])

    events = incident_dict.get("events", [])
    for event in events[:5]:
        parts.append(event.get("message", ""))

    return " ".join(parts)


def load_incidents() -> List[dict]:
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
    incident_dict = incident.to_dict()
    incidents.append(incident_dict)

    STORE_PATH.write_text(json.dumps(incidents, indent=2))


def find_similar_incident(summary: str, events: list = None, threshold: float = 0.45) -> Optional[dict]:
    """
    Find similar incident using text similarity.

    Args:
        summary: The incident summary
        events: Optional list of LogEvent objects for better matching
        threshold: Minimum similarity score (0.0-1.0)

    Returns:
        Most similar past incident if similarity > threshold, else None
    """
    incidents = load_incidents()
    if not incidents:
        return None

    # Build query text
    query_parts = [summary]
    if events:
        for event in events[:5]:
            if hasattr(event, 'message'):
                query_parts.append(event.message)
            elif isinstance(event, dict):
                query_parts.append(event.get('message', ''))
    query_text = " ".join(query_parts)

    # Find most similar
    best_score = 0.0
    best_incident = None

    for incident in incidents:
        incident_text = build_incident_text(incident)
        score = compute_similarity(query_text, incident_text)

        if score > best_score:
            best_score = score
            best_incident = incident

    if best_score >= threshold and best_incident:
        print(f"  📊 Similarity score: {best_score:.2f}")
        return best_incident

    return None


def search_incidents(query: str, top_k: int = 5) -> List[tuple]:
    """
    Search incidents by text similarity.

    Returns:
        List of (incident, score) tuples, sorted by relevance
    """
    incidents = load_incidents()
    if not incidents:
        return []

    results = []
    for incident in incidents:
        incident_text = build_incident_text(incident)
        score = compute_similarity(query, incident_text)
        results.append((incident, score))

    results.sort(key=lambda x: x[1], reverse=True)
    return results[:top_k]
