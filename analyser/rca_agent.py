from analyser.rca_models import RCAResult


def build_rca_prompt(incident) -> str:
    logs = "\n".join(
        f"[{e.timestamp}] {e.level}: {e.message}" for e in incident.events
    )

    return f"""
You are a senior Site Reliability Engineer.

Analyze the following production logs.

Return:
- Root cause (1–2 sentences)
- Suggested fix (actionable steps)
- Confidence score between 0 and 1

Logs:
{logs}
"""


def mock_llm_call(prompt: str) -> RCAResult:
    # TEMP: replace with real LLM call
    return RCAResult(
        root_cause="Database connection pool exhausted due to retry storm",
        suggested_fix="Increase pool size, add backoff, and cap retries",
        confidence=0.78
    )