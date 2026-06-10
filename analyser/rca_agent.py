import os
import ssl
import httpx
from anthropic import Anthropic
from dotenv import load_dotenv
from analyser.rca_models import RCAResult

load_dotenv()

# Workaround for SSL certificate issues on macOS
# Create custom HTTP client that handles SSL properly
http_client = httpx.Client(
    verify=False,  # Disable SSL verification (for dev only)
    timeout=60.0,
)

client = Anthropic(
    api_key=os.getenv("ANTHROPIC_API_KEY"),
    http_client=http_client,
)

RCA_TOOL = {
    "name": "submit_rca",
    "description": "Submit the root cause analysis result",
    "input_schema": {
        "type": "object",
        "properties": {
            "root_cause": {
                "type": "string",
                "description": "The identified root cause in 1-2 sentences"
            },
            "suggested_fix": {
                "type": "string",
                "description": "Actionable steps to fix the issue"
            },
            "confidence": {
                "type": "number",
                "description": "Confidence score between 0.0 and 1.0"
            },
            "category": {
                "type": "string",
                "enum": ["database", "network", "application", "infrastructure", "security", "configuration", "unknown"],
                "description": "Category of the incident"
            },
            "severity_assessment": {
                "type": "string",
                "enum": ["critical", "high", "medium", "low"],
                "description": "Assessed severity based on potential impact"
            }
        },
        "required": ["root_cause", "suggested_fix", "confidence", "category", "severity_assessment"]
    }
}


def build_rca_prompt(incident) -> str:
    logs = "\n".join(
        f"[{e.timestamp}] {e.level}: {e.message}" for e in incident.events
    )

    return f"""Analyze the following production incident logs and determine the root cause.

Incident Summary: {incident.summary}
Reported Severity: {incident.severity}
Number of Events: {len(incident.events)}

Logs:
{logs}

Based on these logs:
1. Identify the root cause
2. Suggest actionable fixes
3. Assess your confidence (0.0-1.0)
4. Categorize the incident type
5. Reassess the severity based on actual impact

Use the submit_rca tool to provide your analysis."""


def analyze_with_llm(incident) -> RCAResult:
    """Call Claude API for root cause analysis."""
    prompt = build_rca_prompt(incident)

    response = client.messages.create(
        model="claude-sonnet-4-6",
        max_tokens=1024,
        tools=[RCA_TOOL],
        tool_choice={"type": "tool", "name": "submit_rca"},
        messages=[
            {
                "role": "user",
                "content": prompt
            }
        ],
        system="You are a senior Site Reliability Engineer with deep expertise in distributed systems, databases, and cloud infrastructure. Analyze incidents methodically and provide actionable insights."
    )

    for block in response.content:
        if block.type == "tool_use" and block.name == "submit_rca":
            result = block.input
            return RCAResult(
                root_cause=result["root_cause"],
                suggested_fix=result["suggested_fix"],
                confidence=result["confidence"],
            ), result.get("category"), result.get("severity_assessment")

    return RCAResult(
        root_cause="Unable to determine root cause",
        suggested_fix="Manual investigation required",
        confidence=0.0,
    ), "unknown", "medium"


def mock_llm_call(prompt: str) -> RCAResult:
    """Fallback mock for testing without API key."""
    return RCAResult(
        root_cause="Database connection pool exhausted due to retry storm",
        suggested_fix="Increase pool size, add backoff, and cap retries",
        confidence=0.78
    )
