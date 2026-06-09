from analyser.loader import load_log_lines
from analyser.parser import parse_line
from analyser.incident_detector import detect_incidents
from analyser.rca_agent import build_rca_prompt, mock_llm_call
from analyser.knowledge_store import save_incident, find_similar_incident


def main():
    raw_lines = load_log_lines("logs")
    events = [parse_line(line) for line in raw_lines]

    incidents = detect_incidents(events)

    if not incidents:
        print("No incidents detected.")
        return

    for incident in incidents:
        print(f"\nIncident {incident.id}")
        print(f"Summary: {incident.summary}")
        print(f"Severity: {incident.severity}")

        for e in incident.events:
            print(f" - {e.message}")

        # Try reusing past knowledge first
        past_incident = find_similar_incident(incident.summary)

        if past_incident:
            print("\n✅ Reused past solution")

            incident.root_cause = past_incident.get("root_cause")
            incident.suggested_fix = past_incident.get("suggested_fix")

            print("\nRCA RESULT:")
            print("Root cause:", incident.root_cause)
            print("Suggested fix:", incident.suggested_fix)

        else:
            print("\n🤖 New incident, calling LLM")

            # Build RCA prompt
            prompt = build_rca_prompt(incident)
            print("\nRCA PROMPT:\n", prompt)

            # Call agent (mock for now)
            rca = mock_llm_call(prompt)

            incident.root_cause = rca.root_cause
            incident.suggested_fix = rca.suggested_fix

            print("\nRCA RESULT:")
            print("Root cause:", rca.root_cause)
            print("Suggested fix:", rca.suggested_fix)
            print("Confidence:", rca.confidence)

        # Persist incident + solution
        save_incident(incident)


if __name__ == "__main__":
    main()