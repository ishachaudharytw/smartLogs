import os
from dotenv import load_dotenv
from analyser.loader import load_log_lines
from analyser.parser import parse_line
from analyser.incident_detector import detect_incidents
from analyser.rca_agent import analyze_with_llm, mock_llm_call, build_rca_prompt
from analyser.knowledge_store import save_incident, find_similar_incident

load_dotenv()


def print_header(text: str):
    print(f"\n{'='*60}")
    print(f"  {text}")
    print('='*60)


def print_incident_details(incident):
    severity_colors = {
        "CRITICAL": "🔴",
        "HIGH": "🟠",
        "MEDIUM": "🟡",
        "LOW": "🟢"
    }
    icon = severity_colors.get(incident.severity, "⚪")

    print(f"\n{icon} Incident: {incident.summary}")
    print(f"   Severity: {incident.severity}")
    print(f"   Events: {len(incident.events)}")
    print("\n   Log entries:")
    for e in incident.events[:10]:  # Show max 10 events
        level_icon = "❌" if e.level == "ERROR" else "⚠️" if e.level == "WARN" else "ℹ️"
        print(f"   {level_icon} [{e.timestamp}] {e.message[:80]}")
    if len(incident.events) > 10:
        print(f"   ... and {len(incident.events) - 10} more events")


def main():
    print_header("SmartLogs - AI-Powered Log Analysis")

    # Load and parse logs
    raw_lines = load_log_lines("logs")
    print(f"\n📂 Loaded {len(raw_lines)} log lines")

    events = [parse_line(line) for line in raw_lines]

    # Detect incidents
    incidents = detect_incidents(events)

    if not incidents:
        print("\n✅ No incidents detected.")
        return

    print(f"\n🚨 Detected {len(incidents)} incident(s)")

    # Check if we have API key for real LLM
    has_api_key = bool(os.getenv("ANTHROPIC_API_KEY"))
    if not has_api_key:
        print("\n⚠️  No ANTHROPIC_API_KEY found - using mock responses")
        print("   Set your key in .env file for real AI analysis")

    for incident in incidents:
        print_incident_details(incident)

        # Try reusing past knowledge first
        print("\n   🔍 Searching knowledge base...")
        past_incident = find_similar_incident(incident.summary, incident.events)

        if past_incident:
            print("   ✅ Found similar past incident!")

            incident.root_cause = past_incident.get("root_cause")
            incident.suggested_fix = past_incident.get("suggested_fix")
            incident.confidence = past_incident.get("confidence")
            incident.category = past_incident.get("category")

            print(f"\n   📋 Root Cause Analysis (from knowledge base):")
            print(f"   └─ Root Cause: {incident.root_cause}")
            print(f"   └─ Suggested Fix: {incident.suggested_fix}")
            if incident.category:
                print(f"   └─ Category: {incident.category}")

        else:
            print("   🤖 New incident pattern - analyzing with AI...")

            if has_api_key:
                try:
                    rca, category, severity_assessment = analyze_with_llm(incident)

                    incident.root_cause = rca.root_cause
                    incident.suggested_fix = rca.suggested_fix
                    incident.confidence = rca.confidence
                    incident.category = category
                    incident.severity_assessment = severity_assessment

                    print(f"\n   📋 Root Cause Analysis (AI):")
                    print(f"   └─ Root Cause: {rca.root_cause}")
                    print(f"   └─ Suggested Fix: {rca.suggested_fix}")
                    print(f"   └─ Confidence: {rca.confidence:.0%}")
                    print(f"   └─ Category: {category}")
                    print(f"   └─ AI Severity Assessment: {severity_assessment}")

                except Exception as e:
                    print(f"   ❌ API Error: {e}")
                    print("   Falling back to mock response...")
                    rca = mock_llm_call(build_rca_prompt(incident))
                    incident.root_cause = rca.root_cause
                    incident.suggested_fix = rca.suggested_fix
                    incident.confidence = rca.confidence
            else:
                rca = mock_llm_call(build_rca_prompt(incident))
                incident.root_cause = rca.root_cause
                incident.suggested_fix = rca.suggested_fix
                incident.confidence = rca.confidence

                print(f"\n   📋 Root Cause Analysis (Mock):")
                print(f"   └─ Root Cause: {rca.root_cause}")
                print(f"   └─ Suggested Fix: {rca.suggested_fix}")

        # Persist incident + solution
        save_incident(incident)
        print("\n   💾 Incident saved to knowledge base")

    print_header("Analysis Complete")
    print(f"\n📊 Summary: {len(incidents)} incident(s) analyzed and stored")
    print("   Future similar incidents will use learned solutions.\n")


if __name__ == "__main__":
    main()
