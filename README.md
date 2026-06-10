# SmartLogs

AI-powered log analysis and root cause detection using Claude.

## Features

- **Multi-format log parsing** — Apache/Nginx, JSON, Syslog, and simple formats
- **Intelligent incident detection** — Temporal clustering, pattern recognition, anomaly detection
- **AI root cause analysis** — Uses Claude to identify causes and suggest fixes
- **Knowledge base** — Learns from past incidents to speed up future analysis
- **Security threat detection** — Identifies scanners, probes, and suspicious activity
- **Web dashboard** — Visual interface for analysis and monitoring

## Quick Start

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

### 2. Set up API key

```bash
cp .env.example .env
# Edit .env and add your Anthropic API key
```

### 3. Run

**CLI mode:**
```bash
python main.py
```

**Web UI:**
```bash
streamlit run app.py
```

Then open http://localhost:8501

## Supported Log Formats

**Apache/Nginx access logs:**
```
192.168.1.105 - - [10/Jun/2026:14:32:10 +0000] "GET /api/login HTTP/1.1" 401 53 "-" "Mozilla/5.0"
```

**JSON logs:**
```json
{"timestamp": "2026-06-10T14:32:10Z", "level": "error", "message": "Connection refused"}
```

**Simple format:**
```
2026-06-10 14:32:10 ERROR Database connection failed
```

**Syslog:**
```
Jun 10 14:32:10 server nginx[1234]: Connection reset by peer
```

## Project Structure

```
smartLogs/
├── main.py                 # CLI entry point
├── app.py                  # Streamlit web UI
├── analyser/
│   ├── parser.py           # Multi-format log parser
│   ├── incident_detector.py # Incident detection & clustering
│   ├── rca_agent.py        # Claude API integration
│   ├── knowledge_store.py  # Incident database & similarity search
│   ├── incident.py         # Incident data model
│   └── loader.py           # Log file loader
├── logs/                   # Sample log files
├── knowledge_store/        # Persisted incidents (JSON)
└── requirements.txt
```

## How It Works

1. **Parse** — Logs are parsed and normalized from various formats
2. **Detect** — Errors are clustered by time and signature to form incidents
3. **Match** — Knowledge base is searched for similar past incidents
4. **Analyze** — New incidents are sent to Claude for root cause analysis
5. **Learn** — Solutions are stored for future reuse

## Configuration

| Environment Variable | Description |
|---------------------|-------------|
| `ANTHROPIC_API_KEY` | Your Claude API key (required for AI analysis) |

Without an API key, the system uses mock responses for testing.

## License

MIT
