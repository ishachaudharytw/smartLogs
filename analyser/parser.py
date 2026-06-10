import re
import json
from dataclasses import dataclass
from typing import Optional


@dataclass
class LogEvent:
    timestamp: Optional[str]
    level: str
    message: str
    raw: str
    source_ip: Optional[str] = None
    http_status: Optional[int] = None
    http_method: Optional[str] = None
    http_path: Optional[str] = None
    user_agent: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp,
            "level": self.level,
            "message": self.message,
            "raw": self.raw,
            "source_ip": self.source_ip,
            "http_status": self.http_status,
            "http_method": self.http_method,
            "http_path": self.http_path,
            "user_agent": self.user_agent,
        }


# Suspicious patterns for security detection
SUSPICIOUS_USER_AGENTS = [
    'hydra', 'nikto', 'sqlmap', 'nmap', 'masscan', 'zgrab',
    'dirbuster', 'gobuster', 'wfuzz', 'burp', 'nuclei'
]

SUSPICIOUS_PATHS = [
    'wp-login', 'wp-admin', 'phpmyadmin', 'admin', '.env',
    'config', 'backup', '.git', 'shell', 'cmd', 'eval'
]


def infer_level_from_status(status: int, path: str = "", user_agent: str = "") -> str:
    """Infer log level from HTTP status code and context."""
    ua_lower = user_agent.lower()
    path_lower = path.lower()

    # Check for security threats
    is_suspicious_ua = any(s in ua_lower for s in SUSPICIOUS_USER_AGENTS)
    is_suspicious_path = any(s in path_lower for s in SUSPICIOUS_PATHS)

    if is_suspicious_ua or (is_suspicious_path and status in [401, 403, 404]):
        return "ERROR"  # Security concern

    if status >= 500:
        return "ERROR"
    elif status >= 400:
        return "WARN"
    elif status >= 300:
        return "INFO"
    else:
        return "INFO"


def parse_apache_log(line: str) -> Optional[LogEvent]:
    """Parse Apache/Nginx Combined Log Format."""
    # Pattern: IP - - [timestamp] "METHOD /path HTTP/x.x" status size "referer" "user-agent"
    pattern = r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) ([^"]*) HTTP/[^"]*" (\d+) \S+ "[^"]*" "([^"]*)"'

    match = re.match(pattern, line)
    if not match:
        # Try simpler pattern without user agent
        pattern_simple = r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) ([^"]*) HTTP/[^"]*" (\d+)'
        match = re.match(pattern_simple, line)
        if match:
            ip, timestamp, method, path, status = match.groups()
            user_agent = ""
        else:
            return None
    else:
        ip, timestamp, method, path, status, user_agent = match.groups()

    status_code = int(status)
    level = infer_level_from_status(status_code, path, user_agent)

    # Build descriptive message
    message_parts = [f"{method} {path} returned {status_code}"]

    if level == "ERROR" and any(s in user_agent.lower() for s in SUSPICIOUS_USER_AGENTS):
        message_parts.append(f"(suspicious scanner: {user_agent.split('/')[0]})")
    elif level == "ERROR" and any(s in path.lower() for s in SUSPICIOUS_PATHS):
        message_parts.append("(suspicious path access attempt)")
    elif status_code >= 500:
        message_parts.append("(server error)")
    elif status_code == 401:
        message_parts.append("(authentication failed)")
    elif status_code == 403:
        message_parts.append("(access forbidden)")

    return LogEvent(
        timestamp=timestamp,
        level=level,
        message=" ".join(message_parts),
        raw=line,
        source_ip=ip,
        http_status=status_code,
        http_method=method,
        http_path=path,
        user_agent=user_agent,
    )


def parse_json_log(line: str) -> Optional[LogEvent]:
    """Parse JSON-formatted logs."""
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return None

    # Common JSON log fields
    level = data.get('level', data.get('severity', data.get('log_level', 'INFO'))).upper()
    message = data.get('message', data.get('msg', data.get('error', str(data))))
    timestamp = data.get('timestamp', data.get('time', data.get('@timestamp', data.get('ts'))))

    # Normalize level names
    level_map = {
        'FATAL': 'ERROR',
        'CRITICAL': 'ERROR',
        'ERR': 'ERROR',
        'WARNING': 'WARN',
        'NOTICE': 'INFO',
        'DEBUG': 'DEBUG',
        'TRACE': 'DEBUG',
    }
    level = level_map.get(level, level)

    return LogEvent(
        timestamp=str(timestamp) if timestamp else None,
        level=level if level in ['ERROR', 'WARN', 'INFO', 'DEBUG'] else 'INFO',
        message=message,
        raw=line,
        source_ip=data.get('ip', data.get('client_ip', data.get('remote_addr'))),
        http_status=data.get('status', data.get('status_code', data.get('http_status'))),
        http_method=data.get('method', data.get('http_method')),
        http_path=data.get('path', data.get('url', data.get('uri'))),
    )


def parse_syslog(line: str) -> Optional[LogEvent]:
    """Parse syslog format."""
    # Pattern: Mon DD HH:MM:SS hostname service[pid]: message
    pattern = r'^(\w{3}\s+\d+\s+[\d:]+)\s+(\S+)\s+([^\[]+)(?:\[(\d+)\])?\s*:\s*(.*)$'

    match = re.match(pattern, line)
    if not match:
        return None

    timestamp, hostname, service, pid, message = match.groups()

    # Infer level from message content
    msg_lower = message.lower()
    if any(w in msg_lower for w in ['error', 'fail', 'fatal', 'critical', 'panic']):
        level = 'ERROR'
    elif any(w in msg_lower for w in ['warn', 'warning', 'caution']):
        level = 'WARN'
    elif any(w in msg_lower for w in ['debug', 'trace']):
        level = 'DEBUG'
    else:
        level = 'INFO'

    return LogEvent(
        timestamp=timestamp,
        level=level,
        message=f"[{service}] {message}",
        raw=line,
    )


def parse_simple_log(line: str) -> Optional[LogEvent]:
    """Parse simple format: TIMESTAMP LEVEL MESSAGE."""
    parts = line.strip().split(" ", 2)

    if len(parts) < 3:
        return None

    timestamp = f"{parts[0]} {parts[1]}"
    remainder = parts[2]

    if remainder.startswith(("INFO", "WARN", "ERROR", "DEBUG", "FATAL")):
        level, message = remainder.split(" ", 1)
        level = "ERROR" if level == "FATAL" else level
    else:
        return None

    return LogEvent(
        timestamp=timestamp,
        level=level,
        message=message,
        raw=line,
    )


def parse_line(line: str) -> LogEvent:
    """
    Auto-detect log format and parse accordingly.

    Supports:
    - Simple format: 2026-06-09 10:15:23 ERROR message
    - Apache/Nginx: 192.168.1.1 - - [timestamp] "GET /path HTTP/1.1" 200 ...
    - JSON: {"level": "error", "message": "..."}
    - Syslog: Jun 10 14:32:10 hostname service[pid]: message
    """
    line = line.strip()
    if not line:
        return LogEvent(
            timestamp=None,
            level="UNKNOWN",
            message="",
            raw=line,
        )

    # Try each parser in order of specificity
    parsers = [
        parse_json_log,      # JSON first (easy to detect)
        parse_apache_log,    # Apache/Nginx access logs
        parse_simple_log,    # Simple timestamp + level format
        parse_syslog,        # Syslog format
    ]

    for parser in parsers:
        try:
            result = parser(line)
            if result:
                return result
        except Exception:
            continue

    # Fallback: try to extract any useful info
    msg_lower = line.lower()
    if any(w in msg_lower for w in ['error', 'fail', 'fatal', 'exception', 'critical']):
        level = 'ERROR'
    elif any(w in msg_lower for w in ['warn', 'warning']):
        level = 'WARN'
    else:
        level = 'UNKNOWN'

    return LogEvent(
        timestamp=None,
        level=level,
        message=line,
        raw=line,
    )
