"""Intrusion detection system for suspicious activity patterns"""

import os
import logging
import sqlite3
import json
from datetime import datetime, timedelta
from typing import Dict, List, Optional
from dataclasses import dataclass
from collections import defaultdict
import threading

logger = logging.getLogger('api.ids')

# Configuration
ALERT_THRESHOLD_FAILED_LOGINS = 5
ALERT_THRESHOLD_REQUESTS_PER_MIN = 100
ALERT_THRESHOLD_UNUSUAL_HOURS = True  # Alert outside 06:00-22:00
SUSPICIOUS_USER_AGENTS = ['curl', 'wget', 'python-requests', 'scanner', 'nikto', 'sqlmap']
TRUSTED_IPS = os.environ.get('TRUSTED_IPS', '127.0.0.1,::1').split(',')

# In-memory tracking, cleared on restart
_lock = threading.Lock()
_failed_logins: Dict[str, List[datetime]] = defaultdict(list)
_request_counts: Dict[str, List[datetime]] = defaultdict(list)
_alerts: List[Dict] = []


@dataclass
class SecurityAlert:
    timestamp: datetime
    alert_type: str
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    source_ip: str
    username: Optional[str]
    description: str
    raw_data: Optional[Dict]


def check_request(ip: str, username: str = None, user_agent: str = None,
                  endpoint: str = None) -> Optional[SecurityAlert]:
    """Check request for suspicious patterns"""
    alerts = []
    now = datetime.utcnow()

    with _lock:
        # Track request
        _request_counts[ip].append(now)

        # Cleanup old entries (>5 min)
        cutoff = now - timedelta(minutes=5)
        _request_counts[ip] = [t for t in _request_counts[ip] if t > cutoff]
        _failed_logins[ip] = [t for t in _failed_logins[ip] if t > cutoff]

        # Check rate limit
        recent = [t for t in _request_counts[ip] if t > now - timedelta(minutes=1)]
        if len(recent) > ALERT_THRESHOLD_REQUESTS_PER_MIN:
            alerts.append(SecurityAlert(
                timestamp=now,
                alert_type='RATE_LIMIT_EXCEEDED',
                severity='MEDIUM',
                source_ip=ip,
                username=username,
                description=f'{len(recent)} requests in last minute',
                raw_data={'count': len(recent)}
            ))

    # Check suspicious user agent
    if user_agent:
        ua_lower = user_agent.lower()
        for sus in SUSPICIOUS_USER_AGENTS:
            if sus in ua_lower:
                alerts.append(SecurityAlert(
                    timestamp=now,
                    alert_type='SUSPICIOUS_USER_AGENT',
                    severity='LOW',
                    source_ip=ip,
                    username=username,
                    description=f'Suspicious user agent detected: {user_agent[:50]}',
                    raw_data={'user_agent': user_agent}
                ))
                break

    # Check unusual hours
    if ALERT_THRESHOLD_UNUSUAL_HOURS:
        hour = now.hour
        if hour < 6 or hour > 22:
            if ip not in TRUSTED_IPS:
                alerts.append(SecurityAlert(
                    timestamp=now,
                    alert_type='UNUSUAL_HOURS_ACCESS',
                    severity='LOW',
                    source_ip=ip,
                    username=username,
                    description=f'Access attempt at {hour}:00 UTC',
                    raw_data={'hour': hour}
                ))

    # Store and log alerts
    for alert in alerts:
        _store_alert(alert)

    return alerts[0] if alerts else None


def record_failed_login(ip: str, username: str) -> Optional[SecurityAlert]:
    """Record failed login attempt and check for brute force"""
    now = datetime.utcnow()

    with _lock:
        _failed_logins[ip].append(now)

        # Check threshold
        recent = [t for t in _failed_logins[ip] if t > now - timedelta(minutes=5)]

        if len(recent) >= ALERT_THRESHOLD_FAILED_LOGINS:
            alert = SecurityAlert(
                timestamp=now,
                alert_type='BRUTE_FORCE_ATTEMPT',
                severity='HIGH',
                source_ip=ip,
                username=username,
                description=f'{len(recent)} failed logins in 5 minutes',
                raw_data={'attempts': len(recent), 'usernames_tried': [username]}
            )
            _store_alert(alert)
            return alert

    return None


def record_successful_login(ip: str, username: str):
    """Clear failed login counter on success"""
    with _lock:
        if ip in _failed_logins:
            del _failed_logins[ip]


def check_sql_injection(value: str) -> bool:
    """Basic SQL injection detection"""
    patterns = [
        "' OR ",
        "'; DROP",
        "UNION SELECT",
        "1=1",
        "' AND '",
        "--",
        "/*",
        "xp_cmdshell",
        "WAITFOR DELAY"
    ]
    upper = value.upper()
    return any(p.upper() in upper for p in patterns)


def check_xss(value: str) -> bool:
    """Basic XSS detection"""
    patterns = [
        "<script",
        "javascript:",
        "onerror=",
        "onload=",
        "<iframe",
        "<object",
        "document.cookie"
    ]
    lower = value.lower()
    return any(p.lower() in lower for p in patterns)


def _store_alert(alert: SecurityAlert):
    """Store alert and log it"""
    with _lock:
        _alerts.append({
            'timestamp': alert.timestamp.isoformat(),
            'type': alert.alert_type,
            'severity': alert.severity,
            'ip': alert.source_ip,
            'username': alert.username,
            'description': alert.description
        })

        # Keep only last 1000 alerts in memory
        if len(_alerts) > 1000:
            _alerts.pop(0)

    # Log based on severity
    log_msg = f"IDS ALERT [{alert.severity}] {alert.alert_type}: {alert.description} from {alert.source_ip}"

    if alert.severity == 'CRITICAL':
        logger.critical(log_msg)
    elif alert.severity == 'HIGH':
        logger.error(log_msg)
    elif alert.severity == 'MEDIUM':
        logger.warning(log_msg)
    else:
        logger.info(log_msg)


def get_recent_alerts(minutes: int = 60) -> List[Dict]:
    """Get alerts from last N minutes"""
    cutoff = datetime.utcnow() - timedelta(minutes=minutes)

    with _lock:
        return [
            a for a in _alerts
            if datetime.fromisoformat(a['timestamp']) > cutoff
        ]


def get_threat_level() -> str:
    """Aggregate threat level from last 30 min alerts"""
    alerts = get_recent_alerts(30)

    critical = sum(1 for a in alerts if a['severity'] == 'CRITICAL')
    high = sum(1 for a in alerts if a['severity'] == 'HIGH')
    medium = sum(1 for a in alerts if a['severity'] == 'MEDIUM')

    if critical > 0:
        return 'CRITICAL'
    elif high >= 3:
        return 'HIGH'
    elif high >= 1 or medium >= 5:
        return 'ELEVATED'
    else:
        return 'NORMAL'
