import re
from collections import Counter
import datetime

SUSPICIOUS_PATTERNS = {
    "SQL Injection":     r"(union|select|insert|drop|delete|exec|cast|char\(|0x[0-9a-f]+)",
    "XSS Attempt":       r"(<script|javascript:|onerror=|onload=|alert\()",
    "Path Traversal":    r"(\.\./|\.\.\\|%2e%2e|%252e)",
    "Brute Force":       r"(failed password|authentication failure|invalid user|login failed)",
    "Port Scan":         r"(port scan|nmap|masscan|SYN flood)",
    "Privilege Escalp":  r"(sudo|su -|privilege escalation|root access)",
    "Malware":           r"(malware|ransomware|trojan|backdoor|rootkit)",
    "Data Exfiltration": r"(wget|curl|ftp|scp|base64 -d)",
}

def analyze_log(content):
    lines = content.splitlines()
    findings = []
    pattern_counts = Counter()
    severity_counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}

    severity_map = {
        "SQL Injection":     "HIGH",
        "XSS Attempt":       "HIGH",
        "Brute Force":       "HIGH",
        "Path Traversal":    "MEDIUM",
        "Port Scan":         "MEDIUM",
        "Privilege Escalp":  "HIGH",
        "Malware":           "HIGH",
        "Data Exfiltration": "MEDIUM",
    }

    for i, line in enumerate(lines, 1):
        for pattern_name, regex in SUSPICIOUS_PATTERNS.items():
            if re.search(regex, line, re.IGNORECASE):
                severity = severity_map.get(pattern_name, "LOW")
                findings.append({
                    "line":     i,
                    "type":     pattern_name,
                    "severity": severity,
                    "content":  line.strip()[:120],
                })
                pattern_counts[pattern_name] += 1
                severity_counts[severity] += 1

    return {
        "total_lines":    len(lines),
        "total_alerts":   len(findings),
        "severity_counts": severity_counts,
        "pattern_counts": dict(pattern_counts.most_common(5)),
        "findings":       findings[:50],
        "status":         "success"
    }