"""
VulnScanner - Simulates vulnerability scanning for targets.
"""

import re
import random
from typing import Dict, List


class VulnScanner:
    """Simulated vulnerability scanner for educational purposes."""
    
    COMMON_VULNS = {
        "web": [
            {"name": "Missing HTTPS", "severity": "high", "description": "Site not enforcing HTTPS encryption", "fix": "Configure SSL/TLS certificate and redirect HTTP to HTTPS"},
            {"name": "Missing Security Headers", "severity": "medium", "description": "Missing CSP, X-Frame-Options, or HSTS headers", "fix": "Add Content-Security-Policy, X-Frame-Options, and Strict-Transport-Security headers"},
            {"name": "Outdated Server Software", "severity": "high", "description": "Server software version may have known vulnerabilities", "fix": "Update web server to latest stable version"},
            {"name": "Open Directory Listing", "severity": "medium", "description": "Directory listing enabled on web server", "fix": "Disable directory listing in server configuration"},
            {"name": "Cookie Without Secure Flag", "severity": "medium", "description": "Cookies transmitted over insecure connections", "fix": "Set Secure and HttpOnly flags on all cookies"},
            {"name": "Missing Rate Limiting", "severity": "medium", "description": "No rate limiting on API endpoints", "fix": "Implement rate limiting using middleware or API gateway"},
        ],
        "network": [
            {"name": "Open Ports Detected", "severity": "medium", "description": "Unnecessary ports open to the internet", "fix": "Close unnecessary ports and implement firewall rules"},
            {"name": "Weak SSH Configuration", "severity": "high", "description": "SSH allows password authentication or uses weak ciphers", "fix": "Enforce key-based authentication and modern cipher suites"},
            {"name": "DNS Zone Transfer", "severity": "high", "description": "DNS server allows zone transfers to unauthorized hosts", "fix": "Restrict zone transfers to authorized secondary DNS servers"},
        ],
        "infrastructure": [
            {"name": "Default Credentials", "severity": "critical", "description": "Services running with default or weak credentials", "fix": "Change all default passwords and implement strong password policy"},
            {"name": "Unpatched CVEs", "severity": "critical", "description": "System has unpatched critical vulnerabilities", "fix": "Apply vendor security patches immediately"},
            {"name": "Exposed Management Interfaces", "severity": "high", "description": "Admin panels accessible from public internet", "fix": "Restrict management interfaces to internal network or VPN"},
        ]
    }
    
    def scan(self, target: str, scan_type: str = "quick") -> Dict:
        """Simulate a vulnerability scan."""
        # Determine target type
        target_type = self._classify_target(target)
        
        # Select relevant vulnerabilities
        if scan_type == "quick":
            vuln_pool = self.COMMON_VULNS.get(target_type, self.COMMON_VULNS["web"])
            findings = random.sample(vuln_pool, min(3, len(vuln_pool)))
        elif scan_type == "full":
            findings = []
            for category_vulns in self.COMMON_VULNS.values():
                findings.extend(random.sample(category_vulns, min(2, len(category_vulns))))
        else:
            findings = random.sample(self.COMMON_VULNS.get(target_type, []), 2)
        
        # Add scan metadata
        critical = sum(1 for f in findings if f["severity"] == "critical")
        high = sum(1 for f in findings if f["severity"] == "high")
        medium = sum(1 for f in findings if f["severity"] == "medium")
        
        score = 100 - (critical * 25 + high * 15 + medium * 8)
        
        return {
            "target": target,
            "target_type": target_type,
            "scan_type": scan_type,
            "findings": findings,
            "summary": {
                "total_findings": len(findings),
                "critical": critical,
                "high": high,
                "medium": medium,
                "security_score": max(0, score),
                "grade": "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
            },
            "disclaimer": "This is a simulated scan for educational purposes. For real security testing, use professional tools like Nmap, OWASP ZAP, or Nessus."
        }
    
    def _classify_target(self, target: str) -> str:
        if re.match(r'https?://', target) or '.' in target:
            return "web"
        elif re.match(r'\d+\.\d+\.\d+\.\d+', target):
            return "network"
        else:
            return "infrastructure"
