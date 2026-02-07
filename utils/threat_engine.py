"""
ThreatEngine - Simulates cybersecurity threat intelligence with CVE database,
threat categorization, and risk scoring.
"""

import random
from datetime import datetime, timedelta
from typing import Dict, List, Any


class ThreatEngine:
    """Simulated threat intelligence engine."""
    
    CVE_DATABASE = [
        {"id":"CVE-2024-21887","title":"Ivanti Connect Secure Command Injection","severity":"critical","cvss":9.1,"category":"network","affected":["Ivanti Connect Secure","Ivanti Policy Secure"],"description":"Command injection vulnerability allowing unauthenticated remote code execution.","published":"2024-01-12","exploited_in_wild":True},
        {"id":"CVE-2024-3094","title":"XZ Utils Backdoor","severity":"critical","cvss":10.0,"category":"supply_chain","affected":["xz-utils 5.6.0","xz-utils 5.6.1"],"description":"Malicious code inserted into XZ Utils compression library via compromised maintainer account.","published":"2024-03-29","exploited_in_wild":True},
        {"id":"CVE-2024-27198","title":"JetBrains TeamCity Auth Bypass","severity":"critical","cvss":9.8,"category":"web_app","affected":["JetBrains TeamCity < 2023.11.4"],"description":"Authentication bypass allowing unauthenticated admin access.","published":"2024-03-04","exploited_in_wild":True},
        {"id":"CVE-2024-1709","title":"ConnectWise ScreenConnect Auth Bypass","severity":"critical","cvss":10.0,"category":"remote_access","affected":["ConnectWise ScreenConnect < 23.9.8"],"description":"Authentication bypass via path traversal.","published":"2024-02-19","exploited_in_wild":True},
        {"id":"CVE-2024-0204","title":"GoAnywhere MFT Auth Bypass","severity":"critical","cvss":9.8,"category":"file_transfer","affected":["GoAnywhere MFT < 7.4.1"],"description":"Pre-authentication access to admin console.","published":"2024-01-22","exploited_in_wild":True},
        {"id":"CVE-2023-44487","title":"HTTP/2 Rapid Reset DDoS","severity":"high","cvss":7.5,"category":"protocol","affected":["HTTP/2 implementations"],"description":"Novel DDoS vector exploiting HTTP/2 stream cancellation.","published":"2023-10-10","exploited_in_wild":True},
        {"id":"CVE-2023-4966","title":"Citrix Bleed","severity":"critical","cvss":9.4,"category":"network","affected":["Citrix NetScaler ADC","NetScaler Gateway"],"description":"Buffer overflow leaking session tokens.","published":"2023-10-10","exploited_in_wild":True},
        {"id":"CVE-2024-23897","title":"Jenkins CLI Arbitrary File Read","severity":"high","cvss":8.8,"category":"ci_cd","affected":["Jenkins < 2.442","LTS < 2.426.3"],"description":"Arbitrary file read through CLI argument parsing.","published":"2024-01-24","exploited_in_wild":True},
        {"id":"CVE-2024-21762","title":"Fortinet FortiOS RCE","severity":"critical","cvss":9.6,"category":"network","affected":["FortiOS 7.4.x","FortiOS 7.2.x"],"description":"Out-of-bounds write vulnerability enabling remote code execution.","published":"2024-02-08","exploited_in_wild":True},
        {"id":"CVE-2024-28986","title":"SolarWinds Web Help Desk RCE","severity":"critical","cvss":9.8,"category":"web_app","affected":["SolarWinds Web Help Desk"],"description":"Java deserialization vulnerability allowing remote code execution.","published":"2024-08-13","exploited_in_wild":True},
    ]
    
    THREAT_CATEGORIES = {
        "ransomware": {"name": "Ransomware", "icon": "fa-lock", "color": "#ef4444", "trend": "increasing"},
        "supply_chain": {"name": "Supply Chain", "icon": "fa-link", "color": "#f97316", "trend": "increasing"},
        "zero_day": {"name": "Zero-Day Exploits", "icon": "fa-bug", "color": "#8b5cf6", "trend": "stable"},
        "phishing": {"name": "Phishing/Social Engineering", "icon": "fa-fish", "color": "#f59e0b", "trend": "increasing"},
        "apt": {"name": "APT Groups", "icon": "fa-user-secret", "color": "#ec4899", "trend": "increasing"},
        "ddos": {"name": "DDoS Attacks", "icon": "fa-server", "color": "#06b6d4", "trend": "stable"},
        "data_breach": {"name": "Data Breaches", "icon": "fa-database", "color": "#10b981", "trend": "decreasing"},
    }
    
    def get_dashboard(self) -> Dict:
        return {
            "total_cves": len(self.CVE_DATABASE),
            "critical_count": sum(1 for c in self.CVE_DATABASE if c["severity"] == "critical"),
            "exploited_count": sum(1 for c in self.CVE_DATABASE if c.get("exploited_in_wild")),
            "categories": self.THREAT_CATEGORIES,
            "recent_cves": self.CVE_DATABASE[:5],
            "threat_level": "HIGH",
            "threat_color": "#f97316"
        }
    
    def get_threats(self, category: str = "all", severity: str = "all") -> Dict:
        cves = self.CVE_DATABASE
        if category != "all":
            cves = [c for c in cves if c["category"] == category]
        if severity != "all":
            cves = [c for c in cves if c["severity"] == severity]
        return {"threats": cves, "total": len(cves)}
    
    def get_cve_details(self, cve_id: str) -> Dict:
        for cve in self.CVE_DATABASE:
            if cve["id"] == cve_id:
                return {**cve, "remediation": f"Update affected software. Apply vendor patches for {cve['id']}.",
                        "references": [f"https://nvd.nist.gov/vuln/detail/{cve['id']}"]}
        return {"error": "CVE not found"}
    
    def assess_risk(self, tech_stack: List[str]) -> Dict:
        vulnerabilities = []
        for tech in tech_stack:
            for cve in self.CVE_DATABASE:
                for affected in cve["affected"]:
                    if tech.lower() in affected.lower():
                        vulnerabilities.append({**cve, "matched_tech": tech})
        
        risk_score = min(sum(v["cvss"] * 10 for v in vulnerabilities), 100) if vulnerabilities else 5
        return {
            "tech_stack": tech_stack,
            "vulnerabilities_found": len(vulnerabilities),
            "vulnerabilities": vulnerabilities,
            "risk_score": round(risk_score, 1),
            "risk_level": "CRITICAL" if risk_score > 75 else "HIGH" if risk_score > 50 else "MEDIUM" if risk_score > 25 else "LOW",
            "recommendations": self._get_recommendations(vulnerabilities)
        }
    
    def _get_recommendations(self, vulns: List) -> List[str]:
        recs = ["Keep all software up to date with latest security patches"]
        if any(v["category"] == "network" for v in vulns):
            recs.append("Review network security appliance configurations and apply patches immediately")
        if any(v["category"] == "supply_chain" for v in vulns):
            recs.append("Audit software supply chain dependencies and verify package integrity")
        if any(v["category"] == "web_app" for v in vulns):
            recs.append("Implement WAF rules and conduct penetration testing on web applications")
        if any(v.get("exploited_in_wild") for v in vulns):
            recs.append("⚠️ URGENT: Some vulnerabilities are actively exploited in the wild")
        return recs
