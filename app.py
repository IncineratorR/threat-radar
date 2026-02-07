"""
ThreatRadar - Cybersecurity Threat Intelligence Dashboard
Simulates CVE aggregation, vulnerability scanning, and threat visualization.
"""

from flask import Flask, render_template, request, jsonify
from utils.threat_engine import ThreatEngine
from utils.vuln_scanner import VulnScanner

app = Flask(__name__)
engine = ThreatEngine()
scanner = VulnScanner()


@app.route("/")
def index():
    dashboard = engine.get_dashboard()
    return render_template("index.html", dashboard=dashboard)


@app.route("/api/scan", methods=["POST"])
def scan_target():
    data = request.get_json()
    target = data.get("target", "")
    scan_type = data.get("scan_type", "quick")
    if not target.strip():
        return jsonify({"error": "No target provided"}), 400
    result = scanner.scan(target, scan_type)
    return jsonify(result)


@app.route("/api/threats")
def get_threats():
    category = request.args.get("category", "all")
    severity = request.args.get("severity", "all")
    return jsonify(engine.get_threats(category, severity))


@app.route("/api/cve/<cve_id>")
def get_cve(cve_id):
    return jsonify(engine.get_cve_details(cve_id))


@app.route("/api/risk-assessment", methods=["POST"])
def risk_assessment():
    data = request.get_json()
    tech_stack = data.get("tech_stack", [])
    return jsonify(engine.assess_risk(tech_stack))


if __name__ == "__main__":
    app.run(debug=True, port=5006)
