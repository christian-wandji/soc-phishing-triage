#!/usr/bin/env python3
"""
Automated SOC Phishing & IOC Triage Pipeline
Performs email header forensics, Regex IOC extraction/defanging,
VirusTotal v3 threat intelligence enrichment, and MITRE ATT&CK mapping.
"""

import argparse
import base64
import email
import json
import os
import re
from datetime import datetime, timezone
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import urlparse

import requests

VT_API_KEY = os.environ.get("VT_API_KEY", "").strip()

URGENCY_KEYWORDS = [
    "urgent",
    "expires",
    "suspended",
    "verify your account",
    "confirm your identity",
    "immediately",
    "locked out",
    "unusual sign-in",
]


def defang_ioc(value: str) -> str:
    """Defangs URLs, domains, and IPs so SOC reports cannot be accidentally clicked."""
    return (
        value.replace("https://", "hxxps://")
        .replace("http://", "hxxp://")
        .replace(".", "[.]")
    )


def get_domain(address_header: str) -> str:
    """Extracts lowercase domain from an email address header."""
    _, addr = parseaddr(address_header or "")
    if "@" in addr:
        return addr.split("@", 1)[1].lower().strip(">")
    return ""


def extract_body(msg: email.message.Message) -> str:
    """Extracts plain-text body content from single or multipart emails."""
    body_parts = []
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain" and not part.get_filename():
                payload = part.get_payload(decode=True)
                if payload:
                    body_parts.append(payload.decode(errors="replace"))
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            body_parts.append(payload.decode(errors="replace"))
    return "\n".join(body_parts)


def extract_iocs(text: str) -> dict:
    """Extracts unique URLs, domains, and public IPv4 addresses via Regex."""
    urls = sorted(set(re.findall(r'https?://[^\s<>"\'\)]+', text)))
    ipv4s = sorted(set(re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', text)))

    domains = set()
    for url in urls:
        host = urlparse(url).hostname
        if host and not re.match(r'^(?:\d{1,3}\.){3}\d{1,3}$', host):
            domains.add(host.lower())

    return {
        "urls": urls,
        "domains": sorted(domains),
        "ipv4_addresses": ipv4s,
    }


def query_virustotal_url(url: str) -> dict:
    """Queries VirusTotal v3 API for URL reputation statistics."""
    if not VT_API_KEY:
        return {"status": "skipped", "reason": "VT_API_KEY not set"}

    url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    headers = {"x-apikey": VT_API_KEY}
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"

    try:
        resp = requests.get(endpoint, headers=headers, timeout=10)
        if resp.status_code == 404:
            # Submit URL if not yet indexed in VirusTotal
            requests.post(
                "https://www.virustotal.com/api/v3/urls",
                headers=headers,
                data={"url": url},
                timeout=10,
            )
            return {"status": "submitted_for_scan", "malicious": 0, "suspicious": 0}

        if resp.status_code == 200:
            stats = (
                resp.json()
                .get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )
            return {
                "status": "analyzed",
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
            }

        return {"status": f"http_{resp.status_code}", "malicious": 0, "suspicious": 0}
    except requests.RequestException as exc:
        return {"status": "error", "reason": str(exc), "malicious": 0, "suspicious": 0}


def analyze_email(eml_path: Path) -> dict:
    """Runs full header, IOC, threat-intel, and risk-scoring triage on an .eml file."""
    with eml_path.open("r", encoding="utf-8", errors="replace") as handle:
        msg = email.message_from_file(handle)

    subject = msg.get("Subject", "(No Subject)")
    from_hdr = msg.get("From", "")
    reply_to = msg.get("Reply-To", "")
    return_path = msg.get("Return-Path", "")
    auth_results = msg.get("Authentication-Results", "").lower()

    from_domain = get_domain(from_hdr)
    reply_domain = get_domain(reply_to)
    return_domain = get_domain(return_path)

    body = extract_body(msg)
    iocs = extract_iocs(body)

    risk_score = 0
    indicators = []
    mitre_techniques = []

    # 1. Header Spoofing & Authentication Forensics
    if return_domain and from_domain and return_domain != from_domain:
        risk_score += 25
        indicators.append(
            f"Return-Path domain mismatch ({return_domain} != {from_domain})"
        )

    if reply_domain and from_domain and reply_domain != from_domain:
        risk_score += 20
        indicators.append(
            f"Reply-To domain mismatch ({reply_domain} != {from_domain})"
        )

    if "spf=fail" in auth_results or "spf=softfail" in auth_results:
        risk_score += 20
        indicators.append("SPF authentication failed")

    if "dmarc=fail" in auth_results:
        risk_score += 20
        indicators.append("DMARC policy check failed")

    # 2. Social Engineering / Urgency Heuristics
    combined_text = f"{subject}\n{body}".lower()
    matched_keywords = [kw for kw in URGENCY_KEYWORDS if kw in combined_text]
    if matched_keywords:
        risk_score += 15
        indicators.append(
            f"Social engineering urgency cues detected: {', '.join(matched_keywords)}"
        )

    # 3. Threat Intelligence Enrichment (VirusTotal v3)
    vt_enrichment = []
    for url in iocs["urls"]:
        vt_data = query_virustotal_url(url)
        vt_enrichment.append({"url_defanged": defang_ioc(url), **vt_data})
        if vt_data.get("malicious", 0) > 0:
            risk_score += 40
            indicators.append(
                f"VirusTotal flagged malicious URL ({vt_data['malicious']} engines): {defang_ioc(url)}"
            )
        elif vt_data.get("suspicious", 0) > 0:
            risk_score += 20
            indicators.append(
                f"VirusTotal flagged suspicious URL ({vt_data['suspicious']} engines): {defang_ioc(url)}"
            )

        # Flag raw IP-hosted URLs (common phishing infrastructure pattern)
        host = urlparse(url).hostname or ""
        if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", host):
            risk_score += 20
            indicators.append(f"URL uses raw IP address instead of domain: {defang_ioc(url)}")

    risk_score = min(risk_score, 100)

    if risk_score >= 75:
        severity = "CRITICAL"
        action = "Quarantine email immediately, block sender/IOCs at SEG & firewall, reset targeted user session."
    elif risk_score >= 50:
        severity = "HIGH"
        action = "Quarantine email, block IOCs, and notify Tier 2 SOC analyst for user impact check."
    elif risk_score >= 25:
        severity = "MEDIUM"
        action = "Hold for manual analyst review and warn recipient."
    else:
        severity = "LOW"
        action = "No malicious indicators detected; release or close alert as benign."

    if risk_score >= 25:
        mitre_techniques.append(
            {
                "tactic": "Initial Access (TA0001)",
                "technique": "Phishing: Spearphishing Link (T1566.002)"
                if iocs["urls"]
                else "Phishing (T1566)",
            }
        )

    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "artifact": str(eml_path),
        "verdict": {
            "severity": severity,
            "risk_score": risk_score,
            "recommended_action": action,
        },
        "headers": {
            "subject": subject,
            "from": from_hdr,
            "reply_to": reply_to or None,
            "return_path": return_path or None,
            "authentication_results": msg.get("Authentication-Results") or None,
        },
        "detections": indicators,
        "mitre_attack": mitre_techniques,
        "iocs_defanged": {
            "urls": [defang_ioc(u) for u in iocs["urls"]],
            "domains": [defang_ioc(d) for d in iocs["domains"]],
            "ipv4_addresses": [defang_ioc(ip) for ip in iocs["ipv4_addresses"]],
        },
        "virustotal_enrichment": vt_enrichment,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Automated SOC Phishing & IOC Triage Pipeline"
    )
    parser.add_argument("eml_file", help="Path to the .eml email file to analyze")
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Optional output path for JSON triage report",
    )
    args = parser.parse_args()

    eml_path = Path(args.eml_file)
    if not eml_path.is_file():
        raise SystemExit(f"[!] File not found: {eml_path}")

    print(f"[*] Analyzing email artifact: {eml_path}")
    report = analyze_email(eml_path)

    output_path = (
        Path(args.output)
        if args.output
        else Path("reports") / f"{eml_path.stem}_triage.json"
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("\n" + "=" * 62)
    print(f"  SOC PHISHING TRIAGE VERDICT : {report['verdict']['severity']} (Score: {report['verdict']['risk_score']}/100)")
    print("=" * 62)
    print(f"  Subject     : {report['headers']['subject']}")
    print(f"  From        : {report['headers']['from']}")
    print(f"  Return-Path : {report['headers']['return_path']}")
    print(f"  Detections  : {len(report['detections'])} rule(s) triggered")
    for item in report["detections"]:
        print(f"    - {item}")
    print(f"  Action      : {report['verdict']['recommended_action']}")
    print(f"  JSON Report : {output_path}")
    print("=" * 62 + "\n")


if __name__ == "__main__":
    main()
