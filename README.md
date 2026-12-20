<div align="center">

# Automated SOC Phishing & IOC Triage Pipeline
### Deterministic Email Header Forensics, VirusTotal v3 Enrichment & MITRE ATT&CK Mapping

<p>
  <img src="https://img.shields.io/badge/Python-3.x-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python" />
  <img src="https://img.shields.io/badge/Threat_Intel-VirusTotal_v3_API-394EFF?style=for-the-badge&logo=virustotal&logoColor=white" alt="VirusTotal" />
  <img src="https://img.shields.io/badge/Framework-MITRE_ATT%26CK_(T1566.002)-D32F2F?style=for-the-badge" alt="MITRE ATT&CK" />
  <img src="https://img.shields.io/badge/SOC_Workflow-Tier_1%2F2_Automation-2E7D32?style=for-the-badge" alt="SOC Automation" />
</p>

**[Architecture](#-architecture)** • **[Key Capabilities](#-key-capabilities)** • **[Quick Start](#-quick-start)** • **[Validation Results](#-validation-results)** • **[Evidence Gallery](#-proof-of-work-evidence-gallery)**

</div>

---

## Overview

`soc-phishing-triage` is a lightweight Python CLI tool built to automate **Tier 1 / Tier 2 SOC phishing analysis** on raw `.eml` email artifacts—without relying on paid LLM APIs. It inspects authentication and routing headers for spoofing, extracts and defangs Indicators of Compromise (IOCs), enriches URLs via the **VirusTotal v3 API**, maps detections to **MITRE ATT&CK**, and exports a structured JSON incident report with a recommended response action.

---

## Architecture

```text
  [Raw .eml Artifact]
          │
          ▼
  ┌──────────────────────────┐
  │ 1. Header Forensics      │ ──► From / Return-Path / Reply-To mismatch, SPF & DMARC failures
  └────────────┬─────────────┘
               ▼
  ┌──────────────────────────┐
  │ 2. IOC Extractor         │ ──► Regex extraction & defanging of URLs, domains & IPv4s
  └────────────┬─────────────┘
               ▼
  ┌──────────────────────────┐
  │ 3. VirusTotal v3 API     │ ──► URL reputation lookup (malicious / suspicious engine counts)
  └────────────┬─────────────┘
               ▼
  ┌──────────────────────────┐
  │ 4. Risk & MITRE Engine   │ ──► Weighted score (0–100), TA0001 / T1566.002 mapping, JSON export
  └──────────────────────────┘
```

---

## Key Capabilities

* **Header Spoofing & Authentication Forensics:** Flags domain mismatches between `From`, `Return-Path`, and `Reply-To`, plus `spf=fail`/`softfail` and `dmarc=fail` in `Authentication-Results`.
* **Social Engineering Heuristics:** Detects common urgency cues (`urgent`, `expires`, `suspended`, `verify your account`, `confirm your identity`, `immediately`, etc.).
* **Safe IOC Extraction & Defanging:** Uses Regex and `urllib.parse` to extract unique URLs, domains, and IPv4 addresses, automatically rewriting them (`hxxp://`, `[.]`) so analyst reports cannot be clicked accidentally.
* **VirusTotal v3 Threat Intelligence:** Queries existing URL analysis reports via base64-encoded URL IDs and automatically submits unindexed URLs for scanning (`submitted_for_scan`).
* **Deterministic Risk Scoring & Playbook Mapping:** Assigns a capped `0–100` score across four severity tiers (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), attaches MITRE ATT&CK mappings (`TA0001` / `T1566.002`), and writes structured JSON to `reports/`.

### Weighted Scoring Model

| Signal | Points | MITRE / Forensics Context |
| :--- | :---: | :--- |
| VirusTotal malicious URL hit (`malicious > 0`) | `+40` | External threat intelligence confirmation |
| `Return-Path` ≠ `From` domain mismatch | `+25` | Envelope sender spoofing |
| `Reply-To` ≠ `From` domain mismatch | `+20` | Response hijacking indicator |
| SPF failure (`fail` / `softfail`) | `+20` | Unauthorized sending server |
| DMARC policy failure | `+20` | Domain alignment/authentication failure |
| Raw IPv4 URL host | `+20` | Suspicious hosting infrastructure |
| VirusTotal suspicious URL hit (`suspicious > 0`) | `+20` | Elevated vendor reputation signal |
| Urgency / social engineering cues | `+15` | Psychological pressure tactics |

---

## Quick Start

```bash
git clone [https://github.com/christian-wandji/soc-phishing-triage.git](https://github.com/christian-wandji/soc-phishing-triage.git)
cd soc-phishing-triage

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Export your own free VirusTotal API key (never hardcode or commit keys)
export VT_API_KEY="your_virustotal_api_key"

# Run triage on an .eml file
python3 triage_engine.py samples/phishing_credential_harvest.eml
```

> **Note:** To keep API keys safe, pass `VT_API_KEY` solely through environment variables. If omitted, the pipeline still executes offline header forensics, urgency detection, and IOC extraction/defanging while marking VirusTotal lookups as `"skipped"`.

---

## Validation Results

Tested on **December 20, 2026** against both a synthetic credential-harvesting phishing email and a clean baseline advisory:

| Sample Artifact | Verdict | Risk Score | Rules Triggered | MITRE Mapping |
| :--- | :---: | :---: | :---: | :---: |
| `samples/phishing_credential_harvest.eml` | **CRITICAL** | `100 / 100` | `7` (header mismatches, SPF/DMARC fail, urgency cues, raw IP URL, **11 VT engines**) | `TA0001` / `T1566.002` |
| `samples/benign_security_newsletter.eml` | **LOW** | `0 / 100` | `0` | None |

---

## Proof-of-Work Evidence Gallery

### 1. Live Triage Verdicts (`CRITICAL` vs. `LOW` Baseline)
Side-by-side CLI execution verifying true-positive phishing detection (7 rules triggered, 11 VirusTotal engines flagging `testsafebrowsing[.]appspot[.]com`) and zero false positives on the CISA baseline sample.

![CLI Triage Verdicts](screenshots/01-triage-verdicts.PNG)

---

### 2. Structured JSON Incident Report
Generated report (`reports/phishing_credential_harvest_triage.json`) ready for SIEM ingestion, SOAR ticketing, or Tier 2 analyst handoff—featuring defanged IOCs, MITRE ATT&CK enrichment, and VirusTotal status.

![JSON Triage Report](screenshots/02-json-report.PNG)

---

## Repository Structure

```text
soc-phishing-triage/
├── triage_engine.py                          # Main CLI phishing & IOC triage pipeline
├── requirements.txt                          # Python dependencies (requests)
├── .gitignore                                # Excludes venv/, __pycache__/, .env
├── samples/
│   ├── phishing_credential_harvest.eml       # Synthetic high-risk phishing artifact
│   └── benign_security_newsletter.eml        # Legitimate CISA baseline artifact
├── reports/
│   ├── phishing_credential_harvest_triage.json
│   └── benign_security_newsletter_triage.json
├── screenshots/
│   ├── 01-triage-verdicts.png
│   └── 02-json-report.png
└── README.md
```

## Planned Enhancements
* Batch directory triage (`--dir samples/`) with CSV summary export for high-volume SOC queues.
* Optional attachment hashing (SHA-256) with VirusTotal file-reputation lookup.
* HTML-body link parsing to catch disguised anchor tags (`<a href="evil">legit.com</a>`).
