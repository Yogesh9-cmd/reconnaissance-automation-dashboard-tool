# Reconnaissance Automation Dashboard (Recon_Dashboard)

[![Python 3.14](https://img.shields.io/badge/Python-3.14-00f2fe?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Framework-Flask-38ef7d?style=flat-square&logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![Nmap Engine](https://img.shields.io/badge/Engine-Nmap-4facfe?style=flat-square&logo=linux&logoColor=white)](https://nmap.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](LICENSE)

An enterprise-grade, web-based cybersecurity reconnaissance dashboard designed for automated target enumeration, port scanning, service version detection, operating system fingerprinting, DNS record resolution, and multi-format report generation (**PDF**, **HTML**, **JSON**, **XML**).

---

## Key Features

* **Cyber Security Theme**: Dark hacker aesthetic built with CSS glassmorphism, glowing status indicators, smooth animations, and a responsive layout.
* **Target Validation & Auto Resolution**: Accepts domain names, URLs, or IPv4 addresses; resolves domains to target IPs with reverse DNS verification.
* **Automated DNS Enumeration**: Automatically queries and parses `A`, `AAAA`, `MX`, `TXT`, `NS`, and `CNAME` records via `dnspython`.
* **Nmap Port Scanning Engine**:
  * Leverages `python-nmap` with configurable execution presets (*Quick*, *Comprehensive*, *UDP*, *Vulnerability*, and *Stealth*).
  * Auto-detects software product names, service versions, and operating system fingerprints.
  * Captures and highlights Nmap Scripting Engine (NSE) outputs (`http-title`, `ssl-cert`, `banner`, `vuln`).
  * Gracefully falls back to raw TCP socket discovery if Nmap is restricted.
* **Multi-Format Export Engine**: Generates executive PDF reports via `ReportLab`, along with standalone HTML, formatted JSON, and structured XML reports.
* **Scan Run History**: Persists every scan in the `scans/` folder, allowing past scans to be reloaded at any time.

---

## Project Structure

```text
Recon_Dashboard/
│
├── app.py                 # Primary Flask Web Server & API Route Controller
├── scanner.py             # Nmap Execution Engine & Socket Fallback
├── dns_lookup.py          # Asynchronous/Structured DNS Resolver Module
├── report_generator.py    # ReportLab PDF, HTML, JSON, and XML Exporter Engine
├── config.py              # Centralized Application Configuration & Presets
├── utils.py               # Input Validation, Path Sanitization & JSON Helpers
├── requirements.txt       # Python Dependency Specifications
├── README.md              # Project Documentation & Architecture Guide
│
├── templates/
│   └── index.html         # Single Page Application Dashboard Shell
│
├── static/
│   ├── style.css          # Cyber Neon Glassmorphism Stylesheet
│   └── script.js          # Asynchronous Fetch API & DOM Logic
│
├── scans/                 # Automated JSON Storage for Historic Scans
├── exports/               # Generated PDF, HTML, JSON, and XML Reports
└── screenshots/           # Application Screenshots & Portfolio Assets