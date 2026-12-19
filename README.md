# ioc-enricher

Zero-dependency Python CLI tool for SOC analysts and incident responders to extract Indicators of Compromise (IoCs) from raw logs or phishing headers, enrich them against threat intelligence feeds, and generate actionable SOAR containment playbooks.

## Features

* **Defanged IoC Parsing:** Automatically normalizes defanged indicators (`[.]`, `hxxp://`, `hxxps://`) and extracts public IPv4 addresses, domains, and SHA-256 file hashes while filtering RFC 1918 private IPs.
* **Subdomain Threat Inheritance:** Flags malicious subdomains (e.g., `mail-relay.login-micros0ft-verify.xyz`) when their parent domain matches threat intelligence feeds.
* **Live & Local Threat Feed Enrichment:** Supports offline deterministic intelligence lookup plus optional live Abuse.ch Feodo Tracker C2 blocklist retrieval (`--live`).
* **Automated SOAR Playbooks & SIEM Export:** Generates containment steps (firewall/EDR blocks, DNS sinkholing, M365 mailbox purge, session revocation) and structured JSON triage reports (`--json-out`).

## Quick Start

    python3 ioc_enricher.py samples/phishing_alert.log --live --json-out /tmp/triage_report.json

## Testing & Linting

    pytest -v
    ruff check .
