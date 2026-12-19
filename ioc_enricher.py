#!/usr/bin/env python3
"""Zero-dependency Python IoC Extractor, Threat Intel Enricher & SOAR Playbook CLI."""

import argparse
import ipaddress
import json
import re
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

IPV4_RE = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|ru|cn|xyz|top|tk|info|biz|co|gov|edu)\b", re.IGNORECASE)

BENIGN_DOMAINS = {"microsoft.com", "google.com", "github.com", "schema.org", "w3.org", "localhost"}

FEODO_URL = "https://abuse.ch"

SAMPLE_INTEL = {
    "ips": {
        "185.220.101.42": {"feed": "Abuse.ch Feodo Tracker", "threat": "QakBot C2", "confidence": "HIGH"},
        "45.133.1.99": {"feed": "MS-ISAC Advisory", "threat": "Cobalt Strike Beacon", "confidence": "CRITICAL"},
    },
    "domains": {
        "login-micros0ft-verify.xyz": {"feed": "Abuse.ch URLhaus", "threat": "Credential Phishing Kit", "confidence": "HIGH"},
        "cdn-update-payload.top": {"feed": "Abuse.ch URLhaus", "threat": "Malware Dropper Host", "confidence": "CRITICAL"},
    },
    "sha256": {
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": {
            "feed": "Abuse.ch MalwareBazaar",
            "threat": "Empty/Stager Payload Hash",
            "confidence": "MEDIUM",
        },
        "44d88612fea8a8f36de82e1278abb02f44d88612fea8a8f36de82e1278abb02f": {
            "feed": "US-CERT Alert",
            "threat": "Dropper Binary",
            "confidence": "CRITICAL",
        },
    },
}


def is_public_ipv4(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr.version == 4 and not (addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_multicast)
    except ValueError:
        return False


def extract_iocs(text: str) -> dict[str, list[str]]:
    defanged = text.replace("[.]", ".").replace("hxxp://", "http://").replace("hxxps://", "https://")
    ips = sorted({m for m in IPV4_RE.findall(defanged) if is_public_ipv4(m)})
    hashes = sorted({m.lower() for m in SHA256_RE.findall(defanged)})
    domains = sorted(
        {
            m.lower()
            for m in DOMAIN_RE.findall(defanged)
            if m.lower() not in BENIGN_DOMAINS and not any(m.lower().endswith("." + b) for b in BENIGN_DOMAINS)
        }
    )
    return {"ips": ips, "domains": domains, "sha256": hashes}


def lookup_domain_intel(domain: str) -> dict[str, str] | None:
    if domain in SAMPLE_INTEL["domains"]:
        return SAMPLE_INTEL["domains"][domain]
    for parent, meta in SAMPLE_INTEL["domains"].items():
        if domain.endswith("." + parent):
            return {
                "feed": meta["feed"],
                "threat": f"{meta['threat']} (Subdomain of {parent})",
                "confidence": meta["confidence"],
            }
    return None


def fetch_live_feodo_ips(timeout: int = 5) -> dict[str, dict[str, str]]:
    intel: dict[str, dict[str, str]] = {}
    try:
        req = urllib.request.Request(FEODO_URL, headers={"User-Agent": "ioc-enricher-cli/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            for line in resp.read().decode("utf-8", "ignore").splitlines():
                line = line.strip()
                if line and not line.startswith("#") and is_public_ipv4(line):
                    intel[line] = {"feed": "Abuse.ch Feodo Tracker (Live)", "threat": "Botnet C2 IP", "confidence": "HIGH"}
    except (urllib.error.URLError, TimeoutError, OSError):
        pass
    return intel


def recommend_playbook(ioc_type: str, confidence: str) -> list[str]:
    if confidence not in {"HIGH", "CRITICAL"}:
        return ["Monitor in SIEM watchlist for 7 days", "Correlate against DNS/proxy logs"]
    if ioc_type == "ip":
        return [
            "Block outbound/inbound IP at perimeter firewall & EDR network containment",
            "Query SIEM (KQL/Splunk) for internal hosts communicating with C2 IP over past 30 days",
            "Isolate any beaconing endpoints and capture volatile memory/process tree",
        ]
    if ioc_type == "domain":
        return [
            "Sinkhole/block domain in DNS filter and secure web gateway (SWG)",
            "Purge matching phishing messages across M365/Exchange mailboxes",
            "Revoke active sessions & force MFA reset for any user who clicked the link",
        ]
    return [
        "Ban SHA-256 hash globally across EDR policy",
        "Quarantine matching binaries on affected hosts and check persistence mechanisms",
    ]


def enrich_iocs(extracted: dict[str, list[str]], live_feeds: bool = False) -> dict:
    ip_intel = dict(SAMPLE_INTEL["ips"])
    if live_feeds:
        ip_intel.update(fetch_live_feodo_ips())

    findings = []
    for ip in extracted["ips"]:
        hit = ip_intel.get(ip)
        conf = hit["confidence"] if hit else "INFO"
        findings.append(
            {
                "type": "ip",
                "indicator": ip,
                "matched": bool(hit),
                "feed": hit["feed"] if hit else "Unlisted",
                "threat": hit["threat"] if hit else "No known malicious feed hit",
                "confidence": conf,
                "soar_actions": recommend_playbook("ip", conf),
            }
        )

    for dom in extracted["domains"]:
        hit = lookup_domain_intel(dom)
        conf = hit["confidence"] if hit else "INFO"
        findings.append(
            {
                "type": "domain",
                "indicator": dom,
                "matched": bool(hit),
                "feed": hit["feed"] if hit else "Unlisted",
                "threat": hit["threat"] if hit else "No known malicious feed hit",
                "confidence": conf,
                "soar_actions": recommend_playbook("domain", conf),
            }
        )

    for h in extracted["sha256"]:
        hit = SAMPLE_INTEL["sha256"].get(h)
        conf = hit["confidence"] if hit else "INFO"
        findings.append(
            {
                "type": "sha256",
                "indicator": h,
                "matched": bool(hit),
                "feed": hit["feed"] if hit else "Unlisted",
                "threat": hit["threat"] if hit else "No known malicious feed hit",
                "confidence": conf,
                "soar_actions": recommend_playbook("sha256", conf),
            }
        )

    high_hits = [f for f in findings if f["confidence"] in {"HIGH", "CRITICAL"}]
    severity = "CRITICAL" if any(f["confidence"] == "CRITICAL" for f in findings) else ("HIGH" if high_hits else "LOW")

    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "overall_severity": severity,
        "total_extracted": len(findings),
        "malicious_hits": sum(1 for f in findings if f["matched"]),
        "findings": findings,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Zero-Dependency Python IoC Enricher & SOAR Playbook CLI")
    parser.add_argument("input_file", help="Path to raw log, email header, or alert text file")
    parser.add_argument("--live", action="store_true", help="Fetch live Abuse.ch Feodo Tracker IP blocklist")
    parser.add_argument("--json-out", help="Optional path to write SIEM/SOAR JSON triage report")
    args = parser.parse_args()

    raw_text = Path(args.input_file).read_text(encoding="utf-8", errors="ignore")
    extracted = extract_iocs(raw_text)
    report = enrich_iocs(extracted, live_feeds=args.live)

    print(f"=== SOC INCIDENT TRIAGE REPORT | SEVERITY: {report['overall_severity']} ===")
    print(f"Total Public IoCs Extracted: {report['total_extracted']} | Threat Feed Hits: {report['malicious_hits']}\n")
    for item in report["findings"]:
        status = "MATCH" if item["matched"] else "CLEAN"
        print(f"[{status}] ({item['type'].upper()}) {item['indicator']} -> {item['threat']} [{item['feed']}]")
        if item["matched"]:
            for step in item["soar_actions"]:
                print(f"   -> SOAR Step: {step}")

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"\n[+] JSON triage report written to {args.json_out}")


if __name__ == "__main__":
    main()
