from ioc_enricher import enrich_iocs, extract_iocs


def test_defanged_extraction_ignores_private_ips():
    sample = "Alert: C2 at 185.220.101[.]42 and hxxps://login-micros0ft-verify[.]xyz from 192.168.1.50"
    iocs = extract_iocs(sample)
    assert iocs["ips"] == ["185.220.101.42"]
    assert iocs["domains"] == ["login-micros0ft-verify.xyz"]


def test_subdomain_inherits_parent_threat_intel():
    extracted = {"ips": [], "domains": ["mail-relay.login-micros0ft-verify.xyz"], "sha256": []}
    report = enrich_iocs(extracted, live_feeds=False)
    assert report["overall_severity"] == "HIGH"
    assert report["malicious_hits"] == 1
    assert "Subdomain of login-micros0ft-verify.xyz" in report["findings"][0]["threat"]


def test_enrichment_and_soar_playbook():
    extracted = {
        "ips": ["185.220.101.42"],
        "domains": ["login-micros0ft-verify.xyz"],
        "sha256": ["44d88612fea8a8f36de82e1278abb02f44d88612fea8a8f36de82e1278abb02f"],
    }
    report = enrich_iocs(extracted, live_feeds=False)
    assert report["overall_severity"] == "CRITICAL"
    assert report["malicious_hits"] == 3
    assert len(report["findings"][0]["soar_actions"]) >= 2
