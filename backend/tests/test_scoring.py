from app.services.scoring import calculate_threat_score


def test_no_sources_gives_zero_score():
    result = calculate_threat_score({})
    assert result["threat_score"] == 0.0
    assert result["severity"] == "low"
    assert result["sources_used"] == []


def test_high_virustotal_detection_scores_high():
    sources = {
        "virustotal": {"malicious_votes": 40, "suspicious_votes": 5, "total_engines": 50, "detection_ratio_pct": 90.0},
    }
    result = calculate_threat_score(sources)
    # Only one source present -> renormalized to 100% weight -> ~90
    assert result["threat_score"] == 90.0
    assert result["severity"] == "critical"


def test_missing_sources_dont_deflate_score():
    """A missing API key for one source should not silently drag down the
    score for the sources that DID return data."""
    only_abuseipdb = calculate_threat_score({"abuseipdb": {"abuse_confidence_score": 100, "total_reports": 50}})
    assert only_abuseipdb["threat_score"] == 100.0


def test_malwarebazaar_found_contributes_full_weight():
    sources = {"malwarebazaar": {"found": True, "signature": "AgentTesla"}}
    result = calculate_threat_score(sources)
    assert result["threat_score"] == 100.0


def test_otx_pulses_boost_score_but_capped():
    sources = {
        "virustotal": {"malicious_votes": 0, "suspicious_votes": 0, "total_engines": 50, "detection_ratio_pct": 0.0},
        "alienvault_otx": {"pulse_count": 50},  # way more than the cap
    }
    result = calculate_threat_score(sources)
    # base score 0 + boost capped at 10
    assert result["threat_score"] == 10.0


def test_severity_bands():
    assert calculate_threat_score({"virustotal": {"malicious_votes": 0, "suspicious_votes": 0, "total_engines": 10, "detection_ratio_pct": 10.0}})["severity"] == "low"
    assert calculate_threat_score({"virustotal": {"malicious_votes": 0, "suspicious_votes": 0, "total_engines": 10, "detection_ratio_pct": 30.0}})["severity"] == "medium"
    assert calculate_threat_score({"virustotal": {"malicious_votes": 0, "suspicious_votes": 0, "total_engines": 10, "detection_ratio_pct": 60.0}})["severity"] == "high"
    assert calculate_threat_score({"virustotal": {"malicious_votes": 0, "suspicious_votes": 0, "total_engines": 10, "detection_ratio_pct": 95.0}})["severity"] == "critical"
