from app.services.stix_utils import extract_values_from_indicator, extract_values_from_bundle


def test_extract_simple_ipv4_pattern():
    obj = {"type": "indicator", "pattern": "[ipv4-addr:value = '1.2.3.4']"}
    assert extract_values_from_indicator(obj) == ["1.2.3.4"]


def test_extract_domain_pattern():
    obj = {"type": "indicator", "pattern": "[domain-name:value = 'evil.example.com']"}
    assert extract_values_from_indicator(obj) == ["evil.example.com"]


def test_extract_hash_pattern():
    obj = {"type": "indicator", "pattern": "[file:hashes.'SHA-256' = 'abcd1234']"}
    assert extract_values_from_indicator(obj) == ["abcd1234"]


def test_extract_from_full_bundle_skips_non_indicators():
    objects = [
        {"type": "identity", "name": "Some Org"},
        {"type": "indicator", "pattern": "[ipv4-addr:value = '5.6.7.8']"},
        {"type": "malware", "name": "SomeMalware"},
        {"type": "indicator", "pattern": "[domain-name:value = 'bad.example.org']"},
    ]
    values = extract_values_from_bundle(objects)
    assert values == ["5.6.7.8", "bad.example.org"]


def test_no_pattern_returns_empty():
    assert extract_values_from_indicator({"type": "indicator"}) == []
