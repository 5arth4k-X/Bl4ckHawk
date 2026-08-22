from app.routers.feed import _parse_csv, _parse_json_or_stix
import json


def test_parse_csv_with_header():
    raw = b"ioc\n8.8.8.8\nevil.example.com\n"
    assert _parse_csv(raw) == ["8.8.8.8", "evil.example.com"]


def test_parse_csv_without_header():
    raw = b"8.8.8.8\n1.1.1.1\n"
    assert _parse_csv(raw) == ["8.8.8.8", "1.1.1.1"]


def test_parse_csv_skips_blank_lines():
    raw = b"8.8.8.8\n\n1.1.1.1\n"
    assert _parse_csv(raw) == ["8.8.8.8", "1.1.1.1"]


def test_parse_json_array():
    raw = json.dumps(["8.8.8.8", "evil.example.com"]).encode()
    assert _parse_json_or_stix(raw) == ["8.8.8.8", "evil.example.com"]


def test_parse_json_wrapped():
    raw = json.dumps({"iocs": ["8.8.8.8", "evil.example.com"]}).encode()
    assert _parse_json_or_stix(raw) == ["8.8.8.8", "evil.example.com"]


def test_parse_stix_bundle():
    bundle = {
        "type": "bundle",
        "objects": [
            {"type": "indicator", "pattern": "[ipv4-addr:value = '9.9.9.9']"},
        ],
    }
    assert _parse_json_or_stix(json.dumps(bundle).encode()) == ["9.9.9.9"]
