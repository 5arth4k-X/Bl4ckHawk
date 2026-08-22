import pytest

from app.services.validators import classify_ioc, is_cve_id, InvalidIOCError


@pytest.mark.parametrize("value,expected_type", [
    ("8.8.8.8", "ipv4"),
    ("2001:4860:4860::8888", "ipv6"),
    ("example.com", "domain"),
    ("sub.example.co.uk", "domain"),
    ("https://evil.example.com/path", "url"),
    ("http://evil.example.com", "url"),
    ("analyst@example.com", "email"),
    ("d41d8cd98f00b204e9800998ecf8427e", "md5"),
    ("da39a3ee5e6b4b0d3255bfef95601890afd80709", "sha1"),
    ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "sha256"),
])
def test_classify_valid_iocs(value, expected_type):
    ioc_type, normalized = classify_ioc(value)
    assert ioc_type == expected_type


@pytest.mark.parametrize("value", [
    "",
    "   ",
    "not a real ioc at all!!",
    "999.999.999.999",  # invalid octets
    "just-a-word",
])
def test_classify_invalid_iocs_raise(value):
    with pytest.raises(InvalidIOCError):
        classify_ioc(value)


def test_classify_normalizes_case():
    _, normalized = classify_ioc("EXAMPLE.COM")
    assert normalized == "example.com"

    _, normalized_hash = classify_ioc("D41D8CD98F00B204E9800998ECF8427E")
    assert normalized_hash == "d41d8cd98f00b204e9800998ecf8427e"


@pytest.mark.parametrize("value,expected", [
    ("CVE-2026-12345", True),
    ("cve-2021-44228", True),
    ("CVE-26-123", False),
    ("not-a-cve", False),
])
def test_is_cve_id(value, expected):
    assert is_cve_id(value) is expected
