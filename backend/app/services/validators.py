"""
Module 1 — IOC Analyzer.
Detects and validates the type of a submitted indicator before any
enrichment happens, so downstream services know exactly what they're
looking at (and reject garbage input early).
"""
import ipaddress
import re

HASH_PATTERNS = {
    "md5": re.compile(r"^[a-fA-F0-9]{32}$"),
    "sha1": re.compile(r"^[a-fA-F0-9]{40}$"),
    "sha256": re.compile(r"^[a-fA-F0-9]{64}$"),
}

DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
URL_PATTERN = re.compile(r"^https?://", re.IGNORECASE)
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)


class InvalidIOCError(ValueError):
    pass


def classify_ioc(raw_value: str) -> tuple[str, str]:
    """Returns (ioc_type, normalized_value). Raises InvalidIOCError if the
    input doesn't match any supported IOC type."""
    value = raw_value.strip()

    if not value:
        raise InvalidIOCError("Empty IOC value")

    # IP address (v4 or v6)
    try:
        ip_obj = ipaddress.ip_address(value)
        return ("ipv6" if ip_obj.version == 6 else "ipv4"), value
    except ValueError:
        pass

    if URL_PATTERN.match(value):
        return "url", value

    if EMAIL_PATTERN.match(value):
        return "email", value.lower()

    for hash_type, pattern in HASH_PATTERNS.items():
        if pattern.match(value):
            return hash_type, value.lower()

    if DOMAIN_PATTERN.match(value):
        return "domain", value.lower()

    raise InvalidIOCError(
        f"'{raw_value}' does not match any supported IOC type "
        "(ipv4, ipv6, domain, url, email, md5, sha1, sha256)"
    )


def is_cve_id(value: str) -> bool:
    return bool(CVE_PATTERN.match(value.strip()))
