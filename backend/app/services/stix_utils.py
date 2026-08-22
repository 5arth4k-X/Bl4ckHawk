"""Shared STIX 2.x indicator-pattern parsing, used by both the local STIX
bundle importer (feed.py) and the TAXII client (taxii_client.py)."""
import re

# Matches simple equality patterns like:
#   [ipv4-addr:value = '1.2.3.4']
#   [domain-name:value = 'evil.example.com']
#   [file:hashes.'SHA-256' = 'abcd...']
# Good enough for the common single-comparison indicator patterns most
# threat-intel feeds actually publish; complex boolean/AND patterns are
# skipped rather than mis-parsed.
PATTERN_RE = re.compile(r"=\s*'([^']+)'")


def extract_values_from_indicator(stix_object: dict) -> list[str]:
    """Extracts the literal IOC value(s) out of a STIX 'indicator' object's
    `pattern` field."""
    pattern = stix_object.get("pattern", "")
    return PATTERN_RE.findall(pattern)


def extract_values_from_bundle(objects: list[dict]) -> list[str]:
    values = []
    for obj in objects:
        if obj.get("type") == "indicator":
            values.extend(extract_values_from_indicator(obj))
    return values
