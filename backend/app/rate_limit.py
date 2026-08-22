"""
Rate limiting configuration (Module: Security — API Rate Limiting).

A single shared Limiter instance, keyed by client IP, applied globally in
main.py and overridden per-route where the default is too loose (expensive
enrichment calls that fan out to 6 external APIs) or too strict (cheap
read-only dashboard polling).
"""
from slowapi import Limiter
from slowapi.util import get_remote_address

limiter = Limiter(key_func=get_remote_address, default_limits=["120/minute"])
