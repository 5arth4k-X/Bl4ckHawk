"""
Shared async HTTP helper used by every external threat-intel integration.
Centralizes timeout, retry, and error-handling behavior so an individual
provider being down or rate-limited never crashes the whole enrichment run.
"""
import httpx
from tenacity import retry, stop_after_attempt, wait_exponential, retry_if_exception_type

DEFAULT_TIMEOUT = 10.0


class ProviderError(Exception):
    """Raised (and caught by each provider module) when a request to an
    external source fails. Carries the HTTP status code (when there is
    one) so callers can tell a real failure — bad/missing auth, rate
    limiting, a 5xx from the provider — apart from a clean "not found"
    response, instead of collapsing every failure mode into the same
    silent None that a "no data for this indicator" result would produce.
    """

    def __init__(self, message: str, status_code: int | None = None):
        super().__init__(message)
        self.status_code = status_code


@retry(
    reraise=True,
    stop=stop_after_attempt(3),
    wait=wait_exponential(multiplier=0.5, min=0.5, max=4),
    retry=retry_if_exception_type((httpx.TimeoutException, httpx.ConnectError)),
)
async def get_json(url: str, *, headers: dict | None = None, params: dict | None = None) -> dict:
    async with httpx.AsyncClient(timeout=DEFAULT_TIMEOUT) as client:
        resp = await client.get(url, headers=headers, params=params)
        if resp.status_code == 429:
            raise ProviderError(f"Rate limited by {url}", status_code=429)
        if resp.status_code >= 400:
            raise ProviderError(f"{url} returned HTTP {resp.status_code}", status_code=resp.status_code)
        return resp.json()
