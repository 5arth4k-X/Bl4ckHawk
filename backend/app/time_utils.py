"""
Single source of truth for "now, in UTC" across the app.

`datetime.utcnow()` is deprecated (Python 3.12+) in favor of timezone-aware
`datetime.now(timezone.utc)`. All of our DB columns are naive `DateTime`
(no `timezone=True`), so switching to aware datetimes everywhere would
break comparisons like `IOC.timestamp >= since` with a
"can't compare offset-naive and offset-aware datetimes" error. This helper
gets the non-deprecated behavior while staying naive, so it's a drop-in
replacement for every `datetime.utcnow()` call in the codebase.
"""
from datetime import datetime, timezone


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)
