"""One retry policy for both APIs."""

from __future__ import annotations

import math
import time
from collections.abc import Callable

import httpx

from . import NotmeError

ATTEMPTS = 6
MAX_WAIT = 60.0


class ApiError(NotmeError):
    def __init__(self, service: str, status: int | None, detail: str) -> None:
        super().__init__(f"{service}: {f'HTTP {status}: ' if status else ''}{detail}")
        self.status = status


def _wait(response: httpx.Response | None, attempt: int) -> float:
    if response is not None:
        try:
            seconds = float(response.headers.get("retry-after", ""))
        except ValueError:
            seconds = -1.0
        if math.isfinite(seconds) and seconds >= 0:
            return min(seconds, MAX_WAIT)
    return min(2.0**attempt, MAX_WAIT)


def send(
    service: str,
    call: Callable[[], httpx.Response],
    *,
    retry: Callable[[httpx.Response], bool] = lambda _: False,
    sleep: Callable[[float], None] = time.sleep,
) -> httpx.Response:
    """Retry transport failures, 408, 429, 5xx and whatever `retry` adds. Returns the rest."""
    for attempt in range(ATTEMPTS):
        response = None
        try:
            response = call()
        except httpx.TransportError as exc:
            problem = ApiError(service, None, type(exc).__name__)
        else:
            busy = response.status_code in (408, 429) or response.status_code >= 500
            if not busy and not retry(response):
                return response
            problem = ApiError(service, response.status_code, "still failing after retries")
        if attempt + 1 < ATTEMPTS:
            sleep(_wait(response, attempt))
    raise problem
