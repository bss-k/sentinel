"""Bounded, retrying JSON requests to external services."""

import json
import time

import httpx

MAX_ATTEMPTS = 3
DEFAULT_MAX_BYTES = 20 * 1024 * 1024


class ExternalServiceError(RuntimeError):
    """An external service could not be reached or returned an unusable response."""


def fetch_json(
    client: httpx.Client,
    method: str,
    url: str,
    *,
    error: type[ExternalServiceError] = ExternalServiceError,
    retry_delay: float = 0.5,
    max_bytes: int = DEFAULT_MAX_BYTES,
    **kwargs,
) -> object:
    """Send a request and decode its JSON body.

    Retries network errors, 429 and 5xx responses. Any other non-200 status, a body over
    max_bytes, or invalid JSON raises `error` immediately.
    """
    label = f"{method} {httpx.URL(url).path}"
    last_error = "unknown error"
    for attempt in range(MAX_ATTEMPTS):
        if attempt:
            time.sleep(retry_delay * 2**attempt)
        try:
            with client.stream(method, url, **kwargs) as response:
                if response.status_code == 429 or response.status_code >= 500:
                    last_error = f"HTTP {response.status_code}"
                    continue
                if response.status_code != 200:
                    raise error(f"{label} failed: HTTP {response.status_code}")
                body = bytearray()
                for chunk in response.iter_bytes():
                    body += chunk
                    if len(body) > max_bytes:
                        raise error(f"{label} response exceeds {max_bytes} bytes")
        except httpx.HTTPError as exc:
            last_error = f"{type(exc).__name__}: {exc}"
            continue
        try:
            return json.loads(body)
        except (ValueError, RecursionError) as exc:
            raise error(f"{label} returned invalid JSON") from exc
    raise error(f"{label} failed after {MAX_ATTEMPTS} attempts: {last_error}")
