"""Google search suggestions for the New Tab search box (ADR-052).

The one outbound request that is not a homelab API: a fixed public URL carrying the text the
user typed, so it stays out of the ReadOnlyHttpClient (ADR-008), whose registry only serves
target endpoints. Fixed host, TLS verified against the public CAs, no redirects, no proxy
settings from the environment, a short timeout and a size cap. Any failure means no
suggestions, never an error page: the search box still works without them.
"""

import json
from typing import Final

import httpx

from homelab_atlas import __version__

URL: Final = "https://suggestqueries.google.com/complete/search"
MAX_BYTES: Final = 64 * 1024
MAX_ITEMS: Final = 6


async def google(
    text: str, lang: str, transport: httpx.AsyncBaseTransport | None = None
) -> list[str]:
    """Up to MAX_ITEMS suggestion strings for `text`, or [] on any failure."""
    try:
        async with httpx.AsyncClient(
            timeout=2.0,
            follow_redirects=False,
            trust_env=False,
            transport=transport,
            headers={"User-Agent": f"homelab-atlas/{__version__}"},
        ) as client:
            r = await client.get(
                URL,
                params={"client": "firefox", "q": text, "hl": lang, "ie": "utf-8", "oe": "utf-8"},
            )
        if r.status_code != 200 or len(r.content) > MAX_BYTES:
            return []
        # The reply is a JSON array: the typed text, then the list of suggestions.
        data = json.loads(r.content.decode("utf-8"))
        items = data[1] if isinstance(data, list) and len(data) > 1 else []
        return [s for s in items if isinstance(s, str) and 0 < len(s) <= 200][:MAX_ITEMS]
    except (httpx.HTTPError, ValueError):  # network, TLS, timeout, bad JSON / encoding
        return []
