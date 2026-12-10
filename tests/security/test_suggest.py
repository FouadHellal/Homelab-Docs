"""Google suggestions (ADR-052): fixed URL, typed text as a query value, [] on any failure."""

import json

import httpx

from homelab_atlas.security import suggest


def _transport(
    status: int = 200, body: bytes | None = None, seen: list[httpx.Request] | None = None
) -> httpx.MockTransport:
    def handler(req: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(req)
        return httpx.Response(status, content=body if body is not None else b"")

    return httpx.MockTransport(handler)


async def test_returns_the_suggestions_for_the_typed_text() -> None:
    seen: list[httpx.Request] = []
    body = json.dumps(["café paris", ["café paris 11", "café paris rive gauche", 7, ""]]).encode()
    got = await suggest.google("café paris/../x?&q=evil", "fr", _transport(body=body, seen=seen))
    assert got == ["café paris 11", "café paris rive gauche"]  # strings only, no empties
    url = seen[0].url
    assert (url.scheme, url.host, url.path) == (
        "https",
        "suggestqueries.google.com",
        "/complete/search",
    )
    assert url.params["q"] == "café paris/../x?&q=evil"  # stays one query value
    assert url.params["hl"] == "fr"


async def test_any_failure_means_no_suggestions() -> None:
    big = json.dumps(["x", ["y" * 100] * 1000]).encode()
    for status, body in [(500, b"[]"), (302, b""), (200, b"not json"), (200, b"{}"), (200, big)]:
        assert await suggest.google("x", "en", _transport(status, body)) == []

    def boom(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("slow")

    assert await suggest.google("x", "en", httpx.MockTransport(boom)) == []
