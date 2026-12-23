"""FastAPI webhook verification endpoint protected by pinhttpx."""

from __future__ import annotations

import httpx
from fastapi import FastAPI, HTTPException

from pinhttpx import SafeAsyncClient, SSRFError

app = FastAPI()


def create_client() -> SafeAsyncClient:
    """Create the SSRF-safe async client used for webhook deliveries."""
    return SafeAsyncClient()


@app.post("/webhooks/test")
async def test_webhook(url: str) -> dict[str, int]:
    """Deliver a ping payload to ``url``, mapping SSRF/invalid URLs to 400 and failures to 502."""
    async with create_client() as client:
        try:
            response = await client.post(url, json={"ping": True})
        except (SSRFError, httpx.InvalidURL, ValueError):
            raise HTTPException(status_code=400, detail="URL not allowed") from None
        except httpx.RequestError:
            raise HTTPException(status_code=502, detail="Upstream request failed") from None
    return {"status": response.status_code}
