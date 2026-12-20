"""Test-stack entry point for local OIDC and refresh-response fault injection."""

import hashlib
import json
from urllib.parse import parse_qs

from starlette.datastructures import Headers
from starlette.types import Message, Receive, Scope, Send

import oidc
from route import app as token_guard_app, redis


def local_provider_metadata() -> dict[str, object]:
    issuer = "http://oidc-provider:3000"
    metadata = oidc.fetch_json(f"{issuer}/.well-known/openid-configuration")
    expected = {
        "issuer": issuer,
        "token_endpoint": f"{issuer}/token",
        "jwks_uri": f"{issuer}/jwks",
    }
    if any(metadata.get(name) != value for name, value in expected.items()):
        raise ValueError("Unexpected test provider metadata")
    return metadata


# Keep the normal callback, OAuth exchange, and token verifier. The
# production entry point continues to enforce Google's discovery hosts.
oidc.google_metadata = local_provider_metadata


async def app(scope: Scope, receive: Receive, send: Send) -> None:
    if scope["type"] != "http" or scope["method"] != "POST" or scope["path"] != "/token":
        await token_guard_app(scope, receive, send)
        return

    headers = Headers(scope=scope)
    retry_id, proof = headers.get("idempotency-key"), headers.get("dpop")
    if not retry_id or not proof:
        await token_guard_app(scope, receive, send)
        return

    body = bytearray()
    drop_body = False

    async def track_request() -> Message:
        message = await receive()
        if message["type"] == "http.request":
            body.extend(message.get("body", b""))
        return message

    async def send_or_drop(message: Message) -> None:
        nonlocal drop_body
        if message["type"] == "http.response.start":
            status = message["status"]
            if status != 200 and not (status == 400 and "dpop-nonce" in Headers(raw=message["headers"])):
                await send(message)
                return
            form = parse_qs(body.decode("utf-8"))
            if form.get("grant_type") == ["refresh_token"]:
                token_hash = hashlib.sha256(form["refresh_token"][0].encode()).hexdigest()
                attempt = await redis.rpushx(f"tg:test:drop-refresh:{token_hash}", json.dumps({
                    "retry_id_hash": hashlib.sha256(retry_id.encode()).hexdigest(),
                    "proof_hash": hashlib.sha256(proof.encode()).hexdigest(),
                    "status": status,
                }))
                # The marker and nonce challenge precede the first successful exchange.
                drop_body = status == 200 and attempt == 3
        if drop_body and message["type"] == "http.response.body":
            # Uvicorn closes the connection because it has already sent the response headers.
            raise ConnectionError("Test dropped the committed refresh response body")
        await send(message)

    await token_guard_app(scope, track_request, send_or_drop)
