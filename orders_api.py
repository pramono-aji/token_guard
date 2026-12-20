import asyncio
import base64
from contextlib import asynccontextmanager
import hashlib
from http.client import HTTPException as HTTPTransportError
import hmac
import json
import os
import secrets
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request as URLRequest, build_opener

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from redis.asyncio import Redis
from redis.exceptions import RedisError

import dpop


INTROSPECTION_URL = os.environ.get(
    "TOKEN_GUARD_INTROSPECTION_URL", "http://localhost:3000/introspect"
)
INTROSPECTION_SECRET = os.environ.get("ORDERS_INTROSPECTION_SECRET", "")
AUDIENCE = os.environ.get("ORDERS_API_AUDIENCE", "")
ORDERS_SCOPE = "orders:read"
ORDERS_API_URL = os.environ.get("ORDERS_API_URL", "http://localhost:3001/orders")
DPOP_NONCE_TTL_SECONDS = 60
NO_STORE = {"Cache-Control": "no-store"}
redis = Redis.from_url(
    os.environ.get("REDIS_URL", "redis://localhost:6379/0"),
    socket_connect_timeout=3, socket_timeout=3,
)


@asynccontextmanager
async def lifespan(_: FastAPI):
    try:
        yield
    finally:
        await redis.aclose()


app = FastAPI(title="Orders API", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


class RejectRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


introspection_http = build_opener(RejectRedirects())


def introspect_access_token(token: str) -> dict[str, object]:
    if not INTROSPECTION_SECRET or not AUDIENCE:
        raise HTTPException(503, "Token validation unavailable", headers=NO_STORE)

    credentials = base64.b64encode(f"orders-api:{INTROSPECTION_SECRET}".encode()).decode("ascii")
    check = URLRequest(
        INTROSPECTION_URL,
        data=urlencode({"token": token, "token_type_hint": "access_token"}).encode("ascii"),
        headers={
            "Authorization": f"Basic {credentials}",
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with introspection_http.open(check, timeout=3) as response:
            details = json.loads(response.read(16_384))
        if not isinstance(details, dict) or type(details.get("active")) is not bool:
            raise ValueError("Invalid introspection response")
    except (OSError, ValueError, HTTPTransportError):
        raise HTTPException(503, "Token validation unavailable", headers=NO_STORE) from None
    return details


async def require_orders_scope(request: Request) -> None:
    headers = request.headers.getlist("authorization")
    if not headers:
        raise HTTPException(
            401, "DPoP access token required",
            headers={**NO_STORE, "WWW-Authenticate": 'DPoP algs="ES256"'},
        )
    parts = headers[0].split()
    invalid_token = HTTPException(
        401, "Invalid access token",
        headers={**NO_STORE, "WWW-Authenticate": 'DPoP error="invalid_token"'},
    )
    if (
        len(headers) != 1 or len(parts) != 2 or parts[0].lower() != "dpop"
        or len(parts[1]) > 4096
    ):
        raise invalid_token

    token = parts[1]
    details = await asyncio.to_thread(introspect_access_token, token)
    audiences = details.get("aud")
    if isinstance(audiences, str):
        audiences = [audiences]
    if (
        not details["active"] or details.get("token_type") != "DPoP"
        or not isinstance(audiences, list) or AUDIENCE not in audiences
    ):
        raise invalid_token

    confirmation = details.get("cnf")
    thumbprint = confirmation.get("jkt") if isinstance(confirmation, dict) else None
    if not isinstance(thumbprint, str) or not dpop.is_thumbprint(thumbprint):
        raise invalid_token
    try:
        proof = dpop.validate_dpop_proof(
            request.headers.getlist("dpop"), method=request.method, url=ORDERS_API_URL,
            access_token=token, expected_thumbprint=thumbprint,
        )
        nonce = proof.nonce
        nonce_key = (
            f"tg:dpop:nonce:orders-api:{hashlib.sha256(nonce.encode('ascii')).hexdigest()}"
            if nonce and len(nonce) == 43 and nonce.isascii() else None
        )
        nonce_owner = await redis.get(nonce_key) if nonce_key else None
        if nonce_owner is None or not hmac.compare_digest(nonce_owner, thumbprint.encode("ascii")):
            challenge = secrets.token_urlsafe(32)
            challenge_key = f"tg:dpop:nonce:orders-api:{hashlib.sha256(challenge.encode('ascii')).hexdigest()}"
            if not await redis.set(challenge_key, thumbprint, nx=True, ex=DPOP_NONCE_TTL_SECONDS):
                raise RedisError("Could not store the DPoP nonce")
            raise HTTPException(
                401, "A current DPoP nonce is required",
                headers={
                    **NO_STORE,
                    "WWW-Authenticate": 'DPoP error="use_dpop_nonce"',
                    "DPoP-Nonce": challenge,
                },
            )
        await dpop.claim_dpop_proof(redis, proof, receiver="orders-api")
    except dpop.DPoPProofError:
        raise HTTPException(
            401, "Invalid DPoP proof",
            headers={**NO_STORE, "WWW-Authenticate": 'DPoP error="invalid_dpop_proof"'},
        ) from None
    except RedisError:
        raise HTTPException(503, "Token validation unavailable", headers=NO_STORE) from None

    scope = details.get("scope", "")
    if not isinstance(scope, str) or ORDERS_SCOPE not in scope.split():
        raise HTTPException(
            403, "The orders:read scope is required",
            headers={
                **NO_STORE,
                "WWW-Authenticate": 'DPoP error="insufficient_scope", scope="orders:read"',
            },
        )


@app.get("/orders", dependencies=[Depends(require_orders_scope)])
def list_orders() -> JSONResponse:
    return JSONResponse({
        "orders": [
            {"id": "ORD-1001", "item": "Desk lamp", "status": "Delivered", "total_cents": 4900},
            {"id": "ORD-1002", "item": "USB-C hub", "status": "Shipped", "total_cents": 7500},
            {"id": "ORD-1003", "item": "Notebook set", "status": "Processing", "total_cents": 1850},
        ]
    }, headers=NO_STORE)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
