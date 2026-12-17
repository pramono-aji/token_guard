import base64
from http.client import HTTPException as HTTPTransportError
import json
import os
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request as URLRequest, build_opener

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse


INTROSPECTION_URL = os.environ.get(
    "TOKEN_GUARD_INTROSPECTION_URL", "http://localhost:3000/introspect"
)
INTROSPECTION_SECRET = os.environ.get("ORDERS_INTROSPECTION_SECRET", "")
AUDIENCE = os.environ.get("ORDERS_API_AUDIENCE", "")
ORDERS_SCOPE = "orders:read"
NO_STORE = {"Cache-Control": "no-store"}

app = FastAPI(title="Orders API", docs_url=None, redoc_url=None, openapi_url=None)


class RejectRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


introspection_http = build_opener(RejectRedirects())


def require_orders_scope(request: Request) -> None:
    headers = request.headers.getlist("authorization")
    if not headers:
        raise HTTPException(
            401, "Bearer access token required",
            headers={**NO_STORE, "WWW-Authenticate": "Bearer"},
        )
    parts = headers[0].split()
    invalid_token = HTTPException(
        401, "Invalid access token",
        headers={**NO_STORE, "WWW-Authenticate": 'Bearer error="invalid_token"'},
    )
    if (
        len(headers) != 1 or len(parts) != 2 or parts[0].lower() != "bearer"
        or len(parts[1]) > 4096
    ):
        raise invalid_token
    if not INTROSPECTION_SECRET or not AUDIENCE:
        raise HTTPException(503, "Token validation unavailable", headers=NO_STORE)

    credentials = base64.b64encode(f"orders-api:{INTROSPECTION_SECRET}".encode()).decode("ascii")
    check = URLRequest(
        INTROSPECTION_URL,
        data=urlencode({"token": parts[1], "token_type_hint": "access_token"}).encode("ascii"),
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

    audiences = details.get("aud")
    if isinstance(audiences, str):
        audiences = [audiences]
    if not details["active"] or not isinstance(audiences, list) or AUDIENCE not in audiences:
        raise invalid_token
    scope = details.get("scope", "")
    if not isinstance(scope, str) or ORDERS_SCOPE not in scope.split():
        raise HTTPException(
            403, "The orders:read scope is required",
            headers={
                **NO_STORE,
                "WWW-Authenticate": 'Bearer error="insufficient_scope", scope="orders:read"',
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
