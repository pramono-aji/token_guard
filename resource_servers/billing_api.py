"""Mock Billing API protected by the shared resource authorizer."""

from contextlib import asynccontextmanager
import os

from fastapi import Depends, FastAPI
from fastapi.responses import JSONResponse
from redis.asyncio import Redis

from resource_servers.resource_auth import NO_STORE, ResourceAuthorizer


redis = Redis.from_url(
    os.environ.get("REDIS_URL", "redis://localhost:6379/0"),
    socket_connect_timeout=3, socket_timeout=3,
)
auth = ResourceAuthorizer(
    client_id="billing-api",
    client_secret=os.environ.get("BILLING_INTROSPECTION_SECRET", ""),
    audience=os.environ.get("BILLING_API_AUDIENCE", ""),
    introspection_url=os.environ.get(
        "TOKEN_GUARD_INTROSPECTION_URL", "http://localhost:3000/introspect"
    ),
    redis=redis,
)
invoices_url = os.environ.get("BILLING_API_URL", "http://localhost:3002/invoices")


@asynccontextmanager
async def lifespan(_: FastAPI):
    try:
        yield
    finally:
        await redis.aclose()


app = FastAPI(title="Billing API", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


@app.get("/invoices", dependencies=[Depends(auth.require_scope("billing:read", invoices_url))])
def list_invoices() -> JSONResponse:
    return JSONResponse({
        "invoices": [
            {"id": "INV-1001", "status": "Paid", "total_cents": 4900},
            {"id": "INV-1002", "status": "Open", "total_cents": 7500},
        ]
    }, headers=NO_STORE)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
