"""Mock Orders API protected by reusable resource authorization."""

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
    client_id="orders-api",
    client_secret=os.environ.get("ORDERS_INTROSPECTION_SECRET", ""),
    audience=os.environ.get("ORDERS_API_AUDIENCE", ""),
    introspection_url=os.environ.get(
        "TOKEN_GUARD_INTROSPECTION_URL", "http://localhost:3000/introspect"
    ),
    redis=redis,
)
orders_url = os.environ.get("ORDERS_API_URL", "http://localhost:3001/orders")


@asynccontextmanager
async def lifespan(_: FastAPI):
    try:
        yield
    finally:
        await redis.aclose()


app = FastAPI(title="Orders API", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


@app.get("/orders", dependencies=[Depends(auth.require_scope("orders:read", orders_url))])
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
