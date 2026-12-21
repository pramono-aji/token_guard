"""Redis token-bucket limits for OAuth endpoints."""

from dataclasses import dataclass
import hashlib
import json
import os

from fastapi.responses import JSONResponse
from redis.asyncio import Redis


TOKEN_RATE_LIMIT_IP_CAPACITY = int(os.environ.get("TOKEN_RATE_LIMIT_IP_CAPACITY", "300"))
TOKEN_RATE_LIMIT_IP_REFILL_PER_SECOND = float(os.environ.get("TOKEN_RATE_LIMIT_IP_REFILL_PER_SECOND", "5"))
TOKEN_RATE_LIMIT_CODE_CAPACITY = int(os.environ.get("TOKEN_RATE_LIMIT_CODE_CAPACITY", "60"))
TOKEN_RATE_LIMIT_CODE_REFILL_PER_SECOND = float(os.environ.get("TOKEN_RATE_LIMIT_CODE_REFILL_PER_SECOND", "1"))
TOKEN_RATE_LIMIT_REFRESH_CAPACITY = int(os.environ.get("TOKEN_RATE_LIMIT_REFRESH_CAPACITY", "120"))
TOKEN_RATE_LIMIT_REFRESH_REFILL_PER_SECOND = float(os.environ.get("TOKEN_RATE_LIMIT_REFRESH_REFILL_PER_SECOND", "2"))
INTROSPECT_RATE_LIMIT_IP_CAPACITY = int(os.environ.get("INTROSPECT_RATE_LIMIT_IP_CAPACITY", "6000"))
INTROSPECT_RATE_LIMIT_IP_REFILL_PER_SECOND = float(os.environ.get("INTROSPECT_RATE_LIMIT_IP_REFILL_PER_SECOND", "100"))
INTROSPECT_RATE_LIMIT_RESOURCE_CAPACITY = int(os.environ.get("INTROSPECT_RATE_LIMIT_RESOURCE_CAPACITY", "3000"))
INTROSPECT_RATE_LIMIT_RESOURCE_REFILL_PER_SECOND = float(os.environ.get("INTROSPECT_RATE_LIMIT_RESOURCE_REFILL_PER_SECOND", "50"))


@dataclass(frozen=True)
class TokenBucket:
    key: str
    capacity: int
    refill_per_second: float


_CONSUME_TOKEN_BUCKETS = """
local now = redis.call('TIME')
local now_ms = tonumber(now[1]) * 1000 + tonumber(now[2]) / 1000
local balances = {}
local retry_ms = 0

for index = 1, #KEYS do
    local capacity = tonumber(ARGV[index * 2 - 1])
    local refill = tonumber(ARGV[index * 2])
    local stored = redis.call('HMGET', KEYS[index], 'tokens', 'updated_ms')
    local tokens = capacity
    if stored[1] and stored[2] then
        local elapsed = math.max(0, now_ms - tonumber(stored[2]))
        tokens = math.min(capacity, tonumber(stored[1]) + elapsed * refill / 1000)
    end
    balances[index] = tokens
    if tokens < 1 then
        retry_ms = math.max(retry_ms, (1 - tokens) * 1000 / refill)
    end
end

if retry_ms > 0 then
    return math.max(1, math.ceil(retry_ms / 1000))
end

for index = 1, #KEYS do
    local capacity = tonumber(ARGV[index * 2 - 1])
    local refill = tonumber(ARGV[index * 2])
    redis.call('HSET', KEYS[index], 'tokens', balances[index] - 1, 'updated_ms', now_ms)
    redis.call('EXPIRE', KEYS[index], math.ceil(capacity / refill) + 1)
end
return 0
"""


async def consume_token_buckets(redis: Redis, buckets: list[TokenBucket]) -> int:
    """Atomically spend one token from every bucket; return retry seconds, or zero."""
    if not buckets or len({bucket.key for bucket in buckets}) != len(buckets):
        raise ValueError("Token bucket keys must be nonempty and distinct")
    if any(
        not isinstance(bucket.key, str) or not bucket.key
        or type(bucket.capacity) is not int or bucket.capacity < 1
        or type(bucket.refill_per_second) not in (int, float)
        or not 0 < bucket.refill_per_second < float("inf")
        for bucket in buckets
    ):
        raise ValueError("Token bucket capacity and refill rate must be positive")
    parameters = [value for bucket in buckets for value in (bucket.capacity, bucket.refill_per_second)]
    return int(await redis.eval(_CONSUME_TOKEN_BUCKETS, len(buckets),
                                *(bucket.key for bucket in buckets), *parameters))


def token_rate_bucket(source_ip: str, client_id: str | None = None,
                      grant_type: str | None = None) -> TokenBucket:
    if client_id is None or grant_type is None:
        digest = hashlib.sha256(source_ip.encode("utf-8")).hexdigest()
        return TokenBucket(f"tg:rate:token:ip:{digest}", TOKEN_RATE_LIMIT_IP_CAPACITY,
                           TOKEN_RATE_LIMIT_IP_REFILL_PER_SECOND)
    identity = json.dumps([source_ip, client_id, grant_type], separators=(",", ":"))
    digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()
    if grant_type == "authorization_code":
        return TokenBucket(f"tg:rate:token:client:{digest}", TOKEN_RATE_LIMIT_CODE_CAPACITY,
                           TOKEN_RATE_LIMIT_CODE_REFILL_PER_SECOND)
    if grant_type == "refresh_token":
        return TokenBucket(f"tg:rate:token:client:{digest}", TOKEN_RATE_LIMIT_REFRESH_CAPACITY,
                           TOKEN_RATE_LIMIT_REFRESH_REFILL_PER_SECOND)
    raise ValueError("Unsupported token grant type for rate limiting")


def introspect_ip_bucket(source_ip: str) -> TokenBucket:
    digest = hashlib.sha256(source_ip.encode("utf-8")).hexdigest()
    return TokenBucket(f"tg:rate:introspect:ip:{digest}", INTROSPECT_RATE_LIMIT_IP_CAPACITY,
                       INTROSPECT_RATE_LIMIT_IP_REFILL_PER_SECOND)


def introspect_resource_bucket(resource_server_id: str) -> TokenBucket:
    digest = hashlib.sha256(resource_server_id.encode("utf-8")).hexdigest()
    return TokenBucket(f"tg:rate:introspect:resource:{digest}", INTROSPECT_RATE_LIMIT_RESOURCE_CAPACITY,
                       INTROSPECT_RATE_LIMIT_RESOURCE_REFILL_PER_SECOND)


def token_rate_limit_response(retry_after: int) -> JSONResponse:
    return rate_limit_response(retry_after, "Too many token requests")


def rate_limit_response(retry_after: int, description: str) -> JSONResponse:
    return JSONResponse(
        status_code=429,
        content={"error": "rate_limited", "error_description": description},
        headers={"Retry-After": str(retry_after), "Cache-Control": "no-store", "Pragma": "no-cache"},
    )
