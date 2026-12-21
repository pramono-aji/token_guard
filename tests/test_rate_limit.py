"""Redis token-bucket behavior before wiring it into /token."""

import asyncio
import base64
import json
import os
import secrets
import socket
import time

import pytest
from redis import Redis as SyncRedis
from redis.asyncio import Redis

from rate_limit import (
    TokenBucket, consume_token_buckets, introspect_ip_bucket,
    introspect_resource_bucket, token_rate_bucket,
)
from test_integration import (
    BILLING, BILLING_AUDIENCE, DEMO, ORDERS, ORDERS_AUDIENCE, TG,
    browser, call, consent_form, db, demo_record, digest, introspect, proof_key, refresh, seed_grant,
    sign_billing_proof, sign_orders_proof, sign_token_proof, submit_consent, token_nonce,
)


def freeze_bucket(redis, key, tokens):
    redis.hset(key, mapping={"tokens": tokens, "updated_ms": int(time.time() * 1000) + 10_000})
    redis.expire(key, 30)


def allow_bucket_refill(redis, key):
    # Make one second of refill available without waiting on wall-clock timing.
    seconds, microseconds = redis.time()
    redis.hset(key, "updated_ms", seconds * 1000 + microseconds // 1000 - 1000)


def token_form(grant_type, client_id="integration-demo"):
    if grant_type == "authorization_code":
        return {
            "grant_type": grant_type, "client_id": client_id,
            "code": "unknown", "redirect_uri": "http://demo-client.integration.test:5000/callback",
            "code_verifier": secrets.token_urlsafe(32),
        }
    return {"grant_type": grant_type, "client_id": client_id, "refresh_token": "unknown"}


def test_token_grants_use_distinct_capacity_and_refill_settings():
    code = token_rate_bucket("127.0.0.1", "integration-demo", "authorization_code")
    refresh = token_rate_bucket("127.0.0.1", "integration-demo", "refresh_token")
    assert code.key != refresh.key
    assert (code.capacity, code.refill_per_second) == (500, 10)
    assert (refresh.capacity, refresh.refill_per_second) == (1000, 20)


def test_introspection_buckets_use_separate_settings_and_keys():
    ip = introspect_ip_bucket("127.0.0.1")
    orders = introspect_resource_bucket("orders-api")
    billing = introspect_resource_bucket("billing-api")
    assert len({ip.key, orders.key, billing.key, token_rate_bucket("127.0.0.1").key}) == 4
    assert (ip.capacity, ip.refill_per_second) == (20000, 500)
    assert (orders.capacity, orders.refill_per_second) == (10000, 250)
    assert billing.capacity == orders.capacity
    assert "127.0.0.1" not in ip.key and "orders-api" not in orders.key


def test_token_buckets_debit_atomically_and_do_not_charge_on_denial():
    async def exercise():
        prefix = "tg:test:bucket:" + secrets.token_hex(12)
        first = TokenBucket(prefix + ":ip", 2, 0.001)
        second = TokenBucket(prefix + ":client", 1, 0.001)
        async with Redis.from_url(os.environ["REDIS_URL"]) as redis:
            try:
                assert await consume_token_buckets(redis, [second]) == 0
                assert await consume_token_buckets(redis, [first, second]) > 0
                assert await consume_token_buckets(redis, [first]) == 0
                assert await consume_token_buckets(redis, [first]) == 0
                assert await consume_token_buckets(redis, [first]) > 0
                assert await redis.ttl(first.key) > 0
            finally:
                await redis.delete(first.key, second.key)

    asyncio.run(exercise())


def test_token_bucket_refills_and_limits_parallel_requests():
    async def exercise():
        prefix = "tg:test:bucket:" + secrets.token_hex(12)
        refill = TokenBucket(prefix + ":refill", 1, 20)
        concurrent = TokenBucket(prefix + ":concurrent", 10, 0.001)
        async with Redis.from_url(os.environ["REDIS_URL"]) as redis:
            try:
                assert await consume_token_buckets(redis, [refill]) == 0
                assert await consume_token_buckets(redis, [refill]) == 1
                await asyncio.sleep(0.1)
                assert await consume_token_buckets(redis, [refill]) == 0
                outcomes = await asyncio.gather(*(
                    consume_token_buckets(redis, [concurrent]) for _ in range(50)
                ))
                assert outcomes.count(0) == 10
                assert sum(wait > 0 for wait in outcomes) == 40
            finally:
                await redis.delete(refill.key, concurrent.key)

    asyncio.run(exercise())


def test_token_endpoint_ip_limit_rejects_before_parsing():
    source_ip = socket.gethostbyname(socket.gethostname())
    key = token_rate_bucket(source_ip).key
    with SyncRedis.from_url(os.environ["REDIS_URL"]) as redis:
        redis.hset(key, mapping={"tokens": 0, "updated_ms": int(time.time() * 1000) + 10_000})
        redis.expire(key, 30)
        try:
            headers, body = call(TG + "/token", 429, {"grant_type": "invalid"})
            assert json.loads(body)["error"] == "rate_limited"
            assert int(headers["Retry-After"]) >= 1
        finally:
            redis.delete(key)


def test_introspection_ip_limit_counts_failed_authentication_and_refills():
    source_ip = socket.gethostbyname(socket.gethostname())
    key = introspect_ip_bucket(source_ip).key
    url = TG + "/introspect"
    token = "unknown"
    form = {"token": token}
    credentials = base64.b64encode(b"orders-api:wrong-secret").decode("ascii")
    auth = {"Authorization": f"Basic {credentials}"}
    with SyncRedis.from_url(os.environ["REDIS_URL"]) as redis:
        freeze_bucket(redis, key, 1)
        try:
            headers, body = call(url, 401, form, auth)
            assert json.loads(body) == {"error": "invalid_client"}
            assert headers["WWW-Authenticate"] == 'Basic realm="introspection"'

            remaining = float(redis.hget(key, "tokens"))
            assert remaining == 0
            freeze_bucket(redis, key, remaining)
            headers, body = call(url, 429, form, auth)
            assert json.loads(body)["error"] == "rate_limited"
            assert "active" not in json.loads(body)
            assert int(headers["Retry-After"]) >= 1
            assert headers["Cache-Control"] == "no-store"

            allow_bucket_refill(redis, key)
            assert introspect(token) == {"active": False}
        finally:
            redis.delete(key)


@pytest.mark.parametrize("limited", ["orders", "billing"])
def test_introspection_resource_limits_keep_orders_and_billing_isolated(limited, db, proof_key):
    other = "billing" if limited == "orders" else "orders"
    audiences = {"orders": ORDERS_AUDIENCE, "billing": BILLING_AUDIENCE}
    _, _, limited_token, _ = seed_grant(db, proof_key, audiences[limited], f"{limited}:read")
    _, _, other_token, _ = seed_grant(db, proof_key, audiences[other], f"{other}:read")
    client_id = f"{limited}-api"
    secret = f"integration-{limited}-only"
    credentials = base64.b64encode(f"{client_id}:{secret}".encode()).decode("ascii")
    wrong_credentials = base64.b64encode(f"{client_id}:wrong-secret".encode()).decode("ascii")
    key = introspect_resource_bucket(client_id).key
    url = TG + "/introspect"
    form = {"token": limited_token}

    with SyncRedis.from_url(os.environ["REDIS_URL"]) as redis:
        freeze_bucket(redis, key, 0)
        try:
            _, rejected = call(url, 401, form, {"Authorization": f"Basic {wrong_credentials}"})
            assert json.loads(rejected) == {"error": "invalid_client"}

            headers, body = call(url, 429, form, {"Authorization": f"Basic {credentials}"})
            assert json.loads(body)["error"] == "rate_limited"
            assert "active" not in json.loads(body)
            assert int(headers["Retry-After"]) >= 1
            assert headers["Cache-Control"] == "no-store"

            allowed = introspect(other_token, f"{other}-api", f"integration-{other}-only")
            assert allowed["active"] is True
            assert allowed["aud"] == [audiences[other]]
        finally:
            redis.delete(key)

    assert introspect(limited_token, client_id, secret)["active"] is True


@pytest.mark.parametrize("limited", ["orders", "billing"])
def test_protected_apis_forward_retry_after_and_recover_independently(limited, db, proof_key):
    other = "billing" if limited == "orders" else "orders"
    _, _, orders_token, _ = seed_grant(db, proof_key)
    _, _, billing_token, _ = seed_grant(db, proof_key, BILLING_AUDIENCE, "billing:read")
    apis = {
        "orders": (ORDERS + "/orders", orders_token, sign_orders_proof, "orders"),
        "billing": (BILLING + "/invoices", billing_token, sign_billing_proof, "invoices"),
    }

    def api_call(api, status, nonce=None):
        url, token, sign, _ = apis[api]
        return call(url, status, headers={
            "Authorization": f"DPoP {token}",
            "DPoP": sign(proof_key, token, **({"nonce": nonce} if nonce else {})),
        })

    def assert_api_available(api):
        headers, _ = api_call(api, 401)
        assert headers["WWW-Authenticate"] == 'DPoP error="use_dpop_nonce"'
        _, body = api_call(api, 200, headers["DPoP-Nonce"])
        assert json.loads(body)[apis[api][3]]

    key = introspect_resource_bucket(f"{limited}-api").key
    with SyncRedis.from_url(os.environ["REDIS_URL"]) as redis:
        freeze_bucket(redis, key, 0)
        try:
            headers, body = api_call(limited, 503)
            assert headers["Retry-After"] == "1"
            assert headers["Cache-Control"] == "no-store"
            assert json.loads(body) == {"detail": "Token validation unavailable"}
            assert_api_available(other)
            allow_bucket_refill(redis, key)
            assert_api_available(limited)
        finally:
            redis.delete(key)


def test_demo_keeps_session_during_orders_throttling(db, proof_key):
    _, _, access_token, refresh_token = seed_grant(db, proof_key)
    cookie = secrets.token_urlsafe(32)
    session_key = "tg:demo:session:" + digest(cookie).hexdigest()
    session = demo_record(session_key, access_token, refresh_token, proof_key).encode()
    bucket_key = introspect_resource_bucket("orders-api").key
    demo_headers = {"Cookie": f"tg_demo_session={cookie}"}
    with SyncRedis.from_url(os.environ["REDIS_URL"]) as redis:
        redis.set(session_key, session, ex=120)
        freeze_bucket(redis, bucket_key, 0)
        try:
            headers, body = call(DEMO + "/orders", 503, headers=demo_headers)
            assert headers["Retry-After"] == "1"
            assert "Set-Cookie" not in headers
            assert b"Orders are temporarily unavailable" in body
            assert b"Sign out" in body and b"ORD-1001" not in body
            assert redis.get(session_key) == session

            allow_bucket_refill(redis, bucket_key)
            _, body = call(DEMO + "/orders", 200, headers=demo_headers)
            assert b"ORD-1001" in body and b"Sign out" in body
            assert redis.get(session_key) == session
        finally:
            redis.delete(session_key, bucket_key)


def test_token_endpoint_client_grant_limits_preserve_code_and_refresh(browser, db, proof_key):
    source_ip = socket.gethostbyname(socket.gethostname())
    _, family, _, refresh_token = seed_grant(db, proof_key)
    nonce = token_nonce(proof_key)
    refresh_key = token_rate_bucket(source_ip, "integration-demo", "refresh_token").key
    with SyncRedis.from_url(os.environ["REDIS_URL"]) as redis:
        redis.hset(refresh_key, mapping={"tokens": 0, "updated_ms": int(time.time() * 1000) + 10_000})
        redis.expire(refresh_key, 30)
        try:
            headers, body = call(TG + "/token", 429, {
                "grant_type": "refresh_token", "client_id": "integration-demo",
                "refresh_token": refresh_token,
            })
            assert json.loads(body)["error"] == "rate_limited"
            assert int(headers["Retry-After"]) >= 1
            assert db.execute("SELECT revoked_at FROM token_families WHERE id = %s", (family,)).fetchone() == (None,)
        finally:
            redis.delete(refresh_key)
    assert refresh(refresh_token, 200, proof=sign_token_proof(proof_key, nonce=nonce))["refresh_token"]

    fields, state = consent_form(browser)
    callback, query = submit_consent(browser, fields, state, "approved")
    assert query["code"]
    code_key = token_rate_bucket(source_ip, "integration-demo", "authorization_code").key
    with SyncRedis.from_url(os.environ["REDIS_URL"]) as redis:
        redis.hset(code_key, mapping={"tokens": 0, "updated_ms": int(time.time() * 1000) + 10_000})
        redis.expire(code_key, 30)
        try:
            headers, body = call(TG + "/token", 429, {
                "grant_type": "authorization_code", "client_id": "integration-demo",
                "code": query["code"][0], "redirect_uri": "http://demo-client.integration.test:5000/callback",
                "code_verifier": secrets.token_urlsafe(32),
            })
            assert json.loads(body)["error"] == "rate_limited"
            assert int(headers["Retry-After"]) >= 1
        finally:
            redis.delete(code_key)
    headers, _ = call(callback, 303, opener=browser)
    assert headers["Location"] == "/result"


@pytest.mark.parametrize("grant_type", ["authorization_code", "refresh_token"])
def test_token_endpoint_client_grant_bucket_boundary(grant_type):
    source_ip = socket.gethostbyname(socket.gethostname())
    key = token_rate_bucket(source_ip, "integration-demo", grant_type).key
    with SyncRedis.from_url(os.environ["REDIS_URL"]) as redis:
        freeze_bucket(redis, key, 1)
        try:
            _, first = call(TG + "/token", 400, token_form(grant_type))
            assert json.loads(first)["error"] == "invalid_dpop_proof"
            headers, second = call(TG + "/token", 429, token_form(grant_type))
            assert json.loads(second)["error"] == "rate_limited"
            assert int(headers["Retry-After"]) >= 1
        finally:
            redis.delete(key)


def test_token_endpoint_ip_bucket_is_shared_across_grants():
    source_ip = socket.gethostbyname(socket.gethostname())
    key = token_rate_bucket(source_ip).key
    with SyncRedis.from_url(os.environ["REDIS_URL"]) as redis:
        freeze_bucket(redis, key, 1)
        try:
            _, first = call(TG + "/token", 400, token_form("authorization_code"))
            assert json.loads(first)["error"] == "invalid_dpop_proof"
            headers, second = call(TG + "/token", 429, token_form("refresh_token"))
            assert json.loads(second)["error"] == "rate_limited"
            assert int(headers["Retry-After"]) >= 1
        finally:
            redis.delete(key)


def test_token_endpoint_client_and_grant_buckets_are_separate():
    source_ip = socket.gethostbyname(socket.gethostname())
    key = token_rate_bucket(source_ip, "integration-demo", "authorization_code").key
    with SyncRedis.from_url(os.environ["REDIS_URL"]) as redis:
        freeze_bucket(redis, key, 0)
        try:
            call(TG + "/token", 429, token_form("authorization_code"))
            _, refresh = call(TG + "/token", 400, token_form("refresh_token"))
            assert json.loads(refresh)["error"] == "invalid_dpop_proof"
            _, second_client = call(TG + "/token", 400,
                                    token_form("authorization_code", "integration-second"))
            assert json.loads(second_client)["error"] == "invalid_dpop_proof"
        finally:
            redis.delete(key)


def test_token_endpoint_nonce_challenge_and_retry_use_two_tokens(db, proof_key):
    source_ip = socket.gethostbyname(socket.gethostname())
    key = token_rate_bucket(source_ip, "integration-demo", "refresh_token").key
    _, family, _, refresh_token = seed_grant(db, proof_key)
    with SyncRedis.from_url(os.environ["REDIS_URL"]) as redis:
        freeze_bucket(redis, key, 2)
        try:
            nonce = token_nonce(proof_key)
            result = refresh(refresh_token, 200, proof=sign_token_proof(proof_key, nonce=nonce))
            assert result["refresh_token"] != refresh_token
            headers, body = call(TG + "/token", 429, token_form("refresh_token"))
            assert json.loads(body)["error"] == "rate_limited"
            assert int(headers["Retry-After"]) >= 1
            assert db.execute("SELECT revoked_at FROM token_families WHERE id = %s", (family,)).fetchone() == (None,)
        finally:
            redis.delete(key)
