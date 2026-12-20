import base64
from datetime import datetime, timedelta, timezone
import hashlib
from http.cookies import SimpleCookie
import json
import os
import re
import secrets
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import uuid4

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import psycopg
import pytest
from redis import Redis


TG = "http://token-guard:3000"
DEMO = "http://demo-client:5000"
ORDERS = "http://orders-api:3000"
ORDERS_AUDIENCE = "https://orders.example.test"
BILLING_AUDIENCE = "https://billing.example.test"


class RejectRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


HTTP = build_opener(ProxyHandler({}), RejectRedirects())


def call(url, status, form=None, headers=None):
    headers = dict(headers or {})
    data = None
    if form is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        data = urlencode(form).encode("ascii")
    try:
        response = HTTP.open(Request(url, data=data, headers=headers), timeout=8)
    except HTTPError as error:
        response = error
    with response:
        assert response.code == status, f"{urlsplit(url).path}: expected {status}, got {response.code}"
        return response.headers, response.read()


def introspect(token, client="orders-api", secret="integration-orders-only"):
    credentials = base64.b64encode(f"{client}:{secret}".encode()).decode()
    _, body = call(TG + "/introspect", 200, {"token": token},
                   {"Authorization": f"Basic {credentials}"})
    return json.loads(body)


def refresh(token, status):
    _, body = call(TG + "/token", status, {
        "grant_type": "refresh_token", "client_id": "integration-demo", "refresh_token": token,
    })
    return json.loads(body)


def digest(value):
    return hashlib.sha256(value.encode("ascii"))


@pytest.fixture
def db():
    dsn = os.environ["DATABASE_URL"]
    assert urlsplit(dsn).hostname == "postgres"
    assert urlsplit(dsn).path == "/integration"
    with psycopg.connect(dsn, autocommit=True) as connection:
        yield connection


def seed_grant(db, audience=ORDERS_AUDIENCE, scope="orders:read"):
    user_id, family_id, refresh_id = uuid4(), uuid4(), uuid4()
    issued = datetime.now(timezone.utc) - timedelta(seconds=1)
    expires = issued + timedelta(minutes=15)
    access = "tg_at_" + secrets.token_urlsafe(32)
    refresh_token = "tg_rt_" + secrets.token_urlsafe(32)
    with db.transaction():
        db.execute("INSERT INTO users (id) VALUES (%s)", (user_id,))
        db.execute(
            """INSERT INTO token_families
               (id, user_id, client_id, scopes, resources, created_at, expires_at)
               VALUES (%s, %s, 'integration-demo', %s, %s, %s, %s)""",
            (family_id, user_id, [scope], [audience], issued, expires),
        )
        db.execute(
            """INSERT INTO access_tokens (token_hash, family_id, scopes, audiences, issued_at, expires_at)
               VALUES (%s, %s, %s, %s, %s, %s)""",
            (digest(access).digest(), family_id, [scope], [audience], issued, expires),
        )
        db.execute(
            """INSERT INTO refresh_tokens (id, family_id, token_hash, issued_at, expires_at)
               VALUES (%s, %s, %s, %s, %s)""",
            (refresh_id, family_id, digest(refresh_token).digest(), issued, expires),
        )
    return user_id, family_id, access, refresh_token


def test_refresh_rotation_and_family_revocation(db):
    _, family, access, old_refresh = seed_grant(db)
    tokens = refresh(old_refresh, 200)
    assert tokens["access_token"] != access
    assert tokens["refresh_token"] != old_refresh
    assert introspect(tokens["access_token"])["active"] is True
    lineage = db.execute(
        """SELECT parent.consumed_at IS NOT NULL, child.consumed_at IS NULL
           FROM refresh_tokens AS child
           JOIN refresh_tokens AS parent ON parent.id = child.parent_id
           WHERE parent.token_hash = %s AND child.token_hash = %s AND child.family_id = %s""",
        (digest(old_refresh).digest(), digest(tokens["refresh_token"]).digest(), family),
    ).fetchone()
    assert lineage == (True, True)

    assert refresh(old_refresh, 400)["error"] == "invalid_grant"
    assert db.execute("SELECT revoke_reason FROM token_families WHERE id = %s", (family,)).fetchone() == (
        "refresh_token_reuse",
    )
    assert introspect(access) == {"active": False}
    assert introspect(tokens["access_token"]) == {"active": False}
    assert refresh(tokens["refresh_token"], 400)["error"] == "invalid_grant"


def test_resource_servers_are_isolated_by_audience(db):
    _, _, orders, _ = seed_grant(db)
    _, _, billing, _ = seed_grant(db, BILLING_AUDIENCE, "billing:read")
    assert introspect(orders)["aud"] == [ORDERS_AUDIENCE]
    assert introspect(billing, "billing-api", "integration-billing-only")["aud"] == [BILLING_AUDIENCE]
    assert introspect(orders, "billing-api", "integration-billing-only") == {"active": False}
    assert introspect(billing) == {"active": False}
    call(ORDERS + "/orders", 200, headers={"Authorization": f"Bearer {orders}"})
    call(ORDERS + "/orders", 401, headers={"Authorization": f"Bearer {billing}"})


def assert_cookie_cleared(headers, name):
    cookies = SimpleCookie()
    for value in headers.get_all("Set-Cookie", []):
        cookies.load(value)
    assert name in cookies
    assert cookies[name].value == ""
    assert cookies[name]["max-age"] == "0"


def demo_record(session_key, access, refresh_token):
    key = base64.b64decode(os.environ["DEMO_SESSION_ENCRYPTION_KEY_B64"])
    iv = secrets.token_bytes(12)
    plaintext = json.dumps({"accessToken": access, "refreshToken": refresh_token}).encode()
    sealed = AESGCM(key).encrypt(iv, plaintext, session_key.encode())
    return json.dumps({
        "version": 1,
        "iv": base64.urlsafe_b64encode(iv).decode(),
        "tag": base64.urlsafe_b64encode(sealed[-16:]).decode(),
        "ciphertext": base64.urlsafe_b64encode(sealed[:-16]).decode(),
    })


def test_logout_revokes_family_and_clears_both_sessions(db):
    user, family, access, refresh_token = seed_grant(db)
    guard_cookie, demo_cookie = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    guard_key = "tg:session:" + digest(guard_cookie).hexdigest()
    demo_key = "tg:demo:session:" + digest(demo_cookie).hexdigest()
    with Redis.from_url(os.environ["REDIS_URL"]) as redis:
        redis.set(guard_key, json.dumps({"user_id": str(user)}), ex=120)
        redis.set(demo_key, demo_record(demo_key, access, refresh_token), ex=120)

        demo_headers = {"Cookie": f"tg_demo_session={demo_cookie}", "Sec-Fetch-Site": "same-origin"}
        _, page = call(DEMO + "/logout/start", 200, headers=demo_headers)
        ticket = re.search(rb'name="logout_request" value="([A-Za-z0-9_-]{43})"', page)
        assert ticket is not None, "expected a one-time logout request in the demo form"
        form = {"logout_request": ticket[1].decode()}
        guard_headers = {"Cookie": f"tg_session={guard_cookie}", "Origin": DEMO}
        headers, _ = call(TG + "/logout", 303, form, guard_headers)
        assert_cookie_cleared(headers, "tg_session")
        assert not redis.exists(guard_key)
        assert redis.exists(demo_key), "demo session should remain until the callback"

        callback = headers["Location"]
        destination = urlsplit(callback)
        assert (destination.scheme, destination.netloc, destination.path) == (
            "http", "demo-client:5000", "/logout/callback",
        )
        headers, _ = call(callback, 303, headers=demo_headers)
        assert headers["Location"] == "/signed-out"
        assert_cookie_cleared(headers, "tg_demo_session")
        assert not redis.exists(demo_key)
        assert db.execute("SELECT revoke_reason FROM token_families WHERE id = %s", (family,)).fetchone() == (
            "logout",
        )
        assert introspect(access) == {"active": False}
        assert refresh(refresh_token, 400)["error"] == "invalid_grant"
        call(TG + "/logout", 400, form, guard_headers)
        call(callback, 400, headers=demo_headers)
