import base64
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
from http.cookiejar import CookieJar
from http.cookies import SimpleCookie
import json
import os
import re
import secrets
from threading import Barrier
from urllib.error import HTTPError
from urllib.parse import parse_qs, parse_qsl, urlencode, urljoin, urlsplit
from urllib.request import HTTPCookieProcessor, HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import uuid4

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from joserfc import jwt
from joserfc.jwk import ECKey
import psycopg
import pytest
from redis import Redis


TG = "http://token-guard.integration.test:3000"
INTEGRATION_TOKEN_URL = "http://token-guard:3000/token"
DEMO = "http://demo-client.integration.test:5000"
ORDERS = "http://orders-api:3000"
ORDERS_AUDIENCE = "https://orders.example.test"
BILLING_AUDIENCE = "https://billing.example.test"


class RejectRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


HTTP = build_opener(ProxyHandler({}), RejectRedirects())


def request(url, form=None, headers=None, *, opener=HTTP):
    headers = dict(headers or {})
    data = None
    if form is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        data = urlencode(form).encode("ascii")
    try:
        response = opener.open(Request(url, data=data, headers=headers), timeout=8)
    except HTTPError as error:
        response = error
    with response:
        return response.code, response.headers, response.read()


def call(url, status, form=None, headers=None, *, opener=HTTP):
    actual_status, response_headers, body = request(url, form, headers, opener=opener)
    assert actual_status == status, f"{urlsplit(url).path}: expected {status}, got {actual_status}"
    return response_headers, body


def introspect(token, client="orders-api", secret="integration-orders-only"):
    credentials = base64.b64encode(f"{client}:{secret}".encode()).decode()
    _, body = call(TG + "/introspect", 200, {"token": token},
                   {"Authorization": f"Basic {credentials}"})
    return json.loads(body)


def refresh_response(token, *, proof=None):
    headers = {"DPoP": proof} if proof is not None else None
    status, _, body = request(TG + "/token", {
        "grant_type": "refresh_token", "client_id": "integration-demo", "refresh_token": token,
    }, headers)
    return status, json.loads(body)


def refresh(token, status, *, proof=None):
    actual_status, body = refresh_response(token, proof=proof)
    assert actual_status == status, f"/token: expected {status}, got {actual_status}"
    return body


def digest(value):
    return hashlib.sha256(value.encode("ascii"))


def sign_dpop_proof(key, *, claims=None, headers=None, signer=None):
    return jwt.encode(
        {
            "typ": "dpop+jwt", "alg": "ES256", "jwk": key.as_dict(private=False),
            **(headers or {}),
        },
        {
            "jti": secrets.token_urlsafe(16), "iat": int(datetime.now(timezone.utc).timestamp()),
            "htm": "POST", "htu": "https://guard.example.test/token",
            **(claims or {}),
        },
        signer or key,
    )


def read_demo_record(redis, key):
    record = json.loads(redis.get(key))
    assert set(record) == {"version", "iv", "tag", "ciphertext"}
    assert record["version"] == 1

    def decode(field):
        value = record[field]
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))

    cipher = AESGCM(base64.b64decode(os.environ["DEMO_SESSION_ENCRYPTION_KEY_B64"]))
    return json.loads(cipher.decrypt(decode("iv"), decode("ciphertext") + decode("tag"), key.encode()))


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


def parallel_refresh_responses(token, proofs):
    request_count = len(proofs)
    start = Barrier(request_count, timeout=10)

    def submit_refresh(proof):
        start.wait()
        return refresh_response(token, proof=proof)

    with ThreadPoolExecutor(max_workers=request_count) as executor:
        return list(executor.map(submit_refresh, proofs))


def test_concurrent_refresh_allows_only_one_success(db):
    _, _, _, refresh_token = seed_grant(db)
    request_count = 100
    responses = parallel_refresh_responses(refresh_token, [None] * request_count)
    outcomes = Counter((status, body.get("error")) for status, body in responses)
    assert outcomes == {(200, None): 1, (400, "invalid_grant"): request_count - 1}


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

        demo_headers = {"Cookie": f"tg_demo_session={demo_cookie}"}
        call(DEMO + "/logout/start", 403, headers=demo_headers)
        _, home = call(DEMO, 200, headers=demo_headers)
        link = re.search(rb'href="(/logout/start\?intent=[A-Za-z0-9_-]{43})"', home)
        assert link is not None, "expected a session-bound sign-out link"
        start_url = DEMO + link[1].decode()
        _, page = call(start_url, 200, headers=demo_headers)
        call(start_url, 403, headers=demo_headers)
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
            "http", "demo-client.integration.test:5000", "/logout/callback",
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


@pytest.fixture
def browser():
    return build_opener(ProxyHandler({}), RejectRedirects(), HTTPCookieProcessor(CookieJar()))


def replace_dpop_thumbprints(url, thumbprints):
    parts = urlsplit(url)
    params = [(name, value) for name, value in parse_qsl(parts.query) if name != "dpop_jkt"]
    params.extend(("dpop_jkt", value) for value in thumbprints)
    return parts._replace(query=urlencode(params)).geturl()


def upstream_request(browser, *, dpop_thumbprints=None):
    headers, _ = call(DEMO + "/login", 302, opener=browser)
    app_authorize = headers["Location"]
    assert app_authorize.startswith(TG + "/authorize?")
    if dpop_thumbprints is not None:
        app_authorize = replace_dpop_thumbprints(app_authorize, dpop_thumbprints)
    app_state = parse_qs(urlsplit(app_authorize).query)["state"][0]
    headers, _ = call(app_authorize, 302, opener=browser)
    headers, _ = call(urljoin(TG, headers["Location"]), 302, opener=browser)
    upstream = headers["Location"]
    assert upstream.startswith("http://oidc-provider:3000/authorize?")
    assert parse_qs(urlsplit(upstream).query)["state"][0] != app_state
    return upstream, app_state


def consent_form(browser, *, dpop_thumbprints=None):
    upstream, app_state = upstream_request(browser, dpop_thumbprints=dpop_thumbprints)
    headers, _ = call(upstream, 302, opener=browser)
    headers, _ = call(headers["Location"], 303, opener=browser)
    headers, _ = call(urljoin(TG, headers["Location"]), 303, opener=browser)
    _, page = call(urljoin(TG, headers["Location"]), 200, opener=browser)
    assert b"Review access" in page and b"orders:read" in page
    assert ORDERS_AUDIENCE.encode() in page
    fields = {}
    for field in ("request_id", "csrf_token"):
        match = re.search(fr'name="{field}" value="([A-Za-z0-9_-]+)"'.encode(), page)
        assert match is not None, f"consent form missing {field}"
        fields[field] = match[1].decode()
    return fields, app_state


def submit_consent(browser, fields, state, decision):
    _, body = call(
        TG + "/consent", 200, {**fields, "decision": decision},
        {"Accept": "application/json"}, opener=browser,
    )
    callback = json.loads(body)["redirect_url"]
    assert callback.startswith(DEMO + "/callback?")
    query = parse_qs(urlsplit(callback).query)
    assert query.get("state") == [state]
    return callback, query


def test_sign_in_consent_and_pkce_code_exchange(browser, db):
    fields, state = consent_form(browser)
    callback, query = submit_consent(browser, fields, state, "approved")
    with Redis.from_url(os.environ["REDIS_URL"]) as redis:
        pending = read_demo_record(redis, "tg:demo:oauth:" + digest(state).hexdigest())
    key = ECKey.import_key(pending["dpopPrivateJwk"])
    proof_claims = {"htu": INTEGRATION_TOKEN_URL}

    form = {
        "grant_type": "authorization_code", "client_id": "integration-demo",
        "code": query["code"][0], "redirect_uri": DEMO + "/callback",
        "code_verifier": secrets.token_urlsafe(32),
    }
    _, body = call(TG + "/token", 400, form, {"DPoP": sign_dpop_proof(key, claims=proof_claims)})
    assert json.loads(body)["error"] == "invalid_grant"

    # The demo redeems the same code through its real callback with the right verifier.
    headers, _ = call(callback, 303, opener=browser)
    assert headers["Location"] == "/result"
    _, page = call(DEMO + "/result", 200, opener=browser)
    assert b"Hi, Integration User" in page
    assert b"ORD-1001" in page
    assert b"tg_at_" in page and b"tg_rt_" in page
    assert db.execute(
        """SELECT count(*) FROM consent_decisions AS c
           JOIN user_identities AS i ON c.user_id = i.user_id
           WHERE i.issuer = 'http://oidc-provider:3000' AND i.subject = 'integration-user'
             AND c.client_id = 'integration-demo' AND c.decision = 'approved'
             AND 'orders:read' = ANY(c.granted_scopes)"""
    ).fetchone()[0] >= 1

    _, body = call(
        TG + "/token", 400, {**form, "code_verifier": pending["codeVerifier"]},
        {"DPoP": sign_dpop_proof(key, claims=proof_claims)},
    )
    assert json.loads(body)["error"] == "invalid_grant"


def test_demo_finishes_preexisting_bearer_sign_in_and_refresh(browser):
    fields, state = consent_form(browser, dpop_thumbprints=())
    pending_key = "tg:demo:oauth:" + digest(state).hexdigest()
    with Redis.from_url(os.environ["REDIS_URL"]) as redis:
        pending = read_demo_record(redis, pending_key)
        del pending["dpopPrivateJwk"]
        redis.set(pending_key, json.dumps(pending), keepttl=True)

    callback, _ = submit_consent(browser, fields, state, "approved")
    headers, _ = call(callback, 303, opener=browser)
    assert headers["Location"] == "/result"
    _, page = call(DEMO + "/result", 200, opener=browser)
    assert b"ORD-1001" in page
    intent = re.search(rb'name="intent" value="([A-Za-z0-9_-]{43})"', page)
    assert intent is not None

    headers, _ = call(DEMO + "/refresh", 303, {"intent": intent[1].decode()}, opener=browser)
    assert headers["Location"] == "/orders"
    _, page = call(DEMO + "/orders", 200, opener=browser)
    assert b"ORD-1001" in page


def test_denied_consent_returns_to_demo(browser):
    fields, state = consent_form(browser)
    callback, query = submit_consent(browser, fields, state, "denied")
    assert query.get("error") == ["access_denied"] and "code" not in query
    headers, _ = call(callback, 303, opener=browser)
    assert headers["Location"] == "/result"
    _, page = call(DEMO + "/result", 200, opener=browser)
    assert b"Authorization denied" in page


@pytest.mark.parametrize("invalid", ["state", "nonce"])
def test_google_callback_rejects_invalid_state_or_nonce(browser, invalid):
    upstream, _ = upstream_request(browser)
    if invalid == "nonce":
        upstream += "&test_invalid_nonce=1"
    headers, _ = call(upstream, 302, opener=browser)
    callback = headers["Location"]
    if invalid == "state":
        callback = re.sub(r"([?&]state=)[^&]+", rf"\g<1>{secrets.token_urlsafe(32)}", callback)
    headers, _ = call(callback, 400 if invalid == "state" else 401, opener=browser)
    cookies = SimpleCookie()
    for value in headers.get_all("Set-Cookie", []):
        cookies.load(value)
    assert "tg_session" not in cookies
