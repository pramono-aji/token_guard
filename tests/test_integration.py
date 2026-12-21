import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
from http.cookiejar import CookieJar
from http.cookies import SimpleCookie
import json
import os
import re
import secrets
import subprocess
import sys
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
BILLING = "http://billing-api:3000"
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


def test_authorization_server_metadata_advertises_available_endpoints():
    headers, body = call(TG + "/.well-known/oauth-authorization-server", 200)
    metadata = json.loads(body)
    issuer = "http://token-guard:3000"
    assert metadata == {
        "issuer": issuer,
        "authorization_endpoint": issuer + "/authorize",
        "token_endpoint": issuer + "/token",
        "jwks_uri": issuer + "/.well-known/jwks.json",
        "introspection_endpoint": issuer + "/introspect",
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none"],
        "introspection_endpoint_auth_methods_supported": ["client_secret_basic"],
        "code_challenge_methods_supported": ["S256"],
        "dpop_signing_alg_values_supported": ["ES256"],
    }
    assert headers["Access-Control-Allow-Origin"] == "*"
    assert "max-age=300" in headers["Cache-Control"]
    call(metadata["authorization_endpoint"], 400)
    call(metadata["token_endpoint"], 400, {})
    call(metadata["introspection_endpoint"], 401, {})
    _, jwks = call(metadata["jwks_uri"], 200)
    assert len(json.loads(jwks)["keys"]) == 1


def introspect(token, client="orders-api", secret="integration-orders-only"):
    credentials = base64.b64encode(f"{client}:{secret}".encode()).decode()
    _, body = call(TG + "/introspect", 200, {"token": token},
                   {"Authorization": f"Basic {credentials}"})
    return json.loads(body)


def refresh_response(token, *, proof=None, retry_id=None):
    headers = {}
    if proof is not None:
        headers["DPoP"] = proof
    if retry_id is not None:
        headers["Idempotency-Key"] = retry_id
    status, _, body = request(TG + "/token", {
        "grant_type": "refresh_token", "client_id": "integration-demo", "refresh_token": token,
    }, headers)
    return status, json.loads(body)


def refresh(token, status, *, proof=None, retry_id=None):
    actual_status, body = refresh_response(token, proof=proof, retry_id=retry_id)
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


def token_nonce(key):
    proof = sign_dpop_proof(key, claims={"htu": INTEGRATION_TOKEN_URL})
    headers, body = call(TG + "/token", 400, {
        "grant_type": "refresh_token", "client_id": "integration-demo", "refresh_token": "nonce-challenge",
    }, {"DPoP": proof})
    assert json.loads(body)["error"] == "use_dpop_nonce"
    return headers["DPoP-Nonce"]


def sign_token_proof(key, *, nonce=None):
    return sign_dpop_proof(key, claims={"htu": INTEGRATION_TOKEN_URL, "nonce": nonce or token_nonce(key)})


def sign_orders_proof(key, token, **claims):
    return sign_dpop_proof(key, claims={
        "htm": "GET", "htu": ORDERS + "/orders",
        "ath": base64.urlsafe_b64encode(digest(token).digest()).rstrip(b"=").decode("ascii"),
        **claims,
    })


def sign_billing_proof(key, token, **claims):
    return sign_dpop_proof(key, claims={
        "htm": "GET", "htu": BILLING + "/invoices",
        "ath": base64.urlsafe_b64encode(digest(token).digest()).rstrip(b"=").decode("ascii"),
        **claims,
    })


def orders_nonce(key, token):
    headers, _ = call(ORDERS + "/orders", 401, headers={
        "Authorization": f"DPoP {token}", "DPoP": sign_orders_proof(key, token),
    })
    assert headers["WWW-Authenticate"] == 'DPoP error="use_dpop_nonce"'
    return headers["DPoP-Nonce"]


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


@pytest.fixture
def proof_key():
    return ECKey.generate_key("P-256")


def seed_grant(db, key, audience=ORDERS_AUDIENCE, scope="orders:read",
               client_id="integration-demo"):
    user_id, family_id, refresh_id = uuid4(), uuid4(), uuid4()
    issued = datetime.now(timezone.utc) - timedelta(seconds=1)
    expires = issued + timedelta(minutes=15)
    access = "tg_at_" + secrets.token_urlsafe(32)
    refresh_token = "tg_rt_" + secrets.token_urlsafe(32)
    with db.transaction():
        db.execute("INSERT INTO users (id) VALUES (%s)", (user_id,))
        db.execute(
            """INSERT INTO token_families
               (id, user_id, client_id, scopes, resources, created_at, expires_at, dpop_jkt)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
            (family_id, user_id, client_id, [scope], [audience], issued, expires, key.thumbprint()),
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


def test_refresh_rotation_and_family_revocation(db, proof_key):
    _, family, access, old_refresh = seed_grant(db, proof_key)
    tokens = refresh(old_refresh, 200, proof=sign_token_proof(proof_key))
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

    assert refresh(old_refresh, 400, proof=sign_token_proof(proof_key))["error"] == "invalid_grant"
    assert db.execute("SELECT revoke_reason FROM token_families WHERE id = %s", (family,)).fetchone() == (
        "refresh_token_reuse",
    )
    assert introspect(access) == {"active": False}
    assert introspect(tokens["access_token"]) == {"active": False}
    assert refresh(tokens["refresh_token"], 400, proof=sign_token_proof(proof_key))["error"] == "invalid_grant"


def test_expired_refresh_token_is_rejected(db, proof_key):
    _, family, _, refresh_token = seed_grant(db, proof_key)
    db.execute(
        "UPDATE refresh_tokens SET expires_at = issued_at + interval '1 microsecond' WHERE family_id = %s", (family,)
    )
    nonce = token_nonce(proof_key)
    assert refresh(refresh_token, 400, proof=sign_token_proof(proof_key, nonce=nonce))["error"] == "invalid_grant"


def test_introspection_rejects_bad_credentials_and_unknown_token():
    unknown = "tg_at_" + secrets.token_urlsafe(32)
    bad = base64.b64encode(b"orders-api:wrong-secret").decode("ascii")
    _, body = call(TG + "/introspect", 401, {"token": unknown},
                   {"Authorization": "Basic " + bad})
    assert json.loads(body)["error"] == "invalid_client"
    assert introspect(unknown) == {"active": False}


@pytest.mark.parametrize("policy_change", ["remove_scope", "disable_resource"])
def test_refresh_rejects_changed_resource_policy_without_consuming_token(db, proof_key, policy_change):
    _, family, _, refresh_token = seed_grant(db, proof_key)
    nonce = token_nonce(proof_key)
    try:
        if policy_change == "remove_scope":
            db.execute("UPDATE resource_servers SET allowed_scopes = '{}' WHERE client_id = 'orders-api'")
        else:
            db.execute("UPDATE resource_servers SET enabled = FALSE WHERE client_id = 'orders-api'")
        assert refresh(refresh_token, 400, proof=sign_token_proof(proof_key, nonce=nonce))["error"] == "invalid_grant"
        assert db.execute(
            "SELECT revoked_at, revoke_reason FROM token_families WHERE id = %s", (family,)
        ).fetchone() == (None, None)
        assert db.execute(
            "SELECT consumed_at FROM refresh_tokens WHERE token_hash = %s", (digest(refresh_token).digest(),)
        ).fetchone() == (None,)
    finally:
        db.execute("UPDATE resource_servers SET allowed_scopes = '{orders:read}', enabled = TRUE WHERE client_id = 'orders-api'")
    assert refresh(refresh_token, 200, proof=sign_token_proof(proof_key, nonce=nonce))["token_type"] == "DPoP"


def parallel_refresh_responses(token, proofs):
    request_count = len(proofs)
    start = Barrier(request_count, timeout=10)

    def submit_refresh(proof):
        start.wait()
        return refresh_response(token, proof=proof)

    with ThreadPoolExecutor(max_workers=request_count) as executor:
        return list(executor.map(submit_refresh, proofs))


def test_resource_servers_are_isolated_by_audience(db, proof_key):
    _, _, orders, _ = seed_grant(db, proof_key)
    _, _, billing, _ = seed_grant(db, proof_key, BILLING_AUDIENCE, "billing:read")
    assert introspect(orders)["aud"] == [ORDERS_AUDIENCE]
    assert introspect(billing, "billing-api", "integration-billing-only")["aud"] == [BILLING_AUDIENCE]
    assert introspect(orders, "billing-api", "integration-billing-only") == {"active": False}
    assert introspect(billing) == {"active": False}
    nonce = orders_nonce(proof_key, orders)
    call(ORDERS + "/orders", 200, headers={
        "Authorization": f"DPoP {orders}", "DPoP": sign_orders_proof(proof_key, orders, nonce=nonce),
    })
    call(ORDERS + "/orders", 401, headers={
        "Authorization": f"DPoP {billing}", "DPoP": sign_orders_proof(proof_key, billing),
    })


def test_introspection_only_exposes_callers_scopes(db, proof_key):
    user, family, token, _ = seed_grant(db, proof_key)
    scopes = ["openid", "profile", "orders:read", "billing:read"]
    audiences = [ORDERS_AUDIENCE, BILLING_AUDIENCE]
    db.execute("UPDATE token_families SET scopes = %s, resources = %s WHERE id = %s",
               (scopes, audiences, family))
    db.execute("UPDATE access_tokens SET scopes = %s, audiences = %s WHERE family_id = %s",
               (scopes, audiences, family))
    orders = introspect(token)
    billing = introspect(token, "billing-api", "integration-billing-only")
    assert orders["active"] is True and orders["scope"] == "orders:read"
    assert billing["active"] is True and billing["scope"] == "billing:read"
    assert orders["aud"] == [ORDERS_AUDIENCE]
    assert billing["aud"] == [BILLING_AUDIENCE]
    assert orders["sub"].startswith("rs_") and orders["sub"] != str(user)
    assert billing["sub"].startswith("rs_") and billing["sub"] != orders["sub"]
    assert introspect(token)["sub"] == orders["sub"]
    _, second_family, second_token, _ = seed_grant(db, proof_key)
    db.execute("UPDATE token_families SET user_id = %s WHERE id = %s", (user, second_family))
    assert introspect(second_token)["sub"] == orders["sub"]


def test_disabled_oauth_client_has_inactive_tokens_without_affecting_other_clients(db, proof_key):
    _, _, demo_token, demo_refresh = seed_grant(db, proof_key)
    _, _, second_token, _ = seed_grant(
        db, proof_key, BILLING_AUDIENCE, "billing:read", "integration-second"
    )
    assert introspect(demo_token)["active"] is True
    assert introspect(second_token, "billing-api", "integration-billing-only")["active"] is True
    nonce = token_nonce(proof_key)
    try:
        db.execute("UPDATE oauth_clients SET enabled = FALSE WHERE client_id = 'integration-demo'")
        assert introspect(demo_token) == {"active": False}
        assert introspect(second_token, "billing-api", "integration-billing-only")["active"] is True
        assert refresh(demo_refresh, 401, proof=sign_token_proof(proof_key, nonce=nonce))["error"] == "invalid_client"
    finally:
        db.execute("UPDATE oauth_clients SET enabled = TRUE WHERE client_id = 'integration-demo'")
    assert introspect(demo_token)["active"] is True


def test_resource_server_registry_changes_take_effect_without_restart(db, proof_key):
    assert db.execute(
        "SELECT 1 FROM schema_migrations WHERE version = '0004_resource_servers'"
    ).fetchone() == (1,)
    _, _, token, _ = seed_grant(db, proof_key)
    original = db.execute(
        "SELECT secret_hash, audience, dpop_enabled, enabled FROM resource_servers WHERE client_id = 'orders-api'"
    ).fetchone()
    assert original == (digest("integration-orders-only").digest(), ORDERS_AUDIENCE, True, True)

    def check_introspection(secret, status):
        credentials = base64.b64encode(f"orders-api:{secret}".encode()).decode()
        headers, body = call(TG + "/introspect", status, {"token": token}, {
            "Authorization": f"Basic {credentials}",
        })
        return json.loads(body)

    try:
        db.execute("UPDATE resource_servers SET enabled = FALSE WHERE client_id = 'orders-api'")
        assert check_introspection("integration-orders-only", 401)["error"] == "invalid_client"
        new_secret = secrets.token_urlsafe(32)
        db.execute(
            "UPDATE resource_servers SET enabled = TRUE, secret_hash = %s WHERE client_id = 'orders-api'",
            (digest(new_secret).digest(),),
        )
        assert check_introspection("integration-orders-only", 401)["error"] == "invalid_client"
        assert check_introspection(new_secret, 200)["active"] is True
    finally:
        db.execute(
            "UPDATE resource_servers SET secret_hash = %s, enabled = %s WHERE client_id = 'orders-api'",
            (original[0], original[3]),
        )


@pytest.mark.parametrize("audience", [
    "orders-api", "https://orders.example.test/#fragment", "https://orders.example.test/#",
    "https://", "http://[invalid", "https:relative-path",
])
def test_resource_registration_rejects_invalid_audience(db, audience):
    client_id = "invalid-" + secrets.token_hex(8)
    result = subprocess.run(
        [sys.executable, "/integration/register_resource_server.py", client_id,
         audience, "TEST_RESOURCE_SECRET", "--scope", "orders:read"],
        env={**os.environ, "TEST_RESOURCE_SECRET": "test-only-secret"},
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 2 and "Audience must be an absolute URI" in result.stderr
    assert db.execute("SELECT 1 FROM resource_servers WHERE client_id = %s", (client_id,)).fetchone() is None


def assert_cookie_cleared(headers, name):
    cookies = SimpleCookie()
    for value in headers.get_all("Set-Cookie", []):
        cookies.load(value)
    assert name in cookies
    assert cookies[name].value == ""
    assert cookies[name]["max-age"] == "0"


def demo_record(session_key, access, refresh_token, proof_key):
    key = base64.b64decode(os.environ["DEMO_SESSION_ENCRYPTION_KEY_B64"])
    iv = secrets.token_bytes(12)
    plaintext = json.dumps({
        "accessToken": access, "refreshToken": refresh_token,
        "dpopPrivateJwk": proof_key.as_dict(private=True),
    }).encode()
    sealed = AESGCM(key).encrypt(iv, plaintext, session_key.encode())
    return json.dumps({
        "version": 1,
        "iv": base64.urlsafe_b64encode(iv).decode(),
        "tag": base64.urlsafe_b64encode(sealed[-16:]).decode(),
        "ciphertext": base64.urlsafe_b64encode(sealed[:-16]).decode(),
    })


def test_logout_revokes_family_and_clears_both_sessions(db, proof_key):
    user, family, access, refresh_token = seed_grant(db, proof_key)
    guard_cookie, demo_cookie = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    guard_key = "tg:session:" + digest(guard_cookie).hexdigest()
    demo_key = "tg:demo:session:" + digest(demo_cookie).hexdigest()
    with Redis.from_url(os.environ["REDIS_URL"]) as redis:
        redis.set(guard_key, json.dumps({"user_id": str(user)}), ex=120)
        redis.set(demo_key, demo_record(demo_key, access, refresh_token, proof_key), ex=120)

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
        assert refresh(refresh_token, 400, proof=sign_token_proof(proof_key))["error"] == "invalid_grant"
        call(TG + "/logout", 400, form, guard_headers)
        call(callback, 400, headers=demo_headers)


@pytest.fixture
def browser(db):
    # Browser-flow tests each start without a prior approval from another test.
    db.execute("DELETE FROM consent_decisions WHERE client_id IN ('integration-demo', 'integration-second')")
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
    assert b"<strong>Integration Demo</strong> is requesting access" in page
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

    form = {
        "grant_type": "authorization_code", "client_id": "integration-demo",
        "code": query["code"][0], "redirect_uri": DEMO + "/callback",
        "code_verifier": secrets.token_urlsafe(32),
    }
    _, body = call(TG + "/token", 400, form, {"DPoP": sign_token_proof(key)})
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
        {"DPoP": sign_token_proof(key)},
    )
    assert json.loads(body)["error"] == "invalid_grant"


def test_prior_consent_skips_prompt_unless_forced_or_access_expands(browser, db):
    fields, state = consent_form(browser)
    first_callback, _ = submit_consent(browser, fields, state, "approved")
    call(first_callback, 303, opener=browser)
    before = db.execute(
        "SELECT count(*) FROM consent_decisions WHERE client_id = 'integration-demo'"
    ).fetchone()[0]

    headers, _ = call(DEMO + "/login", 302, opener=browser)
    headers, _ = call(headers["Location"], 303, opener=browser)
    assert headers["Location"].startswith(DEMO + "/callback?")
    assert "code" in parse_qs(urlsplit(headers["Location"]).query)
    call(headers["Location"], 303, opener=browser)
    assert db.execute(
        "SELECT count(*) FROM consent_decisions WHERE client_id = 'integration-demo'"
    ).fetchone()[0] == before

    headers, _ = call(DEMO + "/login", 302, opener=browser)
    parts = urlsplit(headers["Location"])
    forced_url = parts._replace(query=urlencode(parse_qsl(parts.query) + [("prompt", "consent")])).geturl()
    headers, _ = call(forced_url, 303, opener=browser)
    assert headers["Location"].startswith("/consent?")
    _, page = call(urljoin(TG, headers["Location"]), 200, opener=browser)
    fields = {}
    for field in ("request_id", "csrf_token"):
        match = re.search(fr'name="{field}" value="([A-Za-z0-9_-]+)"'.encode(), page)
        assert match is not None
        fields[field] = match[1].decode()
    forced_callback, _ = submit_consent(browser, fields, parse_qs(parts.query)["state"][0], "approved")
    call(forced_callback, 303, opener=browser)
    assert db.execute(
        "SELECT count(*) FROM consent_decisions WHERE client_id = 'integration-demo'"
    ).fetchone()[0] == before + 1

    headers, _ = call(DEMO + "/login", 302, opener=browser)
    parts = urlsplit(headers["Location"])
    params = parse_qsl(parts.query)
    params = [(key, value + " billing:read" if key == "scope" else value)
              for key, value in params]
    params.append(("resource", BILLING_AUDIENCE))
    expanded_url = parts._replace(query=urlencode(params)).geturl()
    headers, _ = call(expanded_url, 303, opener=browser)
    assert headers["Location"].startswith("/consent?")
    _, page = call(urljoin(TG, headers["Location"]), 200, opener=browser)
    assert b"billing:read" in page and BILLING_AUDIENCE.encode() in page


def test_denied_consent_returns_to_demo(browser):
    fields, state = consent_form(browser)
    callback, query = submit_consent(browser, fields, state, "denied")
    assert query.get("error") == ["access_denied"] and "code" not in query
    headers, _ = call(callback, 303, opener=browser)
    assert headers["Location"] == "/result"
    _, page = call(DEMO + "/result", 200, opener=browser)
    assert b"Authorization denied" in page


def test_authorize_requires_matching_resource_scopes():
    def authorize(scopes, resources):
        verifier = secrets.token_urlsafe(32)
        challenge = base64.urlsafe_b64encode(digest(verifier).digest()).rstrip(b"=").decode()
        params = [
            ("client_id", "integration-demo"), ("redirect_uri", DEMO + "/callback"),
            ("response_type", "code"), ("state", secrets.token_urlsafe(32)),
            ("scope", scopes), ("code_challenge", challenge),
            ("code_challenge_method", "S256"),
            ("dpop_jkt", ECKey.generate_key("P-256").thumbprint()),
            *(("resource", resource) for resource in resources),
        ]
        return request(TG + "/authorize?" + urlencode(params))

    for scopes, resources in (
        ("openid orders:read", [BILLING_AUDIENCE]),
        ("openid billing:read", [ORDERS_AUDIENCE]),
        ("openid orders:read", []),
    ):
        status, headers, body = authorize(scopes, resources)
        assert status == 400 and "Location" not in headers
        assert json.loads(body)["error"] == "invalid_scope"
    for scopes, resources in (
        ("openid orders:read", [ORDERS_AUDIENCE]),
        ("openid billing:read", [BILLING_AUDIENCE]),
        ("openid orders:read billing:read", [ORDERS_AUDIENCE, BILLING_AUDIENCE]),
        ("openid profile email", []),
    ):
        status, headers, _ = authorize(scopes, resources)
        assert status == 302 and headers["Location"].startswith("/login?")


def test_resource_scope_change_blocks_code_issue(browser, db):
    fields, _ = consent_form(browser)
    before = db.execute("SELECT count(*) FROM consent_decisions WHERE client_id = 'integration-demo'").fetchone()[0]
    try:
        db.execute("UPDATE resource_servers SET allowed_scopes = '{}' WHERE client_id = 'orders-api'")
        _, body = call(TG + "/consent", 400,
                       {**fields, "decision": "approved"},
                       {"Accept": "application/json"}, opener=browser)
        assert json.loads(body)["error"] == "invalid_scope"
        assert db.execute("SELECT count(*) FROM consent_decisions WHERE client_id = 'integration-demo'").fetchone()[0] == before
    finally:
        db.execute("UPDATE resource_servers SET allowed_scopes = '{orders:read}' WHERE client_id = 'orders-api'")


def test_resource_scope_change_blocks_code_exchange(browser, db):
    fields, state = consent_form(browser)
    _, query = submit_consent(browser, fields, state, "approved")
    with Redis.from_url(os.environ["REDIS_URL"]) as redis:
        pending = read_demo_record(redis, "tg:demo:oauth:" + digest(state).hexdigest())
    key = ECKey.import_key(pending["dpopPrivateJwk"])
    nonce = token_nonce(key)
    before = db.execute("SELECT count(*) FROM token_families WHERE client_id = 'integration-demo'").fetchone()[0]
    form = {
        "grant_type": "authorization_code", "client_id": "integration-demo",
        "code": query["code"][0], "redirect_uri": DEMO + "/callback",
        "code_verifier": pending["codeVerifier"],
    }
    try:
        db.execute("UPDATE resource_servers SET allowed_scopes = '{}' WHERE client_id = 'orders-api'")
        _, body = call(TG + "/token", 400, form,
                       {"DPoP": sign_token_proof(key, nonce=nonce)})
        assert json.loads(body)["error"] == "invalid_grant"
        assert db.execute("SELECT count(*) FROM token_families WHERE client_id = 'integration-demo'").fetchone()[0] == before
    finally:
        db.execute("UPDATE resource_servers SET allowed_scopes = '{orders:read}' WHERE client_id = 'orders-api'")


def test_registered_clients_are_isolated(browser, db):
    first, second = "integration-demo", "integration-second"
    first_uri = DEMO + "/callback"
    second_uri = "http://second-client.integration.test:5000/callback"
    key = ECKey.generate_key("P-256")
    verifier = secrets.token_urlsafe(32)
    challenge = base64.urlsafe_b64encode(digest(verifier).digest()).rstrip(b"=").decode()

    def auth(client_id, redirect_uri, scope, resource):
        return TG + "/authorize?" + urlencode({
            "client_id": client_id, "redirect_uri": redirect_uri,
            "response_type": "code", "scope": scope, "resource": resource,
            "state": secrets.token_urlsafe(32), "code_challenge": challenge,
            "code_challenge_method": "S256", "dpop_jkt": key.thumbprint(),
        })

    # Invalid redirect URIs are never used, even for a registered client.
    for client_id, wrong_uri, scope, resource in (
        (first, second_uri, "openid", ORDERS_AUDIENCE),
        (second, first_uri, "openid", BILLING_AUDIENCE),
        (first, "https://attacker.example/callback", "openid", ORDERS_AUDIENCE),
    ):
        headers, body = call(auth(client_id, wrong_uri, scope, resource), 400, opener=browser)
        assert "Location" not in headers
        assert json.loads(body)["error"] == "invalid_request"
    for scope, resource, expected in (
        ("orders:read", BILLING_AUDIENCE, "invalid_scope"),
        ("openid", ORDERS_AUDIENCE, "invalid_target"),
    ):
        headers, body = call(auth(second, second_uri, scope, resource), 400, opener=browser)
        assert "Location" not in headers
        assert json.loads(body)["error"] == expected

    # The first client completes its browser login, leaving a Token Guard session.
    fields, state = consent_form(browser)
    first_callback, first_query = submit_consent(browser, fields, state, "approved")
    with Redis.from_url(os.environ["REDIS_URL"]) as redis:
        pending = read_demo_record(redis, "tg:demo:oauth:" + digest(state).hexdigest())
    first_key = ECKey.import_key(pending["dpopPrivateJwk"])
    first_form = {
        "grant_type": "authorization_code", "client_id": first,
        "code": first_query["code"][0], "redirect_uri": first_uri,
        "code_verifier": pending["codeVerifier"],
    }
    _, body = call(TG + "/token", 400, {**first_form, "client_id": second},
                   {"DPoP": sign_token_proof(first_key)})
    assert json.loads(body)["error"] in {"invalid_grant", "invalid_dpop_proof"}
    call(first_callback, 303, opener=browser)
    assert db.execute("SELECT count(*) FROM token_families WHERE client_id = %s", (first,)).fetchone()[0] >= 1

    headers, _ = call(auth(second, second_uri, "openid profile billing:read", BILLING_AUDIENCE),
                      303, opener=browser)
    _, page = call(urljoin(TG, headers["Location"]), 200, opener=browser)
    assert b"billing:read" in page
    assert b"<strong>Billing Test App</strong> is requesting access" in page
    second_fields = {}
    for field in ("request_id", "csrf_token"):
        second_fields[field] = re.search(
            fr'name="{field}" value="([A-Za-z0-9_-]+)"'.encode(), page
        )[1].decode()
    _, body = call(TG + "/consent", 200,
                   {**second_fields, "decision": "approved"},
                   {"Accept": "application/json"}, opener=browser)
    second_callback = json.loads(body)["redirect_url"]
    assert second_callback.startswith(second_uri + "?")
    second_code = parse_qs(urlsplit(second_callback).query)["code"][0]
    second_form = {
        "grant_type": "authorization_code", "client_id": second,
        "code": second_code, "redirect_uri": second_uri, "code_verifier": verifier,
    }
    db.execute("UPDATE oauth_clients SET enabled = FALSE WHERE client_id = %s", (second,))
    try:
        headers, body = call(auth(second, second_uri, "openid", BILLING_AUDIENCE), 400,
                             opener=browser)
        assert "Location" not in headers and json.loads(body)["error"] == "unauthorized_client"
        _, body = call(TG + "/token", 401, second_form,
                       {"DPoP": sign_token_proof(key)})
        assert json.loads(body)["error"] == "invalid_client"
    finally:
        db.execute("UPDATE oauth_clients SET enabled = TRUE WHERE client_id = %s", (second,))
    db.execute("UPDATE oauth_clients SET redirect_uris = '{}' WHERE client_id = %s", (second,))
    try:
        _, body = call(TG + "/token", 400, second_form,
                       {"DPoP": sign_token_proof(key)})
        assert json.loads(body)["error"] == "invalid_grant"
    finally:
        db.execute("UPDATE oauth_clients SET redirect_uris = %s WHERE client_id = %s",
                   ([second_uri], second))
    for changed in ({"client_id": first}, {"redirect_uri": first_uri}):
        _, body = call(TG + "/token", 400, {**second_form, **changed},
                       {"DPoP": sign_token_proof(key)})
        assert json.loads(body)["error"] == "invalid_grant"
    _, body = call(TG + "/token", 200, second_form, {"DPoP": sign_token_proof(key)})
    result = json.loads(body)
    assert result["token_type"] == "DPoP" and result["access_token"] and result["refresh_token"]
    assert db.execute("SELECT count(*) FROM token_families WHERE client_id = %s", (second,)).fetchone()[0] >= 1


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
