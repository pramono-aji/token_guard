import asyncio
import base64
from collections import Counter
from dataclasses import replace
import hashlib
from http.client import HTTPConnection, RemoteDisconnected
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import secrets
from threading import Thread
import time
from urllib.parse import parse_qsl, urlencode

from joserfc.jwk import ECKey, OctKey
from psycopg.errors import CheckViolation, NotNullViolation
import pytest
from redis import Redis
from redis.asyncio import Redis as AsyncRedis

from dpop import (
    DPoPProofError,
    PROOF_REPLAY_TTL_SECONDS,
    claim_dpop_proof,
    validate_dpop_proof,
)
from test_integration import (
    BILLING, BILLING_AUDIENCE, DEMO, INTEGRATION_TOKEN_URL, ORDERS, ORDERS_AUDIENCE, TG, browser, call, consent_form,
    db, digest, introspect, orders_nonce, parallel_refresh_responses, proof_key, read_demo_record, refresh,
    replace_dpop_thumbprints, request, seed_grant, sign_billing_proof, sign_dpop_proof as sign_proof, sign_orders_proof,
    sign_token_proof, submit_consent, token_nonce,
)


TOKEN_URL = "https://guard.example.test/token"
ORDERS_URL = "https://orders.example.test/orders"


def test_dpop_proof_validates_request_and_computes_thumbprint(proof_key):
    signed = sign_proof(proof_key, claims={"htu": "HTTPS://GUARD.EXAMPLE.TEST:443/token"})
    proof = validate_dpop_proof([signed], method="POST", url=TOKEN_URL + "?query=yes")
    assert proof.thumbprint == proof_key.thumbprint()
    assert proof.jti


@pytest.mark.parametrize("header_values", [[], ["invalid"], ["proof", "proof"], ["a.b.c, a.b.c"]])
def test_dpop_rejects_missing_or_malformed_headers(header_values):
    with pytest.raises(DPoPProofError):
        validate_dpop_proof(header_values, method="POST", url=TOKEN_URL)


@pytest.mark.parametrize("claims", [
    {"htm": "GET"},
    {"htu": "https://guard.example.test/other"},
    {"htu": TOKEN_URL + "?query=yes"},
    {"jti": ""},
    {"iat": True},
])
def test_dpop_rejects_invalid_claims(proof_key, claims):
    signed = sign_proof(proof_key, claims=claims)
    with pytest.raises(DPoPProofError):
        validate_dpop_proof([signed], method="POST", url=TOKEN_URL)


@pytest.mark.parametrize("offset", [-120, 30])
def test_dpop_rejects_proofs_outside_acceptance_window(proof_key, offset):
    signed = sign_proof(proof_key, claims={"iat": int(time.time()) + offset})
    with pytest.raises(DPoPProofError, match="acceptance window"):
        validate_dpop_proof([signed], method="POST", url=TOKEN_URL)


def test_dpop_rejects_a_signature_from_another_key(proof_key):
    signed = sign_proof(proof_key, signer=ECKey.generate_key("P-256"))
    with pytest.raises(DPoPProofError, match="signature"):
        validate_dpop_proof([signed], method="POST", url=TOKEN_URL)


def test_dpop_rejects_unsigned_none_algorithm(proof_key):
    header = {"typ": "dpop+jwt", "alg": "none", "jwk": proof_key.as_dict(private=False)}
    encoded_header = base64.urlsafe_b64encode(json.dumps(header).encode("utf-8")).rstrip(b"=").decode("ascii")
    _, encoded_claims, _ = sign_proof(proof_key).split(".")
    unsigned = f"{encoded_header}.{encoded_claims}."

    with pytest.raises(DPoPProofError):
        validate_dpop_proof([unsigned], method="POST", url=TOKEN_URL)


def test_dpop_rejects_hs256_algorithm(proof_key):
    signed = sign_proof(proof_key, headers={"alg": "HS256"}, signer=OctKey.generate_key(256))

    with pytest.raises(DPoPProofError):
        validate_dpop_proof([signed], method="POST", url=TOKEN_URL)


def test_dpop_rejects_private_jwk_and_wrong_type(proof_key):
    for headers in ({"jwk": proof_key.as_dict(private=True)}, {"typ": "JWT"}):
        signed = sign_proof(proof_key, headers=headers)
        with pytest.raises(DPoPProofError):
            validate_dpop_proof([signed], method="POST", url=TOKEN_URL)


def test_dpop_checks_resource_token_hash_and_key_binding(proof_key):
    token = "tg_at_" + secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode("ascii")).digest()
    ath = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    claims = {"htm": "GET", "htu": ORDERS_URL, "ath": ath}
    signed = sign_proof(proof_key, claims=claims)
    options = {
        "method": "GET", "url": ORDERS_URL,
        "access_token": token, "expected_thumbprint": proof_key.thumbprint(),
    }
    assert validate_dpop_proof([signed], **options).thumbprint == proof_key.thumbprint()

    for mismatch in (
        {"access_token": "different-token"},
        {"expected_thumbprint": ECKey.generate_key("P-256").thumbprint()},
    ):
        with pytest.raises(DPoPProofError):
            validate_dpop_proof([signed], **(options | mismatch))


def test_dpop_replay_claim_is_atomic_and_scoped_to_receiver(proof_key):
    signed = sign_proof(proof_key)
    proof = validate_dpop_proof([signed], method="POST", url=TOKEN_URL)
    receiver = "dpop-test-" + secrets.token_hex(8)

    async def exercise_redis():
        async with AsyncRedis.from_url(os.environ["REDIS_URL"]) as redis:
            results = await asyncio.gather(
                *(claim_dpop_proof(redis, proof, receiver=receiver) for _ in range(10)),
                return_exceptions=True,
            )
            assert sum(result is None for result in results) == 1
            assert sum(isinstance(result, DPoPProofError) for result in results) == 9
            await claim_dpop_proof(redis, proof, receiver=receiver + "-other")
            expired_proof = replace(proof, expires_at=time.time() - 1)
            with pytest.raises(DPoPProofError, match="expired"):
                await claim_dpop_proof(redis, expired_proof, receiver=receiver + "-expired")

            jti_hash = hashlib.sha256(proof.jti.encode("utf-8")).hexdigest()
            key = f"tg:dpop:replay:{receiver}:{proof.thumbprint}:{jti_hash}"
            assert 0 < await redis.ttl(key) <= PROOF_REPLAY_TTL_SECONDS

    asyncio.run(exercise_redis())


def test_dpop_thumbprint_column_is_required_and_validated(db, proof_key):
    _, family, _, _ = seed_grant(db, proof_key)
    update = "UPDATE token_families SET dpop_jkt = %s WHERE id = %s"

    with pytest.raises(NotNullViolation):
        db.execute(update, (None, family))
    with pytest.raises(CheckViolation):
        db.execute(update, ("invalid key thumbprint", family))


@pytest.mark.parametrize("thumbprints", [
    (),
    ("",),
    ("A" * 42 + "B",),
    ("A" * 43, "A" * 43),
])
def test_authorize_requires_one_valid_dpop_jkt(browser, thumbprints):
    headers, _ = call(DEMO + "/login", 302, opener=browser)
    _, body = call(replace_dpop_thumbprints(headers["Location"], thumbprints), 400, opener=browser)
    assert json.loads(body)["error"] == "invalid_request"


def authorization_code_form(browser, *, thumbprint):
    fields, state = consent_form(browser, dpop_thumbprints=(thumbprint,))
    _, query = submit_consent(browser, fields, state, "approved")
    with Redis.from_url(os.environ["REDIS_URL"]) as redis:
        pending = read_demo_record(redis, "tg:demo:oauth:" + digest(state).hexdigest())
    return {
        "grant_type": "authorization_code", "client_id": "integration-demo",
        "code": query["code"][0], "redirect_uri": DEMO + "/callback",
        "code_verifier": pending["codeVerifier"],
    }


def test_bound_code_requires_matching_fresh_dpop_proof(browser, db, proof_key):
    form = authorization_code_form(browser, thumbprint=proof_key.thumbprint())

    _, body = call(TG + "/token", 400, form)
    assert json.loads(body)["error"] == "invalid_dpop_proof"

    wrong_key = ECKey.generate_key("P-256")
    wrong_proof = sign_token_proof(wrong_key)
    _, body = call(TG + "/token", 400, form, {"DPoP": wrong_proof})
    assert json.loads(body)["error"] == "invalid_grant"

    wrong_uri = sign_proof(proof_key, claims={"htu": TG + "/token"})
    _, body = call(TG + "/token", 400, form, {"DPoP": wrong_uri})
    assert json.loads(body)["error"] == "invalid_dpop_proof"

    first_proof = sign_token_proof(proof_key)
    wrong_verifier = {**form, "code_verifier": secrets.token_urlsafe(32)}
    _, body = call(TG + "/token", 400, wrong_verifier, {"DPoP": first_proof})
    assert json.loads(body)["error"] == "invalid_grant"
    _, body = call(TG + "/token", 400, form, {"DPoP": first_proof})
    assert json.loads(body)["error"] == "invalid_dpop_proof"

    fresh_proof = sign_token_proof(proof_key)
    _, body = call(TG + "/token", 200, form, {"DPoP": fresh_proof})
    tokens = json.loads(body)
    assert tokens["token_type"] == "DPoP"
    assert db.execute(
        """SELECT f.dpop_jkt
           FROM token_families AS f
           JOIN access_tokens AS a ON a.family_id = f.id
           JOIN refresh_tokens AS r ON r.family_id = f.id
           WHERE a.token_hash = %s AND r.token_hash = %s""",
        (digest(tokens["access_token"]).digest(), digest(tokens["refresh_token"]).digest()),
    ).fetchone() == (proof_key.thumbprint(),)

    unused_proof = sign_token_proof(proof_key)
    _, body = call(TG + "/token", 400, form, {"DPoP": unused_proof})
    assert json.loads(body)["error"] == "invalid_grant"
    assert refresh(tokens["refresh_token"], 400)["error"] == "invalid_dpop_proof"
    assert refresh(tokens["refresh_token"], 400, proof=fresh_proof)["error"] == "invalid_dpop_proof"


def test_token_code_nonce_challenge_leaves_code_available(browser, proof_key):
    form = authorization_code_form(browser, thumbprint=proof_key.thumbprint())
    headers, body = call(TG + "/token", 400, form, {
        "DPoP": sign_proof(proof_key, claims={"htu": INTEGRATION_TOKEN_URL}),
    })
    assert json.loads(body)["error"] == "use_dpop_nonce"
    assert headers["Cache-Control"] == "no-store"
    assert len(headers.get_all("DPoP-Nonce")) == 1
    with Redis.from_url(os.environ["REDIS_URL"]) as redis:
        assert redis.exists("tg:code:" + digest(form["code"]).hexdigest())
    proof = sign_token_proof(proof_key, nonce=headers["DPoP-Nonce"])
    _, body = call(TG + "/token", 200, form, {"DPoP": proof})
    assert json.loads(body)["token_type"] == "DPoP"


def test_dpop_policy_rejects_preexisting_unbound_authorization_code(browser, proof_key):
    form = authorization_code_form(browser, thumbprint=proof_key.thumbprint())
    code_key = "tg:code:" + digest(form["code"]).hexdigest()
    with Redis.from_url(os.environ["REDIS_URL"]) as redis:
        grant = json.loads(redis.get(code_key))
        del grant["dpop_jkt"]
        redis.set(code_key, json.dumps(grant), keepttl=True)

        _, body = call(TG + "/token", 400, form)
        assert json.loads(body)["error"] == "invalid_dpop_proof"
        _, body = call(TG + "/token", 400, form, {"DPoP": sign_token_proof(proof_key)})
        assert json.loads(body)["error"] == "invalid_grant"
        assert json.loads(redis.get(code_key)) == grant


def test_dpop_policy_rejects_approval_of_preexisting_unbound_request(browser):
    fields, _ = consent_form(browser)
    request_key = "tg:authz:" + fields["request_id"]
    with Redis.from_url(os.environ["REDIS_URL"]) as redis:
        pending = json.loads(redis.get(request_key))
        pending["dpop_jkt"] = None
        redis.set(request_key, json.dumps(pending), keepttl=True)

    _, body = call(TG + "/consent", 400, {**fields, "decision": "approved"}, opener=browser)
    result = json.loads(body)
    assert result["error"] == "invalid_request"
    assert "DPoP is required" in result["error_description"]


def issue_bound_tokens(browser, key):
    form = authorization_code_form(browser, thumbprint=key.thumbprint())
    _, body = call(TG + "/token", 200, form, {"DPoP": sign_token_proof(key)})
    return json.loads(body)


def test_refresh_nonce_challenges_leave_token_available_and_require_bound_nonce(browser, db, proof_key):
    original = issue_bound_tokens(browser, proof_key)["refresh_token"]
    retry_id = secrets.token_urlsafe(32)
    form = {"grant_type": "refresh_token", "client_id": "integration-demo", "refresh_token": original}
    headers, body = call(TG + "/token", 400, form, {
        "DPoP": sign_proof(proof_key, claims={"htu": INTEGRATION_TOKEN_URL}),
        "Idempotency-Key": retry_id,
    })
    assert json.loads(body)["error"] == "use_dpop_nonce"
    stale = headers["DPoP-Nonce"]
    nonce_key = "tg:dpop:nonce:token-guard:" + digest(stale).hexdigest()
    with Redis.from_url(os.environ["REDIS_URL"]) as redis:
        assert redis.get(nonce_key).decode() == proof_key.thumbprint()
        assert 0 < redis.ttl(nonce_key) <= 60
        redis.expire(nonce_key, 0)

    headers, body = call(TG + "/token", 400, form, {
        "DPoP": sign_token_proof(proof_key, nonce=stale), "Idempotency-Key": retry_id,
    })
    assert json.loads(body)["error"] == "use_dpop_nonce"
    nonce = headers["DPoP-Nonce"]
    assert nonce != stale

    _, body = call(TG + "/token", 400, form, {
        "DPoP": sign_token_proof(ECKey.generate_key("P-256"), nonce=nonce),
        "Idempotency-Key": retry_id,
    })
    assert json.loads(body)["error"] == "use_dpop_nonce"
    assert db.execute(
        """SELECT t.consumed_at, f.revoked_at
           FROM refresh_tokens AS t JOIN token_families AS f ON f.id = t.family_id
           WHERE t.token_hash = %s""",
        (digest(original).digest(),),
    ).fetchone() == (None, None)

    proof = sign_token_proof(proof_key, nonce=nonce)
    rotated = refresh(original, 200, proof=proof, retry_id=retry_id)
    assert rotated["refresh_token"] != original
    assert refresh(original, 400, proof=proof, retry_id=retry_id)["error"] == "invalid_dpop_proof"
    retried = refresh(original, 200, proof=sign_token_proof(proof_key, nonce=nonce), retry_id=retry_id)
    assert retried["refresh_token"] == rotated["refresh_token"]
    assert introspect(rotated["access_token"])["active"] is True


def test_dpop_refresh_requires_fresh_proof_from_bound_key(browser, proof_key):
    original = issue_bound_tokens(browser, proof_key)["refresh_token"]
    wrong_key = ECKey.generate_key("P-256")
    assert refresh(original, 400)["error"] == "invalid_dpop_proof"
    assert refresh(original, 400, proof=sign_token_proof(wrong_key))["error"] == "invalid_grant"

    proof = sign_token_proof(proof_key)
    rotated = refresh(original, 200, proof=proof)
    assert rotated["token_type"] == "DPoP"
    successor = rotated["refresh_token"]
    assert successor != original
    assert refresh(successor, 400, proof=proof)["error"] == "invalid_dpop_proof"

    # A proof from another key must not trigger reuse revocation of the family.
    assert refresh(original, 400, proof=sign_token_proof(wrong_key))["error"] == "invalid_grant"
    second_rotation = refresh(successor, 200, proof=sign_token_proof(proof_key))
    assert second_rotation["token_type"] == "DPoP"
    assert second_rotation["refresh_token"] != successor


def test_dpop_refresh_retry_recovers_dropped_response(browser, db, proof_key):
    original = issue_bound_tokens(browser, proof_key)["refresh_token"]
    retry_id = secrets.token_urlsafe(32)
    form = {"grant_type": "refresh_token", "client_id": "integration-demo", "refresh_token": original}
    forwarded = []

    class DropRefreshResponse(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"])).decode("ascii")
            forwarded.append(request(TG + "/token", dict(parse_qsl(body)), {
                "DPoP": self.headers["DPoP"], "Idempotency-Key": self.headers["Idempotency-Key"],
            }))
            self.close_connection = True

    first_proof = sign_token_proof(proof_key)
    with ThreadingHTTPServer(("127.0.0.1", 0), DropRefreshResponse) as proxy:
        runner = Thread(target=proxy.serve_forever, daemon=True)
        runner.start()
        client = HTTPConnection("127.0.0.1", proxy.server_port, timeout=8)
        try:
            client.request("POST", "/token", urlencode(form), {
                "Content-Type": "application/x-www-form-urlencoded",
                "DPoP": first_proof, "Idempotency-Key": retry_id,
            })
            with pytest.raises(RemoteDisconnected):
                client.getresponse()
        finally:
            client.close()
            proxy.shutdown()
            runner.join()

    (first_status, _, first_body), = forwarded
    assert first_status == 200
    issued = json.loads(first_body)
    assert refresh(original, 400, proof=first_proof, retry_id=retry_id)["error"] == "invalid_dpop_proof"
    recovered = refresh(original, 200, proof=sign_token_proof(proof_key), retry_id=retry_id)
    assert recovered["access_token"] == issued["access_token"]
    assert recovered["refresh_token"] == issued["refresh_token"]
    assert 0 < recovered["expires_in"] <= issued["expires_in"]
    assert introspect(recovered["access_token"])["active"] is True
    assert db.execute(
        """SELECT f.revoked_at, count(child.id)
           FROM refresh_tokens AS parent
           JOIN token_families AS f ON f.id = parent.family_id
           JOIN refresh_tokens AS child ON child.parent_id = parent.id
           WHERE parent.token_hash = %s
           GROUP BY f.id""",
        (digest(original).digest(),),
    ).fetchone() == (None, 1)

    cache_key = "tg:refresh:retry:" + digest(issued["refresh_token"]).hexdigest()
    with Redis.from_url(os.environ["REDIS_URL"]) as redis:
        assert 0 < redis.ttl(cache_key) <= 15
        encrypted = base64.b64decode(redis.get(cache_key))
        assert issued["refresh_token"].encode("ascii") not in encrypted

    refreshed = refresh(recovered["refresh_token"], 200, proof=sign_token_proof(proof_key))
    assert refreshed["refresh_token"] != recovered["refresh_token"]


@pytest.mark.parametrize("retry_condition", ["different_id", "outside_window"])
def test_dpop_refresh_reuse_outside_same_attempt_revokes_family(browser, db, proof_key, retry_condition):
    original = issue_bound_tokens(browser, proof_key)["refresh_token"]
    retry_id = secrets.token_urlsafe(32)
    issued = refresh(original, 200, proof=sign_token_proof(proof_key), retry_id=retry_id)
    if retry_condition == "different_id":
        retry_id = secrets.token_urlsafe(32)
    else:
        db.execute(
            """UPDATE refresh_tokens
               SET issued_at = issued_at - interval '1 minute',
                   consumed_at = consumed_at - interval '1 minute'
               WHERE token_hash = %s""",
            (digest(original).digest(),),
        )
    assert refresh(original, 400, proof=sign_token_proof(proof_key), retry_id=retry_id)["error"] == "invalid_grant"
    assert introspect(issued["access_token"]) == {"active": False}


def test_concurrent_dpop_refresh_allows_only_one_success(browser, db, proof_key):
    original = issue_bound_tokens(browser, proof_key)["refresh_token"]
    request_count = 100
    nonce = token_nonce(proof_key)
    proofs = [sign_token_proof(proof_key, nonce=nonce) for _ in range(request_count)]
    responses = parallel_refresh_responses(original, proofs)

    outcomes = Counter((status, body.get("error")) for status, body in responses)
    assert outcomes == {(200, None): 1, (400, "invalid_grant"): 99}
    winner, = (body for status, body in responses if status == 200)
    assert winner["token_type"] == "DPoP"
    assert db.execute(
        """SELECT f.dpop_jkt, f.revoke_reason, parent.consumed_at IS NOT NULL
           FROM refresh_tokens AS child
           JOIN token_families AS f ON f.id = child.family_id
           JOIN refresh_tokens AS parent ON parent.id = child.parent_id
           JOIN access_tokens AS a ON a.family_id = f.id
           WHERE child.token_hash = %s AND parent.token_hash = %s AND a.token_hash = %s""",
        (
            digest(winner["refresh_token"]).digest(),
            digest(original).digest(),
            digest(winner["access_token"]).digest(),
        ),
    ).fetchone() == (proof_key.thumbprint(), "refresh_token_reuse", True)
    assert refresh(winner["refresh_token"], 400, proof=sign_token_proof(proof_key))["error"] == "invalid_grant"


def test_orders_nonce_challenges_missing_expired_and_other_server_nonces(db, proof_key):
    _, _, token, _ = seed_grant(db, proof_key)
    authorization = {"Authorization": f"DPoP {token}"}
    first_proof = sign_orders_proof(proof_key, token)
    headers, _ = call(ORDERS + "/orders", 401, headers={
        **authorization, "DPoP": first_proof,
    })
    assert headers["WWW-Authenticate"] == 'DPoP error="use_dpop_nonce"'
    assert headers["Cache-Control"] == "no-store"
    assert len(headers.get_all("DPoP-Nonce")) == 1
    stale = headers["DPoP-Nonce"]
    nonce_key = "tg:dpop:nonce:orders-api:" + digest(stale).hexdigest()
    with Redis.from_url(os.environ["REDIS_URL"]) as redis:
        assert redis.get(nonce_key).decode() == proof_key.thumbprint()
        assert 0 < redis.ttl(nonce_key) <= 60
        redis.delete(nonce_key)

    headers, _ = call(ORDERS + "/orders", 401, headers={
        **authorization, "DPoP": sign_orders_proof(proof_key, token, nonce=stale),
    })
    assert headers["WWW-Authenticate"] == 'DPoP error="use_dpop_nonce"'
    current = headers["DPoP-Nonce"]
    assert current != stale

    token_guard_nonce = token_nonce(proof_key)
    headers, _ = call(ORDERS + "/orders", 401, headers={
        **authorization, "DPoP": sign_orders_proof(proof_key, token, nonce=token_guard_nonce),
    })
    assert headers["WWW-Authenticate"] == 'DPoP error="use_dpop_nonce"'

    other_key = ECKey.generate_key("P-256")
    _, _, other_token, _ = seed_grant(db, other_key)
    other_nonce = orders_nonce(other_key, other_token)
    headers, _ = call(ORDERS + "/orders", 401, headers={
        **authorization, "DPoP": sign_orders_proof(proof_key, token, nonce=other_nonce),
    })
    assert headers["WWW-Authenticate"] == 'DPoP error="use_dpop_nonce"'

    _, body = call(ORDERS + "/orders", 200, headers={
        **authorization, "DPoP": sign_orders_proof(proof_key, token, nonce=current),
    })
    assert json.loads(body)["orders"][0]["id"] == "ORD-1001"


def test_billing_api_isolates_audience_scope_nonce_and_replay(db, proof_key):
    _, _, orders_token, _ = seed_grant(db, proof_key)
    _, _, billing_token, _ = seed_grant(db, proof_key, BILLING_AUDIENCE, "billing:read")
    assert introspect(billing_token, "billing-api", "integration-billing-only")["active"] is True
    assert introspect(orders_token, "billing-api", "integration-billing-only") == {"active": False}

    billing_headers = {"Authorization": f"DPoP {billing_token}"}
    rejected, _ = call(BILLING + "/invoices", 401, headers={
        **billing_headers, "DPoP": sign_billing_proof(proof_key, billing_token),
    })
    assert rejected["WWW-Authenticate"] == 'DPoP error="use_dpop_nonce"'
    billing_nonce = rejected["DPoP-Nonce"]
    billing_nonce_key = "tg:dpop:nonce:billing-api:" + digest(billing_nonce).hexdigest()
    with Redis.from_url(os.environ["REDIS_URL"]) as redis:
        assert redis.get(billing_nonce_key).decode() == proof_key.thumbprint()
        assert not redis.exists("tg:dpop:nonce:orders-api:" + digest(billing_nonce).hexdigest())

    orders_nonce_value = orders_nonce(proof_key, orders_token)
    rejected, _ = call(BILLING + "/invoices", 401, headers={
        **billing_headers, "DPoP": sign_billing_proof(proof_key, billing_token, nonce=orders_nonce_value),
    })
    assert rejected["WWW-Authenticate"] == 'DPoP error="use_dpop_nonce"'
    rejected, _ = call(ORDERS + "/orders", 401, headers={
        "Authorization": f"DPoP {orders_token}",
        "DPoP": sign_orders_proof(proof_key, orders_token, nonce=billing_nonce),
    })
    assert rejected["WWW-Authenticate"] == 'DPoP error="use_dpop_nonce"'

    proof = sign_billing_proof(proof_key, billing_token, nonce=billing_nonce)
    _, body = call(BILLING + "/invoices", 200, headers={**billing_headers, "DPoP": proof})
    assert json.loads(body)["invoices"][0]["id"] == "INV-1001"
    rejected, _ = call(BILLING + "/invoices", 401, headers={**billing_headers, "DPoP": proof})
    assert rejected["WWW-Authenticate"] == 'DPoP error="invalid_dpop_proof"'

    rejected, _ = call(BILLING + "/invoices", 401, headers={
        "Authorization": f"DPoP {orders_token}",
        "DPoP": sign_billing_proof(proof_key, orders_token, nonce=billing_nonce),
    })
    assert rejected["WWW-Authenticate"] == 'DPoP error="invalid_token"'
    rejected, _ = call(ORDERS + "/orders", 401, headers={
        "Authorization": f"DPoP {billing_token}",
        "DPoP": sign_orders_proof(proof_key, billing_token, nonce=orders_nonce_value),
    })
    assert rejected["WWW-Authenticate"] == 'DPoP error="invalid_token"'

    _, _, limited_token, _ = seed_grant(db, proof_key, BILLING_AUDIENCE, "profile")
    rejected, _ = call(BILLING + "/invoices", 403, headers={
        "Authorization": f"DPoP {limited_token}",
        "DPoP": sign_billing_proof(proof_key, limited_token, nonce=billing_nonce),
    })
    assert rejected["WWW-Authenticate"] == 'DPoP error="insufficient_scope", scope="billing:read"'

    rejected, _ = call(BILLING + "/invoices", 401, headers={
        **billing_headers,
        "DPoP": sign_billing_proof(ECKey.generate_key("P-256"), billing_token, nonce=billing_nonce),
    })
    assert rejected["WWW-Authenticate"] == 'DPoP error="invalid_dpop_proof"'
    assert introspect(billing_token, "billing-api", "integration-billing-only")["active"] is True


def test_dpop_orders_accepts_fresh_proofs_until_family_revocation(browser, proof_key):
    tokens = issue_bound_tokens(browser, proof_key)
    access, original_refresh = tokens["access_token"], tokens["refresh_token"]
    details = introspect(access)
    assert details["active"] is True
    assert details["token_type"] == "DPoP"
    assert details["cnf"] == {"jkt": proof_key.thumbprint()}
    assert details["aud"] == [ORDERS_AUDIENCE]

    nonce = orders_nonce(proof_key, access)
    headers = {"Authorization": f"DPoP {access}", "DPoP": sign_orders_proof(proof_key, access, nonce=nonce)}
    _, body = call(ORDERS + "/orders", 200, headers=headers)
    assert json.loads(body)["orders"][0]["id"] == "ORD-1001"
    rejected, _ = call(ORDERS + "/orders", 401, headers=headers)
    assert rejected["WWW-Authenticate"] == 'DPoP error="invalid_dpop_proof"'

    rotated = refresh(original_refresh, 200, proof=sign_token_proof(proof_key))
    access = rotated["access_token"]
    assert introspect(access)["cnf"] == {"jkt": proof_key.thumbprint()}
    headers = {"Authorization": f"DPoP {access}", "DPoP": sign_orders_proof(proof_key, access, nonce=nonce)}
    call(ORDERS + "/orders", 200, headers=headers)

    assert refresh(original_refresh, 400, proof=sign_token_proof(proof_key))["error"] == "invalid_grant"
    assert introspect(access) == {"active": False}
    headers["DPoP"] = sign_orders_proof(proof_key, access, nonce=nonce)
    rejected, _ = call(ORDERS + "/orders", 401, headers=headers)
    assert rejected["WWW-Authenticate"] == 'DPoP error="invalid_token"'


def test_dpop_orders_rejects_bearer_scheme_and_invalid_proofs(browser, proof_key):
    token = issue_bound_tokens(browser, proof_key)["access_token"]
    bearer = {"Authorization": f"Bearer {token}"}
    rejected, _ = call(ORDERS + "/orders", 401, headers=bearer)
    assert rejected["WWW-Authenticate"] == 'DPoP error="invalid_token"'
    call(ORDERS + "/orders", 401, headers={**bearer, "DPoP": sign_orders_proof(proof_key, token)})

    nonce = orders_nonce(proof_key, token)
    headers = {"Authorization": f"DPoP {token}"}
    wrong_proofs = [
        {},
        {"DPoP": sign_orders_proof(ECKey.generate_key("P-256"), token, nonce=nonce)},
        {"DPoP": sign_orders_proof(proof_key, "another-token", nonce=nonce)},
        {"DPoP": sign_orders_proof(proof_key, token, htm="POST", nonce=nonce)},
        {"DPoP": sign_orders_proof(proof_key, token, htu=ORDERS + "/another-path", nonce=nonce)},
        {"DPoP": sign_orders_proof(proof_key, token, iat=int(time.time()) - 120, nonce=nonce)},
    ]
    for candidate in wrong_proofs:
        rejected, _ = call(ORDERS + "/orders", 401, headers={**headers, **candidate})
        assert rejected["WWW-Authenticate"] == 'DPoP error="invalid_dpop_proof"'
    call(ORDERS + "/orders", 200, headers={**headers, "DPoP": sign_orders_proof(proof_key, token, nonce=nonce)})


def test_orders_rejects_missing_and_unknown_tokens():
    _, body = call(ORDERS + "/orders", 401)
    assert json.loads(body)["detail"] == "DPoP access token required"
    unknown = "tg_at_" + secrets.token_urlsafe(32)
    headers, body = call(ORDERS + "/orders", 401,
                         headers={"Authorization": f"DPoP {unknown}"})
    assert headers["WWW-Authenticate"] == 'DPoP error="invalid_token"'
    assert json.loads(body)["detail"] == "Invalid access token"


@pytest.mark.parametrize(("expire_access_token", "expected_status"), [(False, 403), (True, 401)])
def test_dpop_orders_enforces_scope_and_expiry(db, proof_key, expire_access_token, expected_status):
    scope = "orders:read" if expire_access_token else "profile"
    _, family, token, _ = seed_grant(db, proof_key, scope=scope)
    nonce = orders_nonce(proof_key, token)
    if expire_access_token:
        db.execute(
            """UPDATE access_tokens SET expires_at = issued_at + interval '1 microsecond'
               WHERE family_id = %s""",
            (family,),
        )
        assert introspect(token) == {"active": False}
    headers = {"Authorization": f"DPoP {token}", "DPoP": sign_orders_proof(proof_key, token, nonce=nonce)}
    call(ORDERS + "/orders", expected_status, headers=headers)


def test_introspection_requires_audience_match_and_dpop_capable_resource_server(db, proof_key):
    _, _, token, _ = seed_grant(db, proof_key, audience="https://inventory.example.test")
    assert introspect(token, "inventory-api", "integration-inventory-only") == {"active": False}

    _, _, token, _ = seed_grant(db, proof_key, audience=BILLING_AUDIENCE)
    assert introspect(token) == {"active": False}
    details = introspect(token, "billing-api", "integration-billing-only")
    assert details["active"] is True
    assert details["token_type"] == "DPoP"
    assert details["cnf"] == {"jkt": proof_key.thumbprint()}
