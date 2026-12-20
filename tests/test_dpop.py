import asyncio
import base64
from collections import Counter
from dataclasses import replace
import hashlib
import json
import os
import secrets
import time
from urllib.parse import urlencode

from joserfc import jwt
from joserfc.jwk import ECKey
from psycopg.errors import CheckViolation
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
    DEMO, ORDERS, TG, browser, call, consent_form, db, digest, introspect, refresh,
    parallel_refresh_responses, seed_grant, submit_consent,
)


TOKEN_URL = "https://guard.example.test/token"
INTEGRATION_TOKEN_URL = "http://token-guard:3000/token"
ORDERS_URL = "https://orders.example.test/orders"


@pytest.fixture
def proof_key():
    return ECKey.generate_key("P-256")


def sign_proof(key, *, claims=None, headers=None, signer=None):
    return jwt.encode(
        {
            "typ": "dpop+jwt", "alg": "ES256", "jwk": key.as_dict(private=False),
            **(headers or {}),
        },
        {
            "jti": secrets.token_urlsafe(16), "iat": int(time.time()),
            "htm": "POST", "htu": TOKEN_URL,
            **(claims or {}),
        },
        signer or key,
    )


def sign_token_proof(key):
    return sign_proof(key, claims={"htu": INTEGRATION_TOKEN_URL})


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


def test_dpop_thumbprint_column_is_nullable_and_validated(db, proof_key):
    _, family, _, _ = seed_grant(db)
    select = "SELECT dpop_jkt FROM token_families WHERE id = %s"
    update = "UPDATE token_families SET dpop_jkt = %s WHERE id = %s"
    assert db.execute(select, (family,)).fetchone() == (None,)

    thumbprint = proof_key.thumbprint()
    db.execute(update, (thumbprint, family))
    assert db.execute(select, (family,)).fetchone() == (thumbprint,)

    with pytest.raises(CheckViolation):
        db.execute(update, ("invalid key thumbprint", family))


@pytest.mark.parametrize("thumbprints", [
    ("",),
    ("A" * 42 + "B",),
    ("A" * 43, "A" * 43),
])
def test_authorize_rejects_invalid_or_repeated_dpop_jkt(browser, thumbprints):
    headers, _ = call(DEMO + "/login", 302, opener=browser)
    query = urlencode([("dpop_jkt", value) for value in thumbprints])
    _, body = call(headers["Location"] + "&" + query, 400, opener=browser)
    assert json.loads(body)["error"] == "invalid_request"


def authorization_code_form(browser, *, thumbprint=None):
    parameters = {"dpop_jkt": thumbprint} if thumbprint is not None else ()
    fields, state = consent_form(browser, authorization_parameters=parameters)
    _, query = submit_consent(browser, fields, state, "approved")
    with Redis.from_url(os.environ["REDIS_URL"]) as redis:
        pending = json.loads(redis.get("tg:demo:oauth:" + digest(state).hexdigest()))
    return {
        "grant_type": "authorization_code", "client_id": "integration-demo",
        "code": query["code"][0], "redirect_uri": DEMO + "/callback",
        "code_verifier": pending["codeVerifier"],
    }


def test_bound_code_requires_matching_fresh_dpop_proof(browser, db, proof_key):
    form = authorization_code_form(browser, thumbprint=proof_key.thumbprint())

    _, body = call(TG + "/token", 400, form)
    assert json.loads(body)["error"] == "invalid_grant"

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
    assert refresh(tokens["refresh_token"], 400)["error"] == "invalid_grant"
    assert refresh(tokens["refresh_token"], 400, proof=fresh_proof)["error"] == "invalid_dpop_proof"
    assert introspect(tokens["access_token"]) == {"active": False}
    call(ORDERS + "/orders", 401, headers={"Authorization": f"Bearer {tokens['access_token']}"})


def test_valid_proof_binds_tokens_even_when_code_has_no_dpop_jkt(browser, proof_key):
    form = authorization_code_form(browser)
    proof = sign_token_proof(proof_key)
    _, body = call(TG + "/token", 200, form, {"DPoP": proof})
    assert json.loads(body)["token_type"] == "DPoP"


def issue_bound_refresh_token(browser, key):
    form = authorization_code_form(browser, thumbprint=key.thumbprint())
    _, body = call(TG + "/token", 200, form, {"DPoP": sign_token_proof(key)})
    return json.loads(body)["refresh_token"]


def test_dpop_refresh_requires_fresh_proof_from_bound_key(browser, proof_key):
    original = issue_bound_refresh_token(browser, proof_key)
    wrong_key = ECKey.generate_key("P-256")
    assert refresh(original, 400)["error"] == "invalid_grant"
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


def test_concurrent_dpop_refresh_allows_only_one_success(browser, db, proof_key):
    original = issue_bound_refresh_token(browser, proof_key)
    request_count = 100
    proofs = [sign_token_proof(proof_key) for _ in range(request_count)]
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
