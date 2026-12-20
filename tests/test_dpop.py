import asyncio
import base64
from dataclasses import replace
import hashlib
import os
import secrets
import time

from joserfc import jwt
from joserfc.jwk import ECKey
from psycopg.errors import CheckViolation
import pytest
from redis.asyncio import Redis

from dpop import (
    DPoPProofError,
    PROOF_REPLAY_TTL_SECONDS,
    claim_dpop_proof,
    validate_dpop_proof,
)
from test_integration import db, seed_grant


TOKEN_URL = "https://guard.example.test/token"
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
        async with Redis.from_url(os.environ["REDIS_URL"]) as redis:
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
