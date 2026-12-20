"""Validate DPoP proofs and reserve their identifiers in Redis."""

import base64
from collections.abc import Sequence
from dataclasses import dataclass
import hashlib
import hmac
import re
import time
from urllib.parse import urlsplit

from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import ECKey, thumbprint as jwk_thumbprint
from joserfc.jws import CompactSignature
from redis.asyncio import Redis


PROOF_MAX_AGE_SECONDS = 60
PROOF_FUTURE_SKEW_SECONDS = 5
PROOF_REPLAY_TTL_SECONDS = PROOF_MAX_AGE_SECONDS + PROOF_FUTURE_SKEW_SECONDS
_COMPACT_JWT = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
# A 32-byte value encodes to 43 base64url characters with two zero padding bits.
_BASE64URL_32_BYTES = re.compile(r"[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]")


class DPoPProofError(ValueError):
    """The request did not present an acceptable DPoP proof."""


@dataclass(frozen=True)
class DPoPProof:
    thumbprint: str
    jti: str
    expires_at: float
    nonce: str | None = None


def is_thumbprint(value: object) -> bool:
    return isinstance(value, str) and _BASE64URL_32_BYTES.fullmatch(value) is not None


def _public_key(signature: CompactSignature) -> ECKey:
    headers = signature.headers()
    jwk = headers.get("jwk")
    if headers.get("typ") != "dpop+jwt" or headers.get("alg") != "ES256":
        raise DPoPProofError("Invalid DPoP proof type or algorithm")
    if (
        not isinstance(jwk, dict) or jwk.get("kty") != "EC" or jwk.get("crv") != "P-256"
        or "d" in jwk
        or any(
            not isinstance(jwk.get(name), str) or not _BASE64URL_32_BYTES.fullmatch(jwk[name])
            for name in ("x", "y")
        )
    ):
        raise DPoPProofError("DPoP requires a public P-256 JWK")
    return ECKey.import_key({name: jwk[name] for name in ("kty", "crv", "x", "y")})


def _http_target(url: str) -> tuple[str, str, int, str]:
    if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in url) or "\\" in url:
        raise DPoPProofError("Invalid DPoP target URI")
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise DPoPProofError("Invalid DPoP target URI") from None
    if parts.scheme not in {"http", "https"} or not host or parts.username is not None:
        raise DPoPProofError("Invalid DPoP target URI")
    if port is None:
        port = 443 if parts.scheme == "https" else 80
    return parts.scheme, host, port, parts.path or "/"


def validate_dpop_proof(
    header_values: Sequence[str],
    *,
    method: str,
    url: str,
    access_token: str | None = None,
    expected_thumbprint: str | None = None,
) -> DPoPProof:
    """Validate all header values against a trusted request method and URL.

    Pass the access token and its bound thumbprint together for resource requests.
    Claim the returned proof in Redis before accepting the operation.
    """
    if access_token is not None and expected_thumbprint is None:
        raise ValueError("Resource proof validation requires a bound thumbprint")
    if len(header_values) != 1:
        raise DPoPProofError("Expected exactly one DPoP proof")
    encoded = header_values[0]
    if len(encoded) > 4096 or not _COMPACT_JWT.fullmatch(encoded):
        raise DPoPProofError("Invalid DPoP proof format")
    try:
        token = jwt.decode(encoded, _public_key, algorithms=["ES256"])
    except DPoPProofError:
        raise
    except (JoseError, ValueError, TypeError, AttributeError, KeyError, RecursionError):
        raise DPoPProofError("Invalid DPoP proof signature or format") from None

    claims = token.claims
    if not isinstance(claims, dict):
        raise DPoPProofError("Invalid DPoP proof claims")
    jti, issued_at, target = (claims.get(name) for name in ("jti", "iat", "htu"))
    if not isinstance(jti, str) or not 1 <= len(jti) <= 256:
        raise DPoPProofError("Invalid DPoP proof identifier")
    try:
        jti.encode("utf-8")
    except UnicodeError:
        raise DPoPProofError("Invalid DPoP proof identifier") from None
    now = time.time()
    if (
        type(issued_at) not in (int, float)
        or not now - PROOF_MAX_AGE_SECONDS < issued_at <= now + PROOF_FUTURE_SKEW_SECONDS
    ):
        raise DPoPProofError("DPoP proof issued outside the acceptance window")
    if claims.get("htm") != method:
        raise DPoPProofError("DPoP proof method does not match")
    if (
        not isinstance(target, str) or "?" in target or "#" in target
        or _http_target(target) != _http_target(url)
    ):
        raise DPoPProofError("DPoP proof URI does not match")

    thumbprint = jwk_thumbprint(token.header["jwk"])
    if expected_thumbprint is not None and (
        not is_thumbprint(expected_thumbprint)
        or not hmac.compare_digest(thumbprint, expected_thumbprint)
    ):
        raise DPoPProofError("DPoP proof key does not match the binding")
    if access_token is not None:
        if not access_token.isascii():
            raise DPoPProofError("Invalid access token encoding")
        digest = hashlib.sha256(access_token.encode("ascii")).digest()
        expected_hash = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        token_hash = claims.get("ath")
        if (
            not isinstance(token_hash, str) or not _BASE64URL_32_BYTES.fullmatch(token_hash)
            or not hmac.compare_digest(token_hash, expected_hash)
        ):
            raise DPoPProofError("DPoP proof access token hash does not match")
    nonce = claims.get("nonce")
    return DPoPProof(
        thumbprint=thumbprint, jti=jti, expires_at=issued_at + PROOF_MAX_AGE_SECONDS,
        nonce=nonce if isinstance(nonce, str) else None,
    )


async def claim_dpop_proof(redis: Redis, proof: DPoPProof, *, receiver: str) -> None:
    """Accept a proof ID once for a server-configured receiver and signing key."""
    if time.time() >= proof.expires_at:
        raise DPoPProofError("DPoP proof expired before replay check")
    identifier_hash = hashlib.sha256(proof.jti.encode("utf-8")).hexdigest()
    key = f"tg:dpop:replay:{receiver}:{proof.thumbprint}:{identifier_hash}"
    if not await redis.set(key, "1", nx=True, ex=PROOF_REPLAY_TTL_SECONDS):
        raise DPoPProofError("DPoP proof was already used")
    if time.time() >= proof.expires_at:
        raise DPoPProofError("DPoP proof expired during replay check")
