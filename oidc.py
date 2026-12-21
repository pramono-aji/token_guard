import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import lru_cache
import hashlib
import hmac
import json
import os
import secrets
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request as URLRequest, urlopen
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import Request, Response
from fastapi.responses import JSONResponse, RedirectResponse
from joserfc import jwt
from joserfc.jwk import KeySet, RSAKey
import psycopg
from redis import Redis as SyncRedis
from redis.asyncio import Redis
from redis.exceptions import RedisError

import dpop


DATABASE_URL = os.environ.get("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL must be configured")
GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_OIDC_CLIENT_ID", "")
GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_OIDC_CLIENT_SECRET", "")
GOOGLE_REDIRECT_URI = os.environ.get("GOOGLE_OIDC_REDIRECT_URI", "http://localhost:3000/oidc/callback")
GOOGLE_AUTHORIZATION_ENDPOINT = os.environ.get("GOOGLE_AUTHORIZATION_ENDPOINT", "https://accounts.google.com/o/oauth2/v2/auth")
GOOGLE_OIDC_SCOPE = os.environ.get("GOOGLE_OIDC_SCOPE", "openid email profile")
OIDC_TRANSACTION_TTL_SECONDS = int(os.environ.get("OIDC_TRANSACTION_TTL_SECONDS", "300"))
OIDC_STATE_COOKIE = os.environ.get("OIDC_STATE_COOKIE", "tg_oidc_state")
GOOGLE_OIDC_DISCOVERY_URL = os.environ.get("GOOGLE_OIDC_DISCOVERY_URL", "https://accounts.google.com/.well-known/openid-configuration")
GOOGLE_HTTP_TIMEOUT_SECONDS = int(os.environ.get("GOOGLE_HTTP_TIMEOUT_SECONDS", "10"))
TOKEN_GUARD_SESSION_TTL_SECONDS = int(os.environ.get("TOKEN_GUARD_SESSION_TTL_SECONDS", "28800"))
TOKEN_GUARD_SESSION_COOKIE = os.environ.get("TOKEN_GUARD_SESSION_COOKIE", "tg_session")
TOKEN_GUARD_AUTHZ_FLOW_COOKIE = os.environ.get("TOKEN_GUARD_AUTHZ_FLOW_COOKIE", "tg_authz_flow")
TOKEN_GUARD_PRIVATE_KEY_B64 = os.environ.get("TOKEN_GUARD_PRIVATE_KEY_B64", "")
TOKEN_GUARD_KEY_ID = os.environ.get("TOKEN_GUARD_KEY_ID", "")
TOKEN_GUARD_ISSUER = os.environ.get("TOKEN_GUARD_ISSUER", "http://localhost:3000")
DPOP_TOKEN_ENDPOINT_URL = os.environ.get("DPOP_TOKEN_ENDPOINT_URL") or (
    TOKEN_GUARD_ISSUER.rstrip("/") + "/token"
)
ACCESS_TOKEN_TTL_SECONDS = int(os.environ.get("ACCESS_TOKEN_TTL_SECONDS", "900"))
ID_TOKEN_TTL_SECONDS = int(os.environ.get("ID_TOKEN_TTL_SECONDS", "900"))
REFRESH_TOKEN_TTL_SECONDS = int(os.environ.get("REFRESH_TOKEN_TTL_SECONDS", "604800"))
TOKEN_FAMILY_TTL_SECONDS = int(os.environ.get("TOKEN_FAMILY_TTL_SECONDS", "2592000"))
IDENTITY_SCOPES = frozenset({"openid", "profile", "email"})
REFRESH_RETRY_GRACE_SECONDS = 15
DPOP_TOKEN_NONCE_TTL_SECONDS = 60
@lru_cache(maxsize=1)
def pairwise_subject_key() -> bytes:
    encoded = os.environ.get("PAIRWISE_SUBJECT_KEY_B64", "")
    try:
        key = base64.b64decode(encoded, validate=True)
    except ValueError as error:
        raise RuntimeError("PAIRWISE_SUBJECT_KEY_B64 must be base64-encoded") from error
    if len(key) != 32:
        raise RuntimeError("PAIRWISE_SUBJECT_KEY_B64 must contain 32 bytes")
    return key


def pairwise_resource_subject(user_id: UUID, audience: str) -> str:
    audience_bytes = audience.encode("utf-8")
    message = len(audience_bytes).to_bytes(4, "big") + audience_bytes + user_id.bytes
    digest = hmac.new(pairwise_subject_key(), message, hashlib.sha256).digest()
    return "rs_" + base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


@dataclass(frozen=True)
class ResourceServer:
    client_id: str
    audience: str
    dpop_enabled: bool
    allowed_scopes: frozenset[str]


def resource_scopes_permitted(
    scopes: list[str], resources: list[str], connection: psycopg.Connection | None = None
) -> bool:
    """Require each API scope to belong to a requested, enabled resource."""
    if connection is None:
        with psycopg.connect(DATABASE_URL, connect_timeout=10) as own_connection:
            return resource_scopes_permitted(scopes, resources, own_connection)
    rows = connection.execute(
        """SELECT audience, allowed_scopes FROM resource_servers
           WHERE enabled AND audience = ANY(%s) FOR SHARE""",
        (resources,),
    ).fetchall()
    if len(rows) != len(set(resources)):
        return False
    api_scopes = set(scopes) - IDENTITY_SCOPES
    allowed = set().union(*(row[1] for row in rows))
    return api_scopes.issubset(allowed)


def authenticate_resource_server(authorization: str) -> ResourceServer | None:
    parts = authorization.split()
    if len(parts) != 2 or parts[0].lower() != "basic":
        return None
    try:
        credentials = base64.b64decode(parts[1], validate=True)
    except ValueError:
        return None
    caller, separator, secret = credentials.partition(b":")
    if not separator or not caller or len(caller) > 256 or len(secret) > 1024:
        return None
    try:
        client_id = caller.decode("utf-8")
    except UnicodeError:
        return None
    with psycopg.connect(DATABASE_URL, connect_timeout=10) as connection:
        row = connection.execute(
            """SELECT secret_hash, audience, dpop_enabled, allowed_scopes FROM resource_servers
               WHERE client_id = %s AND enabled""", (client_id,),
        ).fetchone()
    if row is None or not hmac.compare_digest(hashlib.sha256(secret).digest(), bytes(row[0])):
        return None
    return ResourceServer(client_id, row[1], row[2], frozenset(row[3]))


def introspect_access_token(token: str, resource_server: ResourceServer) -> dict[str, object]:
    if not resource_server.dpop_enabled:
        return {"active": False}
    token_hash = hashlib.sha256(token.encode("utf-8")).digest()
    with psycopg.connect(DATABASE_URL, connect_timeout=10) as connection:
        row = connection.execute(
            """
            SELECT f.user_id, f.client_id, a.scopes, a.expires_at, f.dpop_jkt
            FROM access_tokens AS a
            JOIN token_families AS f ON f.id = a.family_id
            JOIN oauth_clients AS c ON c.client_id = f.client_id
            WHERE a.token_hash = %s
              AND c.enabled
              AND %s = ANY(a.audiences)
              AND a.issued_at <= statement_timestamp()
              AND a.expires_at > statement_timestamp()
              AND f.expires_at > statement_timestamp()
              AND f.revoked_at IS NULL
              AND f.dpop_jkt IS NOT NULL
            """,
            (token_hash, resource_server.audience),
        ).fetchone()
    if row is None:
        return {"active": False}
    user_id, client_id, scopes, expires_at, dpop_jkt = row
    return {
        "active": True,
        "sub": pairwise_resource_subject(user_id, resource_server.audience),
        "client_id": client_id,
        "scope": " ".join(scope for scope in scopes if scope in resource_server.allowed_scopes),
        "aud": [resource_server.audience],
        "exp": int(expires_at.timestamp()),
        "token_type": "DPoP",
        "cnf": {"jkt": dpop_jkt},
    }


def revoke_logout_family(refresh_hash: bytes, client_id: str, user_id: str | None) -> bool:
    with psycopg.connect(DATABASE_URL, connect_timeout=10) as connection:
        row = connection.execute(
            """
            UPDATE token_families AS f
            SET revoked_at = COALESCE(f.revoked_at, statement_timestamp()),
                revoke_reason = COALESCE(f.revoke_reason, 'logout')
            FROM refresh_tokens AS t
            WHERE t.family_id = f.id AND t.token_hash = %s AND f.client_id = %s
              AND (%s::uuid IS NULL OR f.user_id = %s::uuid)
            RETURNING f.id
            """,
            (refresh_hash, client_id, user_id, user_id),
        ).fetchone()
    return row is not None


async def get_session_user_id(request: Request, redis: Redis) -> str | None:
    session_cookie = request.cookies.get(TOKEN_GUARD_SESSION_COOKIE)
    if not session_cookie:
        return None
    session_key = hashlib.sha256(session_cookie.encode("ascii", errors="ignore")).hexdigest()
    session_json = await redis.get(f"tg:session:{session_key}")
    if not session_json:
        return None
    try:
        session = json.loads(session_json)
    except json.JSONDecodeError:
        return None
    user_id = session.get("user_id") if isinstance(session, dict) else None
    return user_id if isinstance(user_id, str) and user_id else None


def authorization_error(
    error: str, description: str, status_code: int = 400
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"error": error, "error_description": description},
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


def oauth_token_error(error: str, description: str, status_code: int = 400) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"error": error, "error_description": description},
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


class DPoPNonceRequired(Exception):
    def __init__(self, nonce: str):
        super().__init__("A current DPoP nonce is required")
        self.nonce = nonce


def dpop_nonce_challenge(nonce: str) -> JSONResponse:
    response = oauth_token_error("use_dpop_nonce", "A current DPoP nonce is required")
    response.headers["DPoP-Nonce"] = nonce
    return response


def _token_nonce_key(nonce: str) -> str:
    return f"tg:dpop:nonce:token-guard:{hashlib.sha256(nonce.encode('ascii')).hexdigest()}"


async def token_proof_thumbprint(
    redis: Redis, proof_headers: list[str], method: str,
) -> str:
    proof = dpop.validate_dpop_proof(proof_headers, method=method, url=DPOP_TOKEN_ENDPOINT_URL)
    nonce = proof.nonce
    owner = await redis.get(_token_nonce_key(nonce)) if nonce and len(nonce) == 43 and nonce.isascii() else None
    if owner != proof.thumbprint:
        nonce = secrets.token_urlsafe(32)
        if not await redis.set(_token_nonce_key(nonce), proof.thumbprint, nx=True, ex=DPOP_TOKEN_NONCE_TTL_SECONDS):
            raise RedisError("Could not store the DPoP nonce")
        raise DPoPNonceRequired(nonce)
    await dpop.claim_dpop_proof(redis, proof, receiver="token-guard")
    return proof.thumbprint


async def consume_authorization_code(
    redis: Redis, code: str, client_id: str, redirect_uri: str, code_verifier: str,
    *, proof_thumbprint: str,
) -> dict[str, object] | None:
    """Verify code bindings and PKCE, consuming the code atomically on success."""
    if not code or any(
        char not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
        for char in code
    ):
        return None
    if not (43 <= len(code_verifier) <= 128) or any(
        char not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
        for char in code_verifier
    ):
        return None
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(code_verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")
    code_hash = hashlib.sha256(code.encode("ascii")).hexdigest()
    key = f"tg:code:{code_hash}"
    script = """
    local value = redis.call('GET', KEYS[1])
    if not value then return false end
    local ok, payload = pcall(cjson.decode, value)
    if not ok or type(payload) ~= 'table' then return false end
    if payload.client_id ~= ARGV[1] or payload.redirect_uri ~= ARGV[2]
       or payload.code_challenge ~= ARGV[3]
       or payload.code_challenge_method ~= 'S256'
       or payload.dpop_jkt ~= ARGV[4] then return false end
    redis.call('DEL', KEYS[1])
    return value
    """
    value = await redis.eval(
        script, 1, key, client_id, redirect_uri, challenge, proof_thumbprint,
    )
    if not value:
        return None
    try:
        payload = json.loads(value)
    except (TypeError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


@lru_cache(maxsize=1)
def token_signing_key() -> RSAKey:
    if not TOKEN_GUARD_PRIVATE_KEY_B64 or not TOKEN_GUARD_KEY_ID:
        raise ValueError("Token Guard signing key is not configured")
    try:
        pem = base64.b64decode(TOKEN_GUARD_PRIVATE_KEY_B64, validate=True)
    except ValueError:
        raise ValueError("Token Guard signing key is invalid") from None
    return RSAKey.import_key(
        pem,
        parameters={"kid": TOKEN_GUARD_KEY_ID, "use": "sig", "alg": "RS256"},
    )


def public_jwks() -> dict[str, list[dict[str, object]]]:
    return {"keys": [token_signing_key().as_dict(private=False)]}


def authorization_server_metadata() -> dict[str, object]:
    base_url = TOKEN_GUARD_ISSUER.rstrip("/")
    return {
        "issuer": TOKEN_GUARD_ISSUER,
        "authorization_endpoint": base_url + "/authorize",
        "token_endpoint": base_url + "/token",
        "jwks_uri": base_url + "/.well-known/jwks.json",
        "introspection_endpoint": base_url + "/introspect",
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none"],
        "introspection_endpoint_auth_methods_supported": ["client_secret_basic"],
        "code_challenge_methods_supported": ["S256"],
        "dpop_signing_alg_values_supported": ["ES256"],
    }


def issue_jwt(claims: dict[str, object], token_type: str) -> str:
    key = token_signing_key()
    return jwt.encode(
        {"alg": "RS256", "typ": token_type, "kid": TOKEN_GUARD_KEY_ID},
        claims,
        key,
    )


def store_initial_token_grant(
    *,
    user_id: str,
    client_id: str,
    scopes: list[str],
    resources: list[str],
    audiences: list[str],
    issued_at: int,
    access_expires_at: int,
    dpop_jkt: str,
) -> tuple[str, str, int]:
    family_id = uuid4()
    created_at = datetime.fromtimestamp(issued_at, timezone.utc)
    family_expires_at = created_at + timedelta(seconds=TOKEN_FAMILY_TTL_SECONDS)

    with psycopg.connect(DATABASE_URL, connect_timeout=10) as connection:
        connection.execute(
            """
            INSERT INTO token_families
                (id, user_id, client_id, scopes, resources, created_at, expires_at, dpop_jkt)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (family_id, UUID(user_id), client_id, scopes, resources, created_at, family_expires_at, dpop_jkt),
        )
        return _insert_token_pair(
            connection,
            family_id=family_id,
            scopes=scopes,
            audiences=audiences,
            issued_at=created_at,
            family_expires_at=family_expires_at,
            access_expires_at=datetime.fromtimestamp(access_expires_at, timezone.utc),
        )


def _insert_token_pair(
    connection: psycopg.Connection,
    *,
    family_id: UUID,
    scopes: list[str],
    audiences: list[str],
    issued_at: datetime,
    family_expires_at: datetime,
    access_expires_at: datetime,
    parent_id: UUID | None = None,
) -> tuple[str, str, int]:
    access_token = "tg_at_" + secrets.token_urlsafe(32)
    refresh_token = "tg_rt_" + secrets.token_urlsafe(32)
    refresh_expires_at = min(
        issued_at + timedelta(seconds=REFRESH_TOKEN_TTL_SECONDS),
        family_expires_at,
    )
    connection.execute(
        """
        INSERT INTO refresh_tokens (id, family_id, parent_id, token_hash, issued_at, expires_at)
        VALUES (%s, %s, %s, %s, %s, %s)
        """,
        (uuid4(), family_id, parent_id, hashlib.sha256(refresh_token.encode("ascii")).digest(),
         issued_at, refresh_expires_at),
    )
    connection.execute(
        """
        INSERT INTO access_tokens (token_hash, family_id, scopes, audiences, issued_at, expires_at)
        VALUES (%s, %s, %s, %s, %s, %s)
        """,
        (hashlib.sha256(access_token.encode("ascii")).digest(), family_id, scopes, audiences,
         issued_at, access_expires_at),
    )
    return access_token, refresh_token, int(refresh_expires_at.timestamp())


class InvalidRefreshScope(ValueError):
    pass


class RefreshRetryUnavailable(ValueError):
    pass


@lru_cache(maxsize=1)
def _refresh_retry_cipher() -> AESGCM:
    try:
        key = base64.b64decode(os.environ.get("REFRESH_RETRY_ENCRYPTION_KEY_B64", ""), validate=True)
    except ValueError:
        raise RefreshRetryUnavailable("Invalid refresh retry encryption key") from None
    if len(key) != 32:
        raise RefreshRetryUnavailable("Refresh retry requires a 32-byte encryption key")
    return AESGCM(key)


def _refresh_retry_key(successor_hash: bytes) -> str:
    return f"tg:refresh:retry:{successor_hash.hex()}"


def _load_refresh_retry(cache: SyncRedis, key: str) -> dict | None:
    encrypted = cache.get(key)
    if encrypted is None:
        return None
    try:
        envelope = base64.b64decode(encrypted, validate=True)
        return json.loads(_refresh_retry_cipher().decrypt(envelope[:12], envelope[12:], key.encode("ascii")))
    except (InvalidTag, ValueError):
        raise RefreshRetryUnavailable("Could not read the cached refresh response") from None


def _store_refresh_retry(cache: SyncRedis, key: str, payload: dict) -> None:
    nonce = secrets.token_bytes(12)
    ciphertext = _refresh_retry_cipher().encrypt(nonce, json.dumps(payload).encode(), key.encode("ascii"))
    # A cache record is only usable once the matching successor commits in PostgreSQL.
    if not cache.set(key, base64.b64encode(nonce + ciphertext), ex=REFRESH_RETRY_GRACE_SECONDS):
        raise RefreshRetryUnavailable("Could not cache the refresh response")


def rotate_refresh_token(
    client_id: str, refresh_token: str, requested_scopes: list[str],
    *, proof_thumbprint: str, retry_id: str | None, retry_cache: SyncRedis,
    allowed_scopes: frozenset[str], allowed_resources: frozenset[str],
) -> dict[str, object] | None:
    token_hash = hashlib.sha256(refresh_token.encode("utf-8")).digest()
    retry_id_hash = hashlib.sha256(retry_id.encode("ascii")).hexdigest() if retry_id else None
    with psycopg.connect(DATABASE_URL, connect_timeout=10) as connection:
        # Lock the family first, then read the token state after acquiring the lock.
        family = connection.execute(
            """
            SELECT f.id, f.scopes, f.resources, f.expires_at, f.revoked_at, f.dpop_jkt
            FROM token_families AS f
            JOIN refresh_tokens AS t ON t.family_id = f.id
            WHERE t.token_hash = %s AND f.client_id = %s
            FOR UPDATE OF f
            """,
            (token_hash, client_id),
        ).fetchone()
        if family is None:
            return None
        family_id, scopes, resources, family_expires_at, revoked_at, dpop_jkt = family
        if not set(scopes).issubset(allowed_scopes) or not set(resources).issubset(allowed_resources):
            return None
        # Check the sender binding before consumed-token reuse can revoke the family.
        if dpop_jkt != proof_thumbprint:
            return None
        now = datetime.now(timezone.utc)
        if revoked_at is not None or family_expires_at <= now:
            return None

        token = connection.execute(
            """
            SELECT id, expires_at, consumed_at FROM refresh_tokens
            WHERE family_id = %s AND token_hash = %s
            """,
            (family_id, token_hash),
        ).fetchone()
        if token is None:
            return None
        token_id, expires_at, consumed_at = token
        if consumed_at is not None:
            if retry_id_hash and now < consumed_at + timedelta(seconds=REFRESH_RETRY_GRACE_SECONDS):
                child = connection.execute(
                    "SELECT token_hash, consumed_at, expires_at FROM refresh_tokens WHERE parent_id = %s",
                    (token_id,),
                ).fetchone()
                if child:
                    cached = _load_refresh_retry(retry_cache, _refresh_retry_key(child[0]))
                    if (
                        cached and cached["request_id_hash"] == retry_id_hash
                        and cached["requested_scopes"] == sorted(requested_scopes)
                        and datetime.now(timezone.utc) < consumed_at + timedelta(seconds=REFRESH_RETRY_GRACE_SECONDS)
                    ):
                        if child[1] is not None or child[2] <= now:
                            return None
                        remaining = int(cached["access_expires_at"] - datetime.now(timezone.utc).timestamp())
                        if remaining <= 0:
                            return None
                        return {**cached["response"], "expires_in": remaining}
            connection.execute(
                """
                UPDATE token_families
                SET revoked_at = %s, revoke_reason = 'refresh_token_reuse'
                WHERE id = %s
                """,
                (now, family_id),
            )
            # Return normally so reuse detection commits the revocation.
            return None
        if expires_at <= now:
            return None
        if not resource_scopes_permitted(scopes, resources, connection):
            return None

        access_scopes = requested_scopes or scopes
        if not set(access_scopes).issubset(scopes):
            raise InvalidRefreshScope
        access_expires_at = min(
            now + timedelta(seconds=ACCESS_TOKEN_TTL_SECONDS), family_expires_at
        )
        connection.execute(
            "UPDATE refresh_tokens SET consumed_at = %s WHERE id = %s",
            (now, token_id),
        )
        access_token, successor, refresh_expires_at = _insert_token_pair(
            connection,
            family_id=family_id,
            scopes=access_scopes,
            audiences=resources or [client_id],
            issued_at=now,
            family_expires_at=family_expires_at,
            access_expires_at=access_expires_at,
            parent_id=token_id,
        )
        response = {
            "access_token": access_token,
            "refresh_token": successor,
            "refresh_token_expires_at": refresh_expires_at,
            "token_type": "DPoP",
            "expires_in": int((access_expires_at - now).total_seconds()),
            "scope": " ".join(access_scopes),
        }
        if retry_id_hash:
            key = _refresh_retry_key(hashlib.sha256(successor.encode("ascii")).digest())
            _store_refresh_retry(retry_cache, key, {
                "request_id_hash": retry_id_hash,
                "requested_scopes": sorted(requested_scopes),
                "access_expires_at": access_expires_at.timestamp(),
                "response": response,
            })
        return response


def get_user_oidc_claims(user_id: str) -> dict[str, object]:
    """Load profile claims from the locally persisted Google user identity."""
    with psycopg.connect(DATABASE_URL, connect_timeout=10) as connection:
        row = connection.execute(
            """
            SELECT u.name, u.email, i.email_verified
            FROM users AS u
            LEFT JOIN user_identities AS i ON i.user_id = u.id
            WHERE u.id = %s
            ORDER BY i.created_at ASC
            LIMIT 1
            """,
            (str(UUID(user_id)),),
        ).fetchone()
    if not row:
        raise ValueError("User not found")
    claims: dict[str, object] = {}
    if row[0] is not None:
        claims["name"] = row[0]
    if row[1] is not None:
        claims["email"] = row[1]
    if row[2] is not None:
        claims["email_verified"] = row[2]
    return claims


def save_consent_decision(
    user_id: str, pending: dict[str, object], decision: str
) -> None:
    requested_scopes = pending.get("requested_scopes", [])
    requested_resources = pending.get("requested_resources", [])
    if not isinstance(requested_scopes, list) or not all(
        isinstance(item, str) for item in requested_scopes
    ):
        raise ValueError("Invalid requested scopes")
    if not isinstance(requested_resources, list) or not all(
        isinstance(item, str) for item in requested_resources
    ):
        raise ValueError("Invalid requested resources")

    approved = decision == "approved"
    with psycopg.connect(DATABASE_URL, connect_timeout=10) as connection:
        connection.execute(
            """
            INSERT INTO consent_decisions
                (id, user_id, client_id, decision, requested_scopes, granted_scopes,
                 requested_resources, granted_resources)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                str(uuid4()),
                str(UUID(user_id)),
                pending["client_id"],
                decision,
                requested_scopes,
                requested_scopes if approved else [],
                requested_resources,
                requested_resources if approved else [],
            ),
        )


def has_reusable_consent(user_id: str, pending: dict[str, object]) -> bool:
    with psycopg.connect(DATABASE_URL, connect_timeout=10) as connection:
        row = connection.execute(
            """SELECT decision, granted_scopes, granted_resources
               FROM consent_decisions WHERE user_id = %s AND client_id = %s
               ORDER BY decided_at DESC, id DESC LIMIT 1""",
            (UUID(user_id), pending["client_id"]),
        ).fetchone()
    return bool(
        row and row[0] == "approved"
        and set(pending["requested_scopes"]).issubset(row[1])
        and set(pending["requested_resources"]).issubset(row[2])
    )


async def issue_authorization_code(
    redis: Redis, pending: dict[str, object], user_id: str, ttl_seconds: int
) -> tuple[str, str] | None:
    code = secrets.token_urlsafe(32)
    code_key = hashlib.sha256(code.encode("ascii")).hexdigest()
    payload = {
        "client_id": pending.get("client_id"),
        "redirect_uri": pending.get("redirect_uri"),
        "user_id": user_id,
        "code_challenge": pending.get("code_challenge"),
        "code_challenge_method": pending.get("code_challenge_method"),
        "granted_scopes": pending.get("requested_scopes", []),
        "granted_resources": pending.get("requested_resources", []),
        "nonce": pending.get("nonce"),
        "dpop_jkt": pending.get("dpop_jkt"),
        "issued_at": int(time.time()),
    }
    stored = await redis.set(f"tg:code:{code_key}", json.dumps(payload), ex=ttl_seconds, nx=True)
    return (code, code_key) if stored else None


def clear_authorization_flow_cookie(response: Response) -> None:
    response.delete_cookie(
        key=TOKEN_GUARD_AUTHZ_FLOW_COOKIE,
        path="/",
        secure=GOOGLE_REDIRECT_URI.startswith("https://"),
        httponly=True,
        samesite="lax",
    )


def consent_redirect(redirect_uri: str, parameters: dict[str, str]) -> RedirectResponse:
    separator = "&" if "?" in redirect_uri else "?"
    return RedirectResponse(
        url=f"{redirect_uri}{separator}{urlencode(parameters)}",
        status_code=303,
        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
    )


def fetch_json(url: str, form: dict[str, str] | None = None) -> dict[str, object]:
    data = urlencode(form).encode("ascii") if form is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    request = URLRequest(url, data=data, headers=headers, method="POST" if data else "GET")
    try:
        with urlopen(request, timeout=GOOGLE_HTTP_TIMEOUT_SECONDS) as response:
            payload = json.loads(response.read())
    except (HTTPError, URLError, TimeoutError, ValueError, OSError):
        raise ValueError("Google request failed") from None
    if not isinstance(payload, dict):
        raise ValueError("Google returned an invalid response")
    return payload


def google_metadata() -> dict[str, object]:
    discovery_url = urlsplit(GOOGLE_OIDC_DISCOVERY_URL)
    if discovery_url.scheme != "https" or discovery_url.hostname != "accounts.google.com":
        raise ValueError("Invalid Google discovery URL")

    metadata = fetch_json(GOOGLE_OIDC_DISCOVERY_URL)
    if metadata.get("issuer") not in {"https://accounts.google.com", "accounts.google.com"}:
        raise ValueError("Invalid Google issuer")
    token_endpoint = metadata.get("token_endpoint")
    jwks_uri = metadata.get("jwks_uri")
    if not isinstance(token_endpoint, str) or urlsplit(token_endpoint).hostname != "oauth2.googleapis.com":
        raise ValueError("Invalid Google token endpoint")
    if not isinstance(jwks_uri, str) or urlsplit(jwks_uri).hostname != "www.googleapis.com":
        raise ValueError("Invalid Google signing-keys endpoint")
    if urlsplit(token_endpoint).scheme != "https" or urlsplit(jwks_uri).scheme != "https":
        raise ValueError("Google endpoints must use HTTPS")
    return metadata


def verify_google_id_token(
    encoded_token: str, key_set: dict[str, object], expected_nonce: str, issuer: str
) -> dict[str, object]:
    imported_key_set = KeySet.import_key_set(key_set)
    token = jwt.decode(encoded_token, imported_key_set, algorithms=["RS256"])
    claims = token.claims
    if not isinstance(claims, dict):
        raise ValueError("Invalid ID token claims")
    if token.header.get("alg") != "RS256":
        raise ValueError("Invalid ID token algorithm")

    now = time.time()
    exp = claims.get("exp")
    issued_at = claims.get("iat")
    if not isinstance(exp, (int, float)) or isinstance(exp, bool) or exp <= now:
        raise ValueError("Expired ID token")
    if not isinstance(issued_at, (int, float)) or isinstance(issued_at, bool) or issued_at > now + 60:
        raise ValueError("Invalid ID token issue time")
    if claims.get("iss") not in {issuer, "https://accounts.google.com", "accounts.google.com"}:
        raise ValueError("Invalid ID token issuer")

    audience = claims.get("aud")
    if isinstance(audience, str):
        audiences = [audience]
    elif isinstance(audience, list) and all(isinstance(item, str) for item in audience):
        audiences = audience
    else:
        raise ValueError("Invalid ID token audience")
    if GOOGLE_CLIENT_ID not in audiences:
        raise ValueError("ID token was issued for another client")
    authorized_party = claims.get("azp")
    if authorized_party is not None and authorized_party != GOOGLE_CLIENT_ID:
        raise ValueError("Invalid ID token authorized party")
    if len(audiences) > 1 and authorized_party != GOOGLE_CLIENT_ID:
        raise ValueError("ID token is missing a valid authorized party")
    if not isinstance(claims.get("nonce"), str) or not hmac.compare_digest(
        claims["nonce"], expected_nonce
    ):
        raise ValueError("ID token nonce did not match")
    if not isinstance(claims.get("sub"), str) or not claims["sub"]:
        raise ValueError("ID token subject is missing")
    if claims.get("email") is not None and not isinstance(claims["email"], str):
        raise ValueError("Invalid email claim")
    if claims.get("name") is not None and not isinstance(claims["name"], str):
        raise ValueError("Invalid name claim")
    if claims.get("email_verified") is not None and not isinstance(claims["email_verified"], bool):
        raise ValueError("Invalid email verification claim")
    return claims


def find_or_create_google_user(claims: dict[str, object]) -> str:
    issuer = str(claims["iss"])
    subject = str(claims["sub"])
    email = claims.get("email")
    email_verified = claims.get("email_verified")
    name = claims.get("name")

    with psycopg.connect(DATABASE_URL, connect_timeout=10) as connection:
        connection.execute(
            "SELECT pg_advisory_xact_lock(hashtext(%s), hashtext(%s))", (issuer, subject)
        )
        existing = connection.execute(
            "SELECT user_id FROM user_identities WHERE issuer = %s AND subject = %s",
            (issuer, subject),
        ).fetchone()
        if existing:
            user_id = str(existing[0])
            connection.execute(
                """
                UPDATE users
                SET name = %s, email = %s, last_login_at = now()
                WHERE id = %s
                """,
                (name, email, user_id),
            )
            connection.execute(
                """
                UPDATE user_identities
                SET email = %s, email_verified = %s
                WHERE issuer = %s AND subject = %s
                """,
                (email, email_verified, issuer, subject),
            )
            return user_id

        user_id = str(uuid4())
        connection.execute(
            """
            INSERT INTO users (id, name, email, last_login_at)
            VALUES (%s, %s, %s, now())
            """,
            (user_id, name, email),
        )
        connection.execute(
            """
            INSERT INTO user_identities
                (id, user_id, issuer, subject, email, email_verified)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (str(uuid4()), user_id, issuer, subject, email, email_verified),
        )
        return user_id


def clear_oidc_cookie(response: JSONResponse) -> None:
    response.delete_cookie(
        key=OIDC_STATE_COOKIE,
        path="/oidc/callback",
        secure=GOOGLE_REDIRECT_URI.startswith("https://"),
        httponly=True,
        samesite="lax",
    )


def oidc_error(message: str, status_code: int = 400) -> JSONResponse:
    response = JSONResponse(
        status_code=status_code,
        content={"error": message},
        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
    )
    clear_oidc_cookie(response)
    return response


