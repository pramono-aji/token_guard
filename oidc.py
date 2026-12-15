import hashlib
import hmac
import json
import os
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request as URLRequest, urlopen
from uuid import UUID, uuid4

from fastapi import Request, Response
from fastapi.responses import JSONResponse, RedirectResponse
from joserfc import jwt
from joserfc.jwk import KeySet
import psycopg
from redis.asyncio import Redis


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


