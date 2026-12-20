"""Run API smoke cases inside the local Token Guard Compose stack."""

import argparse
import base64
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import uuid4


TOKEN_GUARD = "http://127.0.0.1:3000"
ORDERS = "http://orders-api:3000"
DEMO = "http://demo-client:5000"
CASES = (
    "health", "orders-no-token", "orders-invalid-token", "orders-valid",
    "orders-missing-scope", "introspect-bad-credentials", "introspect-active",
    "introspect-unknown", "introspect-expired", "introspect-wrong-audience",
    "introspect-revoked", "refresh-rotate", "refresh-expired", "refresh-revoked",
)


class CheckFailed(Exception):
    pass


class RejectRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


HTTP = build_opener(ProxyHandler({}), RejectRedirects())


def check(condition, message):
    if not condition:
        raise CheckFailed(message)


def request(url, expected_status, *, authorization=None, proof=None, form=None, decode=True, include_headers=False):
    headers = {"Accept": "application/json"}
    if authorization:
        headers["Authorization"] = authorization
    if proof:
        headers["DPoP"] = proof
    data = None
    if form is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        data = urlencode(form).encode("ascii")
    try:
        response = HTTP.open(Request(url, data=data, headers=headers), timeout=8)
    except HTTPError as error:
        response = error
    with response:
        check(response.code == expected_status, f"expected HTTP {expected_status}, got {response.code}")
        if not decode:
            return None
        try:
            payload = json.load(response)
        except ValueError:
            raise CheckFailed("expected a JSON response") from None
        check(isinstance(payload, dict), "expected a JSON object")
        return (payload, response.headers) if include_headers else payload


def token_hash(token):
    return hashlib.sha256(token.encode("ascii")).digest()


def sign_proof(key, method, url, access_token=None, *, nonce=None):
    from joserfc import jwt

    target = urlsplit(url)._replace(query="", fragment="").geturl()
    claims = {
        "jti": secrets.token_urlsafe(16), "htm": method, "htu": target,
        "iat": int(datetime.now(timezone.utc).timestamp()),
    }
    if access_token is not None:
        claims["ath"] = base64.urlsafe_b64encode(token_hash(access_token)).rstrip(b"=").decode("ascii")
    if nonce is not None:
        claims["nonce"] = nonce
    return jwt.encode(
        {"typ": "dpop+jwt", "alg": "ES256", "jwk": key.as_dict(private=False)},
        claims, key,
    )


@contextmanager
def fixture(case, client_id, audience, thumbprint):
    import psycopg

    database_url = os.environ.get("DATABASE_URL", "")
    check(urlsplit(database_url).hostname == "postgres", "fixtures require the local Compose postgres service")
    user_id, family_id, refresh_id = uuid4(), uuid4(), uuid4()
    access_token = "tg_at_" + secrets.token_urlsafe(32)
    refresh_token = "tg_rt_" + secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    issued = now - timedelta(minutes=2)
    expired = now - timedelta(minutes=1)
    expires = now + timedelta(minutes=5)
    revoked = case in {"introspect-revoked", "refresh-revoked"}
    scopes = [] if case == "orders-missing-scope" else ["orders:read"]
    audiences = ["https://smoke-other.example.test"] if case == "introspect-wrong-audience" else [audience]
    if audiences == [audience] and case == "introspect-wrong-audience":
        audiences = ["https://smoke-isolated.example.test"]

    with psycopg.connect(database_url, connect_timeout=5) as db:
        db.execute("INSERT INTO users (id, name) VALUES (%s, %s)", (user_id, "API smoke fixture"))
        db.execute(
            """INSERT INTO token_families
               (id, user_id, client_id, scopes, resources, created_at, expires_at, revoked_at, revoke_reason, dpop_jkt)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
            (family_id, user_id, client_id, scopes, audiences, issued, expires,
             now if revoked else None, "smoke_fixture" if revoked else None, thumbprint),
        )
        db.execute(
            """INSERT INTO access_tokens (token_hash, family_id, scopes, audiences, issued_at, expires_at)
               VALUES (%s, %s, %s, %s, %s, %s)""",
            (token_hash(access_token), family_id, scopes, audiences, issued,
             expired if case == "introspect-expired" else expires),
        )
        db.execute(
            """INSERT INTO refresh_tokens (id, family_id, token_hash, issued_at, expires_at)
               VALUES (%s, %s, %s, %s, %s)""",
            (refresh_id, family_id, token_hash(refresh_token), issued,
             expired if case == "refresh-expired" else expires),
        )

    try:
        yield access_token, refresh_token
    finally:
        with psycopg.connect(database_url, connect_timeout=5) as db:
            db.execute("DELETE FROM token_families WHERE id = %s", (family_id,))
            db.execute("DELETE FROM users WHERE id = %s", (user_id,))


def orders(token, expected_status, expected_error=None, *, key=None):
    proof_url = os.environ.get("ORDERS_API_URL") or ORDERS + "/orders"
    nonce = None
    if token and expected_status in (200, 403):
        challenge, headers = request(
            ORDERS + "/orders", 401, authorization=f"DPoP {token}",
            proof=sign_proof(key, "GET", proof_url, token), include_headers=True,
        )
        nonce = headers.get("DPoP-Nonce")
        check(challenge.get("detail") == "A current DPoP nonce is required"
              and headers.get("WWW-Authenticate") == 'DPoP error="use_dpop_nonce"'
              and nonce, "expected an Orders DPoP nonce challenge")
    payload = request(
        ORDERS + "/orders", expected_status, authorization=f"DPoP {token}" if token else None,
        proof=sign_proof(key, "GET", proof_url, token, nonce=nonce) if token else None,
    )
    if expected_status == 200:
        result = payload.get("orders")
        check(isinstance(result, list) and len(result) == 3, "expected three mock orders")
    elif expected_error:
        check(payload.get("detail") == expected_error, "unexpected Orders error detail")


def introspect(token, secret, expected_status=200):
    basic = base64.b64encode(f"orders-api:{secret}".encode()).decode("ascii")
    return request(
        TOKEN_GUARD + "/introspect", expected_status, authorization=f"Basic {basic}",
        form={"token": token, "token_type_hint": "access_token"},
    )


def refresh(token, client_id, expected_status, key):
    issuer = os.environ.get("TOKEN_GUARD_ISSUER") or "http://localhost:3000"
    proof_url = os.environ.get("DPOP_TOKEN_ENDPOINT_URL") or issuer.rstrip("/") + "/token"
    endpoint = TOKEN_GUARD + "/token"
    form = {"grant_type": "refresh_token", "client_id": client_id, "refresh_token": token}
    challenge, headers = request(
        endpoint, 400, proof=sign_proof(key, "POST", proof_url), form=form, include_headers=True,
    )
    nonce = headers.get("DPoP-Nonce")
    check(challenge.get("error") == "use_dpop_nonce" and nonce, "expected a DPoP nonce challenge")
    return request(endpoint, expected_status, proof=sign_proof(key, "POST", proof_url, nonce=nonce), form=form)


def run_case(case):
    if case == "health":
        for service, url in (("Token Guard", TOKEN_GUARD), ("Orders", ORDERS), ("demo", DEMO)):
            try:
                request(url + "/health", 200, decode=False)
            except CheckFailed as error:
                raise CheckFailed(f"{service}: {error}") from None
        return
    if case == "orders-no-token":
        orders(None, 401, "DPoP access token required")
        return

    from joserfc.jwk import ECKey

    proof_key = ECKey.generate_key("P-256")
    unknown = "tg_at_" + secrets.token_urlsafe(32)
    if case == "orders-invalid-token":
        orders(unknown, 401, "Invalid access token", key=proof_key)
        return
    if case == "introspect-bad-credentials":
        result = introspect(unknown, secrets.token_urlsafe(32), 401)
        check(result.get("error") == "invalid_client", "expected invalid_client")
        return

    audience = os.environ.get("ORDERS_API_AUDIENCE")
    secret = os.environ.get("ORDERS_INTROSPECTION_SECRET")
    client_id = os.environ.get("OAUTH_CLIENT_ID")
    check(all((audience, secret, client_id)), "Orders credentials, audience, and OAuth client must be configured")
    if case == "introspect-unknown":
        check(introspect(unknown, secret) == {"active": False}, "expected only active: false")
        return

    thumbprint = proof_key.thumbprint()
    with fixture(case, client_id, audience, thumbprint) as (access_token, refresh_token):
        if case == "orders-valid":
            orders(access_token, 200, key=proof_key)
        elif case == "orders-missing-scope":
            orders(access_token, 403, "The orders:read scope is required", key=proof_key)
        elif case == "introspect-active":
            details = introspect(access_token, secret)
            check(details.get("active") is True, "expected active: true")
            check(details.get("aud") == [audience], "unexpected token audience")
            check(details.get("scope") == "orders:read", "unexpected token scope")
            check(details.get("token_type") == "DPoP" and details.get("cnf") == {"jkt": thumbprint},
                  "unexpected DPoP binding")
        elif case.startswith("introspect-"):
            check(introspect(access_token, secret) == {"active": False}, "expected only active: false")
        elif case == "refresh-rotate":
            result = refresh(refresh_token, client_id, 200, proof_key)
            new_access, new_refresh = result.get("access_token"), result.get("refresh_token")
            check(isinstance(new_access, str) and new_access.startswith("tg_at_")
                  and new_access != access_token, "expected a new opaque access token")
            check(isinstance(new_refresh, str) and new_refresh.startswith("tg_rt_")
                  and new_refresh != refresh_token, "expected a new refresh token")
            orders(new_access, 200, key=proof_key)
        else:
            result = refresh(refresh_token, client_id, 400, proof_key)
            check(result.get("error") == "invalid_grant", "expected invalid_grant")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", nargs="?", default="smoke", choices=("smoke", *CASES))
    parser.add_argument("--inside-compose", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not args.inside_compose:
        source = Path(__file__).resolve()
        with source.open("rb") as script:
            return subprocess.run(
                ["docker", "compose", "exec", "-T", "token-guard", "python", "-",
                 args.case, "--inside-compose"],
                cwd=source.parent.parent, stdin=script, check=False,
            ).returncode

    failures = 0
    for case in CASES if args.case == "smoke" else (args.case,):
        try:
            run_case(case)
        except CheckFailed as error:
            print(f"FAIL {case}: {error}", flush=True)
            failures += 1
        except Exception as error:
            # Raw exceptions can include a request, credential, or database URL.
            print(f"FAIL {case}: {type(error).__name__}", flush=True)
            failures += 1
        else:
            print(f"PASS {case}", flush=True)
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main())
