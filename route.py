from contextlib import asynccontextmanager
import asyncio
import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import AsyncIterator
from urllib.parse import urlencode

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
import oidc
from migration import apply_migrations
import psycopg
from redis.asyncio import Redis
from redis.exceptions import RedisError


DATABASE_URL = os.environ.get("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL must be configured")
redis = Redis.from_url(os.environ.get("REDIS_URL", "redis://localhost:6379/0"), decode_responses=True)


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    apply_migrations()
    await redis.ping()
    try:
        yield
    finally:
        await redis.aclose()


app = FastAPI(title="Token Guard", docs_url=None, redoc_url=None, lifespan=lifespan)


@app.post("/logout")
async def logout(request: Request) -> Response:
    session_cookie = request.cookies.get(oidc.TOKEN_GUARD_SESSION_COOKIE)
    response = JSONResponse(
        status_code=200,
        content={"status": "signed_out"},
        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
    )

    if session_cookie:
        session_key = hashlib.sha256(session_cookie.encode("utf-8")).hexdigest()
        try:
            await redis.delete(f"tg:session:{session_key}")
        except RedisError:
            response = JSONResponse(
                status_code=503,
                content={"error": "Logout service is unavailable"},
                headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
            )

    response.delete_cookie(
        key=oidc.TOKEN_GUARD_SESSION_COOKIE,
        path="/",
        secure=oidc.GOOGLE_REDIRECT_URI.startswith("https://"),
        httponly=True,
        samesite="lax",
    )
    return response


@app.get("/login")
async def start_google_login() -> Response:
    if not oidc.GOOGLE_CLIENT_ID or not oidc.GOOGLE_CLIENT_SECRET:
        raise HTTPException(status_code=503, detail="Google sign-in is not configured")

    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    code_verifier = secrets.token_urlsafe(32)
    code_challenge = base64.urlsafe_b64encode(
        hashlib.sha256(code_verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")
    state_key = hashlib.sha256(state.encode("ascii")).hexdigest()
    transaction = {
        "nonce": nonce,
        "code_verifier": code_verifier,
        "redirect_uri": oidc.GOOGLE_REDIRECT_URI,
    }

    try:
        stored = await redis.set(
            f"tg:oidc:{state_key}",
            json.dumps(transaction),
            ex=oidc.OIDC_TRANSACTION_TTL_SECONDS,
            nx=True,
        )
    except RedisError:
        raise HTTPException(status_code=503, detail="Login service is unavailable") from None
    if not stored:
        raise HTTPException(status_code=503, detail="Could not start login")

    authorization_url = oidc.GOOGLE_AUTHORIZATION_ENDPOINT + "?" + urlencode(
        {
            "client_id": oidc.GOOGLE_CLIENT_ID,
            "redirect_uri": oidc.GOOGLE_REDIRECT_URI,
            "response_type": "code",
            "scope": oidc.GOOGLE_OIDC_SCOPE,
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
    )
    redirect = Response(
        status_code=302,
        headers={
            "Location": authorization_url,
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
        },
    )
    redirect.set_cookie(
        key=oidc.OIDC_STATE_COOKIE,
        value=state,
        max_age=oidc.OIDC_TRANSACTION_TTL_SECONDS,
        path="/oidc/callback",
        secure=oidc.GOOGLE_REDIRECT_URI.startswith("https://"),
        httponly=True,
        samesite="lax",
    )
    return redirect


@app.get("/oidc/callback")
async def complete_google_login(request: Request) -> Response:
    state_values = request.query_params.getlist("state")
    if len(state_values) != 1:
        return oidc.oidc_error("Invalid sign-in response")
    state = state_values[0]
    state_cookie = request.cookies.get(oidc.OIDC_STATE_COOKIE, "")
    if not state_cookie or not hmac.compare_digest(state_cookie, state):
        return oidc.oidc_error("Invalid sign-in response")

    state_key = hashlib.sha256(state.encode("ascii", errors="ignore")).hexdigest()
    try:
        transaction_json = await redis.getdel(f"tg:oidc:{state_key}")
    except RedisError:
        return oidc.oidc_error("Login service is unavailable", 503)
    if not transaction_json:
        return oidc.oidc_error("Sign-in request expired or was already used")
    try:
        transaction = json.loads(transaction_json)
    except json.JSONDecodeError:
        return oidc.oidc_error("Invalid sign-in transaction")
    if not isinstance(transaction, dict) or not all(
        isinstance(transaction.get(field), str)
        for field in ("nonce", "code_verifier", "redirect_uri")
    ):
        return oidc.oidc_error("Invalid sign-in transaction")

    error_values = request.query_params.getlist("error")
    code_values = request.query_params.getlist("code")
    if error_values:
        return oidc.oidc_error("Google sign-in was cancelled")
    if len(code_values) != 1 or not code_values[0] or len(code_values[0]) > 4096:
        return oidc.oidc_error("Invalid sign-in response")

    if not oidc.GOOGLE_CLIENT_ID or not oidc.GOOGLE_CLIENT_SECRET:
        return oidc.oidc_error("Google sign-in is not configured", 503)
    try:
        metadata = await asyncio.to_thread(oidc.google_metadata)
        token_response = await asyncio.to_thread(
            oidc.fetch_json,
            str(metadata["token_endpoint"]),
            {
                "grant_type": "authorization_code",
                "code": code_values[0],
                "client_id": oidc.GOOGLE_CLIENT_ID,
                "client_secret": oidc.GOOGLE_CLIENT_SECRET,
                "redirect_uri": transaction["redirect_uri"],
                "code_verifier": transaction["code_verifier"],
            },
        )
        encoded_id_token = token_response.get("id_token")
        if not isinstance(encoded_id_token, str):
            raise ValueError("Google did not return an ID token")
        key_set = await asyncio.to_thread(oidc.fetch_json, str(metadata["jwks_uri"]))
        claims = oidc.verify_google_id_token(
            encoded_id_token,
            key_set,
            transaction["nonce"],
            str(metadata["issuer"]),
        )
    except Exception:
        return oidc.oidc_error("Google sign-in could not be validated", 401)

    try:
        user_id = await asyncio.to_thread(oidc.find_or_create_google_user, claims)
    except Exception:
        return oidc.oidc_error("Could not save the signed-in user", 503)

    session_cookie = secrets.token_urlsafe(32)
    session_key = hashlib.sha256(session_cookie.encode("ascii")).hexdigest()
    try:
        await redis.set(
            f"tg:session:{session_key}",
            json.dumps({"user_id": user_id, "created_at": int(time.time())}),
            ex=oidc.TOKEN_GUARD_SESSION_TTL_SECONDS,
        )
    except RedisError:
        return oidc.oidc_error("Login service is unavailable", 503)

    response = JSONResponse(
        status_code=200,
        content={"status": "signed_in"},
        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
    )
    oidc.clear_oidc_cookie(response)
    response.set_cookie(
        key=oidc.TOKEN_GUARD_SESSION_COOKIE,
        value=session_cookie,
        max_age=oidc.TOKEN_GUARD_SESSION_TTL_SECONDS,
        path="/",
        secure=oidc.GOOGLE_REDIRECT_URI.startswith("https://"),
        httponly=True,
        samesite="lax",
    )
    return response


@app.get("/health")
def health() -> JSONResponse:
    try:
        with psycopg.connect(DATABASE_URL, connect_timeout=2) as connection:
            connection.execute("SELECT 1")
        return JSONResponse(
            status_code=200,
            content={"status": "ok", "postgres": "ok"},
            headers={"Cache-Control": "no-store"},
        )
    except Exception:
        return JSONResponse(
            status_code=503,
            content={"status": "unavailable", "postgres": "unavailable"},
            headers={"Cache-Control": "no-store"},
        )

