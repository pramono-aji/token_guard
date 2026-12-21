from contextlib import asynccontextmanager
import asyncio
import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import time
from pathlib import Path
from typing import AsyncIterator
from urllib.parse import parse_qs, urlencode, urlsplit

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
import dpop
import oidc
import oauth_clients
import rate_limit
from migration import apply_migrations
import psycopg
from redis import Redis as SyncRedis
from redis.asyncio import Redis
from redis.exceptions import RedisError


DATABASE_URL = os.environ.get("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL must be configured")
TOKEN_GUARD_AUTHZ_FLOW_COOKIE = oidc.TOKEN_GUARD_AUTHZ_FLOW_COOKIE
AUTHORIZATION_REQUEST_TTL_SECONDS = int(
    os.environ.get("AUTHORIZATION_REQUEST_TTL_SECONDS", "600")
)
AUTHORIZATION_CODE_TTL_SECONDS = int(os.environ.get("AUTHORIZATION_CODE_TTL_SECONDS", "60"))
TOKEN_ENDPOINT_MAX_BODY_BYTES = 16_384
BASE64URL_43_PATTERN = re.compile(r"^[A-Za-z0-9_-]{43}$")
BASE_DIRECTORY = Path(__file__).resolve().parent
CONSENT_TEMPLATE = (BASE_DIRECTORY / "templates" / "consent.html").read_text(encoding="utf-8")
REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
redis = Redis.from_url(REDIS_URL, decode_responses=True)
refresh_retry_cache = SyncRedis.from_url(REDIS_URL, socket_connect_timeout=2, socket_timeout=2)


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    oidc.pairwise_subject_key()
    apply_migrations()
    await redis.ping()
    try:
        yield
    finally:
        await redis.aclose()
        refresh_retry_cache.close()


app = FastAPI(title="Token Guard", docs_url=None, redoc_url=None, lifespan=lifespan)
app.mount("/static", StaticFiles(directory=BASE_DIRECTORY / "static"), name="static")


@app.get("/authorize")
async def authorize(request: Request) -> Response:
    request_id_values = request.query_params.getlist("request_id")
    if request_id_values:
        if len(request_id_values) != 1 or len(request.query_params) != 1:
            return oidc.authorization_error("invalid_request", "Invalid authorization continuation")
        request_id = request_id_values[0]
        flow_cookie = request.cookies.get(TOKEN_GUARD_AUTHZ_FLOW_COOKIE, "")
        if not flow_cookie:
            return oidc.authorization_error("invalid_request", "Authorization flow expired")
        flow_key = hashlib.sha256(flow_cookie.encode("ascii", errors="ignore")).hexdigest()
        try:
            flow_request_id = await redis.get(f"tg:browser-flow:{flow_key}")
            pending_json = await redis.get(f"tg:authz:{request_id}")
        except RedisError:
            return oidc.authorization_error("server_error", "Authorization service unavailable", 503)
        if flow_request_id != request_id or not pending_json:
            return oidc.authorization_error("invalid_request", "Authorization flow expired")
        try:
            pending = json.loads(pending_json)
        except json.JSONDecodeError:
            return oidc.authorization_error("invalid_request", "Invalid authorization transaction")
        if not isinstance(pending, dict):
            return oidc.authorization_error("invalid_request", "Invalid authorization transaction")
        if not dpop.is_thumbprint(pending.get("dpop_jkt")):
            return oidc.authorization_error("invalid_request", "DPoP is required. Start a new sign-in.")
        try:
            client = await asyncio.to_thread(oauth_clients.get_client, pending.get("client_id", ""))
        except psycopg.Error:
            return oidc.authorization_error("server_error", "Client registry unavailable", 503)
        if not client or not client.permits(pending.get("redirect_uri", ""),
                                             pending.get("requested_scopes", []),
                                             pending.get("requested_resources", [])):
            return oidc.authorization_error("unauthorized_client", "Client registration changed")
        try:
            permitted = await asyncio.to_thread(
                oidc.resource_scopes_permitted,
                pending.get("requested_scopes", []), pending.get("requested_resources", []),
            )
        except psycopg.Error:
            return oidc.authorization_error("server_error", "Resource registry unavailable", 503)
        if not permitted:
            return oidc.authorization_error("invalid_scope", "Scope and resource registration changed")
    else:
        allowed_parameters = {
            "client_id",
            "redirect_uri",
            "response_type",
            "state",
            "scope",
            "code_challenge",
            "code_challenge_method",
            "nonce",
            "resource",
            "dpop_jkt",
            "prompt",
        }
        if set(request.query_params.keys()) - allowed_parameters:
            return oidc.authorization_error("invalid_request", "Unsupported authorization parameter")

        def one(name: str, required: bool = True) -> str | None:
            values = request.query_params.getlist(name)
            if not values and not required:
                return None
            if len(values) != 1 or (required and not values[0]):
                raise ValueError(name)
            return values[0]

        try:
            client_id = one("client_id")
            redirect_uri = one("redirect_uri")
            response_type = one("response_type")
            client_state = one("state")
            scope_value = one("scope", required=False)
            code_challenge = one("code_challenge")
            challenge_method = one("code_challenge_method")
            nonce = one("nonce", required=False)
            dpop_jkt = one("dpop_jkt")
            prompt = one("prompt", required=False)
            resource_values = request.query_params.getlist("resource")
        except ValueError as error:
            return oidc.authorization_error("invalid_request", f"Missing or repeated {error.args[0]}")

        try:
            client = await asyncio.to_thread(oauth_clients.get_client, client_id)
        except psycopg.Error:
            return oidc.authorization_error("server_error", "Client registry unavailable", 503)
        if not client or not client.enabled:
            return oidc.authorization_error("unauthorized_client", "Unknown client_id")
        if redirect_uri not in client.redirect_uris:
            return oidc.authorization_error("invalid_request", "redirect_uri does not match registration")
        if response_type != "code":
            return oidc.authorization_error("unsupported_response_type", "Only response_type=code is supported")
        if prompt not in (None, "consent"):
            return oidc.authorization_error("invalid_request", "Only prompt=consent is supported")
        if not client_state or len(client_state) > 512:
            return oidc.authorization_error("invalid_request", "Invalid state")
        scopes = scope_value.split() if scope_value else []
        if len(scopes) != len(set(scopes)) or not set(scopes).issubset(client.allowed_scopes):
            return oidc.authorization_error("invalid_scope", "One or more scopes are not allowed")
        if not BASE64URL_43_PATTERN.fullmatch(code_challenge or "") or challenge_method != "S256":
            return oidc.authorization_error("invalid_request", "A valid S256 PKCE challenge is required")
        if any(not item or item not in client.allowed_resources for item in resource_values):
            return oidc.authorization_error("invalid_target", "One or more resources are not allowed")
        try:
            permitted = await asyncio.to_thread(oidc.resource_scopes_permitted, scopes, resource_values)
        except psycopg.Error:
            return oidc.authorization_error("server_error", "Resource registry unavailable", 503)
        if not permitted:
            return oidc.authorization_error("invalid_scope", "Scopes do not match the requested resources")
        if nonce is not None and len(nonce) > 512:
            return oidc.authorization_error("invalid_request", "Invalid nonce")
        if not dpop.is_thumbprint(dpop_jkt):
            return oidc.authorization_error("invalid_request", "Invalid dpop_jkt")

        request_id = secrets.token_urlsafe(32)
        flow_cookie = secrets.token_urlsafe(32)
        flow_key = hashlib.sha256(flow_cookie.encode("ascii")).hexdigest()
        pending = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "client_state": client_state,
            "code_challenge": code_challenge,
            "code_challenge_method": challenge_method,
            "requested_scopes": scopes,
            "requested_resources": resource_values,
            "nonce": nonce,
            "dpop_jkt": dpop_jkt,
            "force_consent": prompt == "consent",
            "user_id": None,
            "created_at": int(time.time()),
        }
        try:
            async with redis.pipeline(transaction=True) as pipeline:
                pipeline.set(
                    f"tg:authz:{request_id}",
                    json.dumps(pending),
                    ex=AUTHORIZATION_REQUEST_TTL_SECONDS,
                    nx=True,
                )
                pipeline.set(
                    f"tg:browser-flow:{flow_key}",
                    request_id,
                    ex=AUTHORIZATION_REQUEST_TTL_SECONDS,
                    nx=True,
                )
                await pipeline.execute()
        except RedisError:
            return oidc.authorization_error("server_error", "Authorization service unavailable", 503)

    try:
        user_id = await oidc.get_session_user_id(request, redis)
    except RedisError:
        return oidc.authorization_error("server_error", "Authorization service unavailable", 503)

    if not user_id:
        login = RedirectResponse(
            url=f"/login?{urlencode({'request_id': request_id})}",
            status_code=302,
            headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
        )
        if not request_id_values:
            login.set_cookie(
                key=TOKEN_GUARD_AUTHZ_FLOW_COOKIE,
                value=flow_cookie,
                max_age=AUTHORIZATION_REQUEST_TTL_SECONDS,
                path="/",
                secure=oidc.GOOGLE_REDIRECT_URI.startswith("https://"),
                httponly=True,
                samesite="lax",
            )
        return login

    pending["user_id"] = user_id
    reuse_consent = False
    if not pending.get("force_consent"):
        try:
            reuse_consent = await asyncio.to_thread(oidc.has_reusable_consent, user_id, pending)
        except (psycopg.Error, ValueError, KeyError, TypeError):
            return oidc.authorization_error("server_error", "Consent service unavailable", 503)
    if reuse_consent:
        try:
            locked = await redis.set(
                f"tg:consent-submit:{request_id}", secrets.token_urlsafe(16),
                ex=AUTHORIZATION_REQUEST_TTL_SECONDS, nx=True,
            )
            if not locked:
                return oidc.authorization_error("invalid_request", "Authorization was already completed", 409)
            issued = await oidc.issue_authorization_code(
                redis, pending, user_id, AUTHORIZATION_CODE_TTL_SECONDS
            )
            if not issued:
                return oidc.authorization_error("server_error", "Could not issue authorization code", 503)
            await redis.delete(
                f"tg:authz:{request_id}", f"tg:browser-flow:{flow_key}",
            )
        except RedisError:
            return oidc.authorization_error("server_error", "Authorization service unavailable", 503)
        redirect = oidc.consent_redirect(
            str(pending["redirect_uri"]),
            {"code": issued[0], "state": str(pending["client_state"])},
        )
        oidc.clear_authorization_flow_cookie(redirect)
        return redirect
    try:
        await redis.set(
            f"tg:authz:{request_id}",
            json.dumps(pending),
            ex=AUTHORIZATION_REQUEST_TTL_SECONDS,
        )
    except RedisError:
        return oidc.authorization_error("server_error", "Authorization service unavailable", 503)

    response = RedirectResponse(
        url=f"/consent?{urlencode({'request_id': request_id})}",
        status_code=303,
        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
    )
    if not request_id_values:
        response.set_cookie(
            key=TOKEN_GUARD_AUTHZ_FLOW_COOKIE,
            value=flow_cookie,
            max_age=AUTHORIZATION_REQUEST_TTL_SECONDS,
            path="/",
            secure=oidc.GOOGLE_REDIRECT_URI.startswith("https://"),
            httponly=True,
            samesite="lax",
        )
    return response


@app.get("/consent")
async def show_consent(request: Request) -> Response:
    request_ids = request.query_params.getlist("request_id")
    if len(request_ids) != 1 or len(request.query_params) != 1 or not request_ids[0]:
        return oidc.authorization_error("invalid_request", "Invalid consent request")
    request_id = request_ids[0]
    flow_cookie = request.cookies.get(TOKEN_GUARD_AUTHZ_FLOW_COOKIE, "")
    if not flow_cookie:
        return oidc.authorization_error("invalid_request", "Authorization flow expired")
    flow_key = hashlib.sha256(flow_cookie.encode("ascii", errors="ignore")).hexdigest()
    try:
        flow_request_id = await redis.get(f"tg:browser-flow:{flow_key}")
        pending_json = await redis.get(f"tg:authz:{request_id}")
    except RedisError:
        return oidc.authorization_error("server_error", "Consent service unavailable", 503)
    if flow_request_id != request_id or not pending_json:
        return oidc.authorization_error("invalid_request", "Authorization flow expired")
    try:
        pending = json.loads(pending_json)
    except json.JSONDecodeError:
        return oidc.authorization_error("invalid_request", "Invalid authorization transaction")
    if not isinstance(pending, dict):
        return oidc.authorization_error("invalid_request", "Invalid authorization transaction")
    try:
        client = await asyncio.to_thread(oauth_clients.get_client, pending.get("client_id", ""))
    except psycopg.Error:
        return oidc.authorization_error("server_error", "Client registry unavailable", 503)
    if not client or not client.permits(pending.get("redirect_uri", ""),
                                         pending.get("requested_scopes", []),
                                         pending.get("requested_resources", [])):
        return oidc.authorization_error("unauthorized_client", "Client registration changed")
    try:
        permitted = await asyncio.to_thread(
            oidc.resource_scopes_permitted,
            pending.get("requested_scopes", []), pending.get("requested_resources", []),
        )
    except psycopg.Error:
        return oidc.authorization_error("server_error", "Resource registry unavailable", 503)
    if not permitted:
        return oidc.authorization_error("invalid_scope", "Scope and resource registration changed")

    try:
        user_id = await oidc.get_session_user_id(request, redis)
    except RedisError:
        return oidc.authorization_error("server_error", "Consent service unavailable", 503)
    if not user_id:
        return RedirectResponse(
            url=f"/login?{urlencode({'request_id': request_id})}",
            status_code=302,
            headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
        )
    if pending.get("user_id") != user_id:
        return oidc.authorization_error("invalid_request", "Authorization session does not match", 403)

    csrf_token = secrets.token_urlsafe(32)
    csrf_hash = hashlib.sha256(csrf_token.encode("ascii")).hexdigest()
    csrf_key = f"tg:consent-csrf:{request_id}:{csrf_hash}"
    try:
        stored = await redis.set(
            csrf_key,
            user_id,
            ex=AUTHORIZATION_REQUEST_TTL_SECONDS,
            nx=True,
        )
    except RedisError:
        return oidc.authorization_error("server_error", "Consent service unavailable", 503)
    if not stored:
        return oidc.authorization_error("server_error", "Could not create consent request", 503)

    scopes = pending.get("requested_scopes", [])
    resources = pending.get("requested_resources", [])
    if not isinstance(scopes, list) or not all(isinstance(value, str) for value in scopes):
        return oidc.authorization_error("invalid_request", "Invalid requested scopes")
    if not isinstance(resources, list) or not all(isinstance(value, str) for value in resources):
        return oidc.authorization_error("invalid_request", "Invalid requested resources")
    scope_items = "".join(f"<li>{html.escape(scope)}</li>" for scope in scopes) or "<li>None</li>"
    resource_items = "".join(f"<li>{html.escape(resource)}</li>" for resource in resources) or "<li>None</li>"
    replacements = {
        "{{CLIENT_NAME}}": html.escape(client.display_name),
        "{{SCOPE_ITEMS}}": scope_items,
        "{{RESOURCE_ITEMS}}": resource_items,
        "{{REQUEST_ID}}": html.escape(request_id, quote=True),
        "{{CSRF_TOKEN}}": html.escape(csrf_token, quote=True),
    }
    page = CONSENT_TEMPLATE
    for placeholder, value in replacements.items():
        page = page.replace(placeholder, value)
    return HTMLResponse(
        content=page,
        headers={
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        },
    )


@app.post("/consent")
async def submit_consent(request: Request) -> Response:
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != "application/x-www-form-urlencoded":
        return oidc.authorization_error("invalid_request", "Expected a form submission")
    body = await request.body()
    if len(body) > 8192:
        return oidc.authorization_error("invalid_request", "Consent form is too large")
    try:
        form = parse_qs(
            body.decode("utf-8"),
            keep_blank_values=True,
            strict_parsing=True,
            max_num_fields=3,
        )
    except (UnicodeDecodeError, ValueError):
        return oidc.authorization_error("invalid_request", "Invalid consent form")
    if set(form) != {"request_id", "csrf_token", "decision"} or any(
        len(values) != 1 for values in form.values()
    ):
        return oidc.authorization_error("invalid_request", "Invalid consent form")
    request_id = form["request_id"][0]
    csrf_token = form["csrf_token"][0]
    decision = form["decision"][0]
    if not request_id or not csrf_token or decision not in {"approved", "denied"}:
        return oidc.authorization_error("invalid_request", "Invalid consent form")

    flow_cookie = request.cookies.get(TOKEN_GUARD_AUTHZ_FLOW_COOKIE, "")
    if not flow_cookie:
        return oidc.authorization_error("invalid_request", "Authorization flow expired")
    flow_key = hashlib.sha256(flow_cookie.encode("ascii", errors="ignore")).hexdigest()
    csrf_hash = hashlib.sha256(csrf_token.encode("utf-8")).hexdigest()
    csrf_key = f"tg:consent-csrf:{request_id}:{csrf_hash}"
    try:
        flow_request_id = await redis.get(f"tg:browser-flow:{flow_key}")
        pending_json = await redis.get(f"tg:authz:{request_id}")
    except RedisError:
        return oidc.authorization_error("server_error", "Consent service unavailable", 503)
    if flow_request_id != request_id or not pending_json:
        return oidc.authorization_error("invalid_request", "Authorization flow expired")
    try:
        pending = json.loads(pending_json)
    except json.JSONDecodeError:
        return oidc.authorization_error("invalid_request", "Invalid authorization transaction")
    if not isinstance(pending, dict):
        return oidc.authorization_error("invalid_request", "Invalid authorization transaction")
    try:
        client = await asyncio.to_thread(oauth_clients.get_client, pending.get("client_id", ""))
    except psycopg.Error:
        return oidc.authorization_error("server_error", "Client registry unavailable", 503)
    if not client or not client.permits(pending.get("redirect_uri", ""),
                                         pending.get("requested_scopes", []),
                                         pending.get("requested_resources", [])):
        return oidc.authorization_error("unauthorized_client", "Client registration changed")
    try:
        permitted = await asyncio.to_thread(
            oidc.resource_scopes_permitted,
            pending.get("requested_scopes", []), pending.get("requested_resources", []),
        )
    except psycopg.Error:
        return oidc.authorization_error("server_error", "Resource registry unavailable", 503)
    if not permitted:
        return oidc.authorization_error("invalid_scope", "Scope and resource registration changed")

    try:
        user_id = await oidc.get_session_user_id(request, redis)
        csrf_user_id = await redis.getdel(csrf_key)
    except RedisError:
        return oidc.authorization_error("server_error", "Consent service unavailable", 503)
    if not user_id or pending.get("user_id") != user_id or csrf_user_id != user_id:
        return oidc.authorization_error("invalid_request", "Consent validation failed", 403)
    if decision == "approved" and not dpop.is_thumbprint(pending.get("dpop_jkt")):
        return oidc.authorization_error("invalid_request", "DPoP is required. Start a new sign-in.")

    try:
        submission_locked = await redis.set(
            f"tg:consent-submit:{request_id}",
            secrets.token_urlsafe(16),
            ex=30,
            nx=True,
        )
    except RedisError:
        return oidc.authorization_error("server_error", "Consent service unavailable", 503)
    if not submission_locked:
        return oidc.authorization_error("invalid_request", "Consent was already submitted", 409)

    authorization_code = None
    authorization_code_key = None
    if decision == "approved":
        try:
            issued = await oidc.issue_authorization_code(
                redis, pending, user_id, AUTHORIZATION_CODE_TTL_SECONDS
            )
        except RedisError:
            return oidc.authorization_error("server_error", "Authorization service unavailable", 503)
        if not issued:
            return oidc.authorization_error("server_error", "Could not issue authorization code", 503)
        authorization_code, authorization_code_key = issued

    try:
        await asyncio.to_thread(oidc.save_consent_decision, user_id, pending, decision)
    except Exception:
        if authorization_code_key:
            try:
                await redis.delete(f"tg:code:{authorization_code_key}")
            except RedisError:
                pass
        return oidc.authorization_error("server_error", "Could not record consent", 503)

    try:
        await redis.delete(
            f"tg:authz:{request_id}",
            f"tg:browser-flow:{flow_key}",
            f"tg:consent-submit:{request_id}",
        )
    except RedisError:
        pass

    if decision == "approved":
        redirect = oidc.consent_redirect(
            str(pending["redirect_uri"]),
            {"code": str(authorization_code), "state": str(pending["client_state"])},
        )
    else:
        redirect = oidc.consent_redirect(
            str(pending["redirect_uri"]),
            {"error": "access_denied", "state": str(pending["client_state"])},
        )
    if "application/json" in request.headers.get("accept", "").lower():
        response = JSONResponse(
            content={"redirect_url": redirect.headers["location"]},
            headers={"Cache-Control": "no-store", "Pragma": "no-cache", "Referrer-Policy": "no-referrer"},
        )
        oidc.clear_authorization_flow_cookie(response)
        return response

    oidc.clear_authorization_flow_cookie(redirect)
    return redirect


@app.post("/token")
async def exchange_token(request: Request) -> Response:
    source_ip = request.client.host if request.client else "unknown"
    try:
        retry_after = await rate_limit.consume_token_buckets(
            redis, [rate_limit.token_rate_bucket(source_ip)]
        )
    except RedisError:
        return oidc.oauth_token_error("server_error", "Token service unavailable", 503)
    if retry_after:
        return rate_limit.token_rate_limit_response(retry_after)

    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != "application/x-www-form-urlencoded":
        return oidc.oauth_token_error("invalid_request", "Expected application/x-www-form-urlencoded")
    body = await request.body()
    if len(body) > TOKEN_ENDPOINT_MAX_BODY_BYTES:
        return oidc.oauth_token_error("invalid_request", "Token request is too large")
    try:
        form = parse_qs(
            body.decode("utf-8"),
            keep_blank_values=True,
            strict_parsing=True,
            max_num_fields=8,
        )
    except (UnicodeDecodeError, ValueError):
        return oidc.oauth_token_error("invalid_request", "Invalid token request")

    if any(len(values) != 1 for values in form.values()):
        return oidc.oauth_token_error("invalid_request", "Repeated token parameter")
    grant_type = form.get("grant_type", [""])[0]
    if not grant_type:
        return oidc.oauth_token_error("invalid_request", "Missing grant_type")
    grant_parameters = {
        "authorization_code": {"code", "redirect_uri", "code_verifier"},
        "refresh_token": {"refresh_token", "scope"},
    }
    if grant_type not in grant_parameters:
        return oidc.oauth_token_error("unsupported_grant_type", "Unsupported grant_type")
    if set(form) - grant_parameters[grant_type] - {"grant_type", "client_id"}:
        return oidc.oauth_token_error("invalid_request", "Unknown token parameter")

    client_id = form.get("client_id", [""])[0]
    if not client_id:
        return oidc.oauth_token_error("invalid_request", "Missing client_id")
    try:
        retry_after = await rate_limit.consume_token_buckets(
            redis, [rate_limit.token_rate_bucket(source_ip, client_id, grant_type)]
        )
    except RedisError:
        return oidc.oauth_token_error("server_error", "Token service unavailable", 503)
    if retry_after:
        return rate_limit.token_rate_limit_response(retry_after)
    if (
        min(
            oidc.ACCESS_TOKEN_TTL_SECONDS,
            oidc.REFRESH_TOKEN_TTL_SECONDS,
            oidc.TOKEN_FAMILY_TTL_SECONDS,
        ) <= 0
    ):
        return oidc.oauth_token_error("server_error", "Token endpoint is not configured", 503)
    try:
        client = await asyncio.to_thread(oauth_clients.get_client, client_id)
    except psycopg.Error:
        return oidc.oauth_token_error("server_error", "Client registry unavailable", 503)
    if not client or not client.enabled:
        return oidc.oauth_token_error("invalid_client", "Unknown client_id", 401)

    proof_headers = request.headers.getlist("dpop")
    if not proof_headers:
        return oidc.oauth_token_error("invalid_dpop_proof", "DPoP proof is required")
    if grant_type == "refresh_token":
        refresh_token = form.get("refresh_token", [""])[0]
        if not refresh_token:
            return oidc.oauth_token_error("invalid_request", "Missing refresh_token")
        if len(refresh_token) > 4096:
            return oidc.oauth_token_error("invalid_grant", "Invalid or expired refresh token")
        retry_ids = request.headers.getlist("idempotency-key")
        if retry_ids and (len(retry_ids) != 1 or not BASE64URL_43_PATTERN.fullmatch(retry_ids[0])):
            return oidc.oauth_token_error("invalid_request", "Expected one base64url Idempotency-Key")
        requested_scopes = list(dict.fromkeys(form.get("scope", [""])[0].split()))
        try:
            proof_thumbprint = await oidc.token_proof_thumbprint(redis, proof_headers, request.method)
            refreshed = await asyncio.to_thread(
                oidc.rotate_refresh_token, client_id, refresh_token, requested_scopes,
                proof_thumbprint=proof_thumbprint,
                retry_id=retry_ids[0] if retry_ids else None, retry_cache=refresh_retry_cache,
                allowed_scopes=client.allowed_scopes, allowed_resources=client.allowed_resources,
            )
        except oidc.DPoPNonceRequired as challenge:
            return oidc.dpop_nonce_challenge(challenge.nonce)
        except dpop.DPoPProofError:
            return oidc.oauth_token_error("invalid_dpop_proof", "DPoP proof is invalid or already used")
        except oidc.InvalidRefreshScope:
            return oidc.oauth_token_error("invalid_scope", "Requested scope exceeds the original grant")
        except (psycopg.Error, RedisError, oidc.RefreshRetryUnavailable):
            return oidc.oauth_token_error("server_error", "Token service unavailable", 503)
        if refreshed is None:
            return oidc.oauth_token_error("invalid_grant", "Invalid or expired refresh token")
        return JSONResponse(
            content=refreshed,
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )

    code = form.get("code", [""])[0]
    redirect_uri = form.get("redirect_uri", [""])[0]
    code_verifier = form.get("code_verifier", [""])[0]
    if not all((code, redirect_uri, code_verifier)):
        return oidc.oauth_token_error("invalid_request", "Missing required token parameter")
    if len(code) > 4096 or len(code_verifier) > 128:
        return oidc.oauth_token_error("invalid_request", "Invalid token request parameter")
    if not oidc.TOKEN_GUARD_PRIVATE_KEY_B64 or not oidc.TOKEN_GUARD_KEY_ID:
        return oidc.oauth_token_error("server_error", "Token endpoint is not configured", 503)
    if redirect_uri not in client.redirect_uris:
        return oidc.oauth_token_error("invalid_grant", "redirect_uri does not match")
    try:
        proof_thumbprint = await oidc.token_proof_thumbprint(redis, proof_headers, request.method)
        grant = await oidc.consume_authorization_code(
            redis, code, client_id, redirect_uri, code_verifier,
            proof_thumbprint=proof_thumbprint,
        )
    except oidc.DPoPNonceRequired as challenge:
        return oidc.dpop_nonce_challenge(challenge.nonce)
    except dpop.DPoPProofError:
        return oidc.oauth_token_error("invalid_dpop_proof", "DPoP proof is invalid or already used")
    except RedisError:
        return oidc.oauth_token_error("server_error", "Authorization service unavailable", 503)
    if not grant:
        return oidc.oauth_token_error("invalid_grant", "Authorization code is invalid or expired")
    if not client.permits(redirect_uri, grant.get("granted_scopes", []),
                          grant.get("granted_resources", [])):
        return oidc.oauth_token_error("invalid_grant", "Client registration changed")

    user_id = grant.get("user_id")
    granted_scopes = grant.get("granted_scopes", [])
    granted_resources = grant.get("granted_resources", [])
    nonce = grant.get("nonce")
    if (
        not isinstance(user_id, str)
        or not isinstance(granted_scopes, list)
        or not all(isinstance(value, str) for value in granted_scopes)
        or not isinstance(granted_resources, list)
        or not all(isinstance(value, str) for value in granted_resources)
        or (nonce is not None and not isinstance(nonce, str))
    ):
        return oidc.oauth_token_error("invalid_grant", "Authorization code data is invalid")
    try:
        permitted = await asyncio.to_thread(
            oidc.resource_scopes_permitted, granted_scopes, granted_resources
        )
    except psycopg.Error:
        return oidc.oauth_token_error("server_error", "Resource registry unavailable", 503)
    if not permitted:
        return oidc.oauth_token_error("invalid_grant", "Resource registration changed")

    now = int(time.time())
    scopes = set(granted_scopes)
    audiences = granted_resources or [client_id]
    access_ttl = min(oidc.ACCESS_TOKEN_TTL_SECONDS, oidc.TOKEN_FAMILY_TTL_SECONDS)
    access_expires = now + access_ttl
    try:
        response_body: dict[str, object] = {
            "token_type": "DPoP",
            "expires_in": access_ttl,
            "scope": " ".join(granted_scopes),
        }
        if "openid" in scopes:
            user_claims = await asyncio.to_thread(oidc.get_user_oidc_claims, user_id)
            id_claims: dict[str, object] = {
                "iss": oidc.TOKEN_GUARD_ISSUER,
                "sub": user_id,
                "aud": client_id,
                "exp": now + oidc.ID_TOKEN_TTL_SECONDS,
                "iat": now,
            }
            if nonce is not None:
                id_claims["nonce"] = nonce
            if "profile" in scopes:
                id_claims.update({key: value for key, value in user_claims.items() if key == "name"})
            if "email" in scopes:
                id_claims.update(
                    {key: value for key, value in user_claims.items() if key in {"email", "email_verified"}}
                )
            response_body["id_token"] = oidc.issue_jwt(id_claims, "JWT")
        access_token, refresh_token, refresh_expires_at = await asyncio.to_thread(
            oidc.store_initial_token_grant,
            user_id=user_id,
            client_id=client_id,
            scopes=granted_scopes,
            resources=granted_resources,
            audiences=audiences,
            issued_at=now,
            access_expires_at=access_expires,
            dpop_jkt=proof_thumbprint,
        )
        response_body["access_token"] = access_token
        response_body["refresh_token"] = refresh_token
        response_body["refresh_token_expires_at"] = refresh_expires_at
    except Exception:
        return oidc.oauth_token_error("server_error", "Could not issue tokens", 503)

    return JSONResponse(
        content=response_body,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


@app.post("/introspect")
async def introspect_token(request: Request) -> Response:
    source_ip = request.client.host if request.client else "unknown"
    try:
        retry_after = await rate_limit.consume_token_buckets(
            redis, [rate_limit.introspect_ip_bucket(source_ip)]
        )
    except RedisError:
        return oidc.oauth_token_error("server_error", "Introspection service unavailable", 503)
    if retry_after:
        return rate_limit.rate_limit_response(retry_after, "Too many introspection requests")

    authorization = request.headers.getlist("authorization")
    try:
        resource_server = (
            await asyncio.to_thread(oidc.authenticate_resource_server, authorization[0])
            if len(authorization) == 1 else None
        )
    except psycopg.Error:
        return oidc.oauth_token_error("server_error", "Introspection service unavailable", 503)
    if resource_server is None:
        return JSONResponse(
            status_code=401,
            content={"error": "invalid_client"},
            headers={"WWW-Authenticate": 'Basic realm="introspection"', "Cache-Control": "no-store"},
        )

    try:
        retry_after = await rate_limit.consume_token_buckets(
            redis, [rate_limit.introspect_resource_bucket(resource_server.client_id)]
        )
    except RedisError:
        return oidc.oauth_token_error("server_error", "Introspection service unavailable", 503)
    if retry_after:
        return rate_limit.rate_limit_response(retry_after, "Too many introspection requests")

    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != "application/x-www-form-urlencoded":
        return oidc.oauth_token_error("invalid_request", "Expected application/x-www-form-urlencoded")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > TOKEN_ENDPOINT_MAX_BODY_BYTES:
            return oidc.oauth_token_error("invalid_request", "Introspection request is too large")
        body.extend(chunk)
    try:
        form = parse_qs(
            body.decode("utf-8"), keep_blank_values=True, strict_parsing=True, max_num_fields=8
        )
    except ValueError:
        return oidc.oauth_token_error("invalid_request", "Invalid introspection request")
    tokens = form.get("token", [])
    if len(tokens) != 1 or not tokens[0] or len(form.get("token_type_hint", [])) > 1:
        return oidc.oauth_token_error("invalid_request", "Expected one token and at most one token_type_hint")

    try:
        details = await asyncio.to_thread(oidc.introspect_access_token, tokens[0], resource_server)
    except psycopg.Error:
        return oidc.oauth_token_error("server_error", "Introspection service unavailable", 503)
    return JSONResponse(content=details, headers={"Cache-Control": "no-store"})


@app.get("/.well-known/oauth-authorization-server")
async def authorization_server_metadata() -> Response:
    return JSONResponse(
        content=oidc.authorization_server_metadata(),
        headers={"Cache-Control": "public, max-age=300", "Access-Control-Allow-Origin": "*"},
    )


@app.get("/.well-known/jwks.json")
async def json_web_key_set() -> Response:
    try:
        jwks = oidc.public_jwks()
    except ValueError:
        return JSONResponse(
            status_code=503,
            content={"error": "Signing key is not configured"},
            headers={"Cache-Control": "no-store"},
        )
    return JSONResponse(
        content=jwks,
        headers={"Cache-Control": "public, max-age=300", "Access-Control-Allow-Origin": "*"},
    )


@app.post("/logout")
async def logout(request: Request) -> Response:
    session_cookie = request.cookies.get(oidc.TOKEN_GUARD_SESSION_COOKIE)
    headers = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}
    response: Response = JSONResponse({"status": "signed_out"}, headers=headers)
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    try:
        if content_type == "application/x-www-form-urlencoded":
            body = bytearray()
            async for chunk in request.stream():
                if len(body) + len(chunk) > 1024:
                    return oidc.oauth_token_error("invalid_request", "Logout request is too large")
                body.extend(chunk)
            form = parse_qs(body.decode("utf-8"), strict_parsing=True, max_num_fields=1)
            values = form.get("logout_request", [])
            if len(values) != 1 or not re.fullmatch(r"[A-Za-z0-9_-]{43}", values[0]):
                return oidc.oauth_token_error("invalid_request", "Invalid logout request")

            ticket_hash = hashlib.sha256(values[0].encode("ascii")).hexdigest()
            saved = await redis.getdel(f"tg:demo:logout:request:{ticket_hash}")
            if not saved:
                return oidc.oauth_token_error("invalid_request", "Logout request expired or already used")
            pending = json.loads(saved)
            client_id = pending["client_id"]
            client = await asyncio.to_thread(oauth_clients.get_client, client_id)
            if not client or not client.enabled:
                return oidc.oauth_token_error("invalid_request", "Invalid logout client")
            origin = request.headers.get("origin", "")
            if not any(f"{parts.scheme}://{parts.netloc}" == origin
                       for parts in (urlsplit(uri) for uri in client.redirect_uris)):
                return oidc.oauth_token_error("invalid_request", "Invalid logout origin")
            session_user = await oidc.get_session_user_id(request, redis)
            if not await asyncio.to_thread(
                oidc.revoke_logout_family,
                bytes.fromhex(pending["refresh_hash"]),
                client_id,
                session_user,
            ):
                return oidc.oauth_token_error("invalid_request", "Logout does not match the session")
            now = int(time.time())
            result = oidc.issue_jwt({
                "iss": oidc.TOKEN_GUARD_ISSUER,
                "aud": client_id,
                "iat": now,
                "exp": now + 60,
                "state": pending["state"],
            }, "tg-logout+jwt")
            response = oidc.consent_redirect(
                f"{origin}/logout/callback", {"result": result, "state": pending["state"]}
            )

        if session_cookie:
            session_key = hashlib.sha256(session_cookie.encode("utf-8")).hexdigest()
            await redis.delete(f"tg:session:{session_key}")
    except (RedisError, psycopg.Error, KeyError, TypeError, ValueError):
        return JSONResponse({"error": "Logout service is unavailable"}, status_code=503, headers=headers)

    response.delete_cookie(
        key=oidc.TOKEN_GUARD_SESSION_COOKIE,
        path="/",
        secure=oidc.GOOGLE_REDIRECT_URI.startswith("https://"),
        httponly=True,
        samesite="lax",
    )
    return response


@app.get("/login")
async def start_google_login(request: Request) -> Response:
    if not oidc.GOOGLE_CLIENT_ID or not oidc.GOOGLE_CLIENT_SECRET:
        raise HTTPException(status_code=503, detail="Google sign-in is not configured")

    request_id_values = request.query_params.getlist("request_id")
    if len(request_id_values) > 1 or len(request.query_params) != len(request_id_values):
        raise HTTPException(status_code=400, detail="Invalid authorization continuation")
    request_id = request_id_values[0] if request_id_values else None
    if request_id:
        try:
            pending = await redis.get(f"tg:authz:{request_id}")
        except RedisError:
            raise HTTPException(status_code=503, detail="Authorization service is unavailable") from None
        if not pending:
            raise HTTPException(status_code=400, detail="Authorization request expired")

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
    if request_id:
        transaction["request_id"] = request_id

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
            "prompt": "select_account",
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
    request_id = transaction.get("request_id")
    if request_id is not None and not isinstance(request_id, str):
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

    if request_id:
        response = RedirectResponse(
            url=f"/authorize?{urlencode({'request_id': request_id})}",
            status_code=303,
            headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
        )
    else:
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

