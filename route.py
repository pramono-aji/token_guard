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
from typing import AsyncIterator
from urllib.parse import parse_qs, urlencode

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
import oidc
from migration import apply_migrations
import psycopg
from redis.asyncio import Redis
from redis.exceptions import RedisError


DATABASE_URL = os.environ.get("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL must be configured")
OAUTH_CLIENT_ID = os.environ.get("OAUTH_CLIENT_ID", "")
OAUTH_REDIRECT_URI = os.environ.get("OAUTH_REDIRECT_URI", "")
OAUTH_ALLOWED_SCOPES = set(os.environ.get("OAUTH_ALLOWED_SCOPES", "").split())
OAUTH_ALLOWED_RESOURCES = set(os.environ.get("OAUTH_ALLOWED_RESOURCES", "").split())
TOKEN_GUARD_AUTHZ_FLOW_COOKIE = oidc.TOKEN_GUARD_AUTHZ_FLOW_COOKIE
AUTHORIZATION_REQUEST_TTL_SECONDS = int(
    os.environ.get("AUTHORIZATION_REQUEST_TTL_SECONDS", "600")
)
AUTHORIZATION_CODE_TTL_SECONDS = int(os.environ.get("AUTHORIZATION_CODE_TTL_SECONDS", "60"))
PKCE_CHALLENGE_PATTERN = re.compile(r"^[A-Za-z0-9_-]{43}$")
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


@app.get("/authorize")
async def authorize(request: Request) -> Response:
    if not OAUTH_CLIENT_ID or not OAUTH_REDIRECT_URI:
        return oidc.authorization_error(
            "server_error", "OAuth client configuration is missing", status_code=503
        )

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
            resource_values = request.query_params.getlist("resource")
        except ValueError as error:
            return oidc.authorization_error("invalid_request", f"Missing or repeated {error.args[0]}")

        if client_id != OAUTH_CLIENT_ID:
            return oidc.authorization_error("unauthorized_client", "Unknown client_id")
        if redirect_uri != OAUTH_REDIRECT_URI:
            return oidc.authorization_error("invalid_request", "redirect_uri does not match registration")
        if response_type != "code":
            return oidc.authorization_error("unsupported_response_type", "Only response_type=code is supported")
        if not client_state or len(client_state) > 512:
            return oidc.authorization_error("invalid_request", "Invalid state")
        scopes = scope_value.split() if scope_value else []
        if len(scopes) != len(set(scopes)) or not set(scopes).issubset(OAUTH_ALLOWED_SCOPES):
            return oidc.authorization_error("invalid_scope", "One or more scopes are not allowed")
        if not PKCE_CHALLENGE_PATTERN.fullmatch(code_challenge or "") or challenge_method != "S256":
            return oidc.authorization_error("invalid_request", "A valid S256 PKCE challenge is required")
        if any(not item or item not in OAUTH_ALLOWED_RESOURCES for item in resource_values):
            return oidc.authorization_error("invalid_target", "One or more resources are not allowed")
        if nonce is not None and len(nonce) > 512:
            return oidc.authorization_error("invalid_request", "Invalid nonce")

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
    resource_items = "".join(
        f"<li>{html.escape(resource)}</li>" for resource in resources
    ) or "<li>None</li>"
    client_id = html.escape(str(pending.get("client_id", "")))
    page = (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta name="color-scheme" content="light"><title>Review access · Token Guard</title>'
        "<style>"
        ":root{font-family:Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;color:#19263a;background:#f3f6fb;font-synthesis:none}"
        "*{box-sizing:border-box}body{min-height:100vh;margin:0;background:radial-gradient(ellipse at 82% 0%,#e1eaff 0,transparent 44%),#f3f6fb}"
        ".shell{width:min(100% - 32px,680px);margin:0 auto;padding:30px 0}.brand{display:flex;align-items:center;gap:11px;margin:0 0 24px;color:#34435a;font-size:14px;font-weight:700}"
        ".mark{display:grid;width:35px;height:35px;place-items:center;border-radius:11px;background:#315ce8;color:white;font-size:12px;font-weight:800;box-shadow:0 5px 14px #315ce833}.brand small{margin-left:auto;color:#7e8ba0;font-size:10px;letter-spacing:.13em}"
        ".card{padding:clamp(24px,5vw,42px);border:1px solid #e4eaf2;border-radius:22px;background:white;box-shadow:0 22px 70px #29476f12}.eyebrow{margin:0 0 10px;color:#315ce8;font-size:11px;font-weight:800;letter-spacing:.14em;text-transform:uppercase}"
        "h1{margin:0;color:#172438;font-size:clamp(28px,5vw,36px);line-height:1.12;letter-spacing:-.04em}.lead{display:flex;align-items:center;gap:12px;margin:22px 0 26px;color:#607087;font-size:15px;line-height:1.55}"
        ".client{display:grid;flex:none;width:42px;height:42px;place-items:center;border:1px solid #e3e9f2;border-radius:13px;background:#f7f9fc;color:#52627a;font-size:10px;font-weight:800;letter-spacing:.05em}.lead strong{color:#23334b}"
        ".permissions{display:grid;grid-template-columns:1fr 1fr;gap:14px}.permission{min-width:0;padding:17px;border:1px solid #e7ecf3;border-radius:15px;background:#fbfcfe}h2{margin:0 0 13px;color:#43536b;font-size:12px;font-weight:750;letter-spacing:.04em;text-transform:uppercase}"
        "ul{display:flex;flex-wrap:wrap;gap:8px;margin:0;padding:0;list-style:none}li{max-width:100%;overflow-wrap:anywhere;padding:7px 10px;border:1px solid #e5eaf2;border-radius:9px;background:white;color:#33445d;font-size:12px;line-height:1.35}"
        ".privacy{display:flex;gap:10px;margin:18px 0 22px;padding:13px 14px;border-radius:12px;background:#f2f6ff;color:#65758e;font-size:12px;line-height:1.55}.privacy b{color:#3f5270}"
        ".actions{display:flex;gap:10px}.actions button{flex:1;min-height:46px;padding:11px 14px;border:1px solid transparent;border-radius:11px;font:inherit;font-size:14px;font-weight:700;cursor:pointer;transition:background .15s ease,transform .15s ease}.actions button:hover{transform:translateY(-1px)}"
        ".approve{background:#315ce8;color:white;box-shadow:0 7px 16px #315ce82b}.approve:hover{background:#244bc9}.deny{border-color:#dfe5ee!important;background:white;color:#54637a}.deny:hover{background:#f5f7fa}.actions button:focus-visible{outline:3px solid #8da9ff;outline-offset:3px}"
        ".footer{margin:17px 2px 0;color:#8a96a8;font-size:11px;line-height:1.5}@media(max-width:520px){.shell{width:min(100% - 22px,680px);padding-top:20px}.brand{margin-bottom:17px}.card{border-radius:18px}.permissions{grid-template-columns:1fr}.actions{flex-direction:column-reverse}}"
        "</style></head><body><div class="
        '"shell"><header class="brand"><span class="mark" aria-hidden="true">TG</span>'
        "<span>Token Guard</span><small>SECURE AUTHORIZATION</small></header>"
        '<main class="card"><p class="eyebrow">Permission request</p>'
        "<h1>Review access</h1>"
        f'<p class="lead"><span class="client" aria-hidden="true">APP</span><span><strong>{client_id}</strong> is requesting access to your account.</span></p>'
        '<div class="permissions"><section class="permission"><h2>Requested scopes</h2>'
        f'<ul>{scope_items}</ul></section><section class="permission"><h2>Resources</h2><ul>{resource_items}</ul></section></div>'
        '<div class="privacy"><span aria-hidden="true">●</span><span>Approve only if you recognize this application. You can deny the request and return to the app.</span></div>'
        '<form method="post" action="/consent">'
        f'<input type="hidden" name="request_id" value="{html.escape(request_id)}">'
        f'<input type="hidden" name="csrf_token" value="{html.escape(csrf_token)}">'
        '<div class="actions"><button class="deny" type="submit" name="decision" value="denied">Deny</button>'
        '<button class="approve" type="submit" name="decision" value="approved">Approve access</button></div>'
        '</form></main><p class="footer">Your choice is recorded by Token Guard. Approval returns an authorization code to the registered app.</p></div></body></html>'
    )
    return HTMLResponse(
        content=page,
        headers={
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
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
        user_id = await oidc.get_session_user_id(request, redis)
        csrf_user_id = await redis.getdel(csrf_key)
    except RedisError:
        return oidc.authorization_error("server_error", "Consent service unavailable", 503)
    if not user_id or pending.get("user_id") != user_id or csrf_user_id != user_id:
        return oidc.authorization_error("invalid_request", "Consent validation failed", 403)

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
        authorization_code = secrets.token_urlsafe(32)
        authorization_code_key = hashlib.sha256(
            authorization_code.encode("ascii")
        ).hexdigest()
        code_payload = {
            "client_id": pending.get("client_id"),
            "redirect_uri": pending.get("redirect_uri"),
            "user_id": user_id,
            "code_challenge": pending.get("code_challenge"),
            "code_challenge_method": pending.get("code_challenge_method"),
            "granted_scopes": pending.get("requested_scopes", []),
            "granted_resources": pending.get("requested_resources", []),
            "nonce": pending.get("nonce"),
            "issued_at": int(time.time()),
        }
        try:
            stored = await redis.set(
                f"tg:code:{authorization_code_key}",
                json.dumps(code_payload),
                ex=AUTHORIZATION_CODE_TTL_SECONDS,
                nx=True,
            )
        except RedisError:
            return oidc.authorization_error("server_error", "Authorization service unavailable", 503)
        if not stored:
            return oidc.authorization_error("server_error", "Could not issue authorization code", 503)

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
    oidc.clear_authorization_flow_cookie(redirect)
    return redirect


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

