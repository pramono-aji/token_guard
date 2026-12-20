"""Single-process OIDC fixture for the isolated Compose test network."""

import base64
import hashlib
import hmac
import re
import secrets
import time
from urllib.parse import parse_qs, urlencode

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse
from joserfc import jwt
from joserfc.jwk import RSAKey


ISSUER = "http://oidc-provider:3000"
CLIENT_ID = "integration-upstream"
CLIENT_SECRET = "integration-upstream-only"
CALLBACK = "http://token-guard.integration.test:3000/oidc/callback"
KEY_ID = "upstream-integration-key"
signing_key = RSAKey.generate_key(2048, {"kid": KEY_ID, "use": "sig", "alg": "RS256"})
codes: dict[str, tuple[str, str, float]] = {}
app = FastAPI()


@app.get("/.well-known/openid-configuration")
def discovery():
    return {
        "issuer": ISSUER,
        "authorization_endpoint": f"{ISSUER}/authorize",
        "token_endpoint": f"{ISSUER}/token",
        "jwks_uri": f"{ISSUER}/jwks",
    }


@app.get("/jwks")
def jwks():
    return {"keys": [signing_key.as_dict(private=False)]}


@app.get("/authorize")
async def authorize(request: Request):
    params = request.query_params
    challenge, nonce, state = (params.get(name, "") for name in ("code_challenge", "nonce", "state"))
    if (
        params.get("client_id") != CLIENT_ID or params.get("redirect_uri") != CALLBACK
        or params.get("response_type") != "code" or params.get("code_challenge_method") != "S256"
        or "openid" not in params.get("scope", "").split()
        or not re.fullmatch(r"[A-Za-z0-9_-]{43}", challenge)
        or not nonce or not state
    ):
        return JSONResponse({"error": "invalid_request"}, status_code=400)

    if params.get("test_invalid_nonce") == "1":
        nonce = secrets.token_urlsafe(32)
    code = secrets.token_urlsafe(32)
    codes[code] = (challenge, nonce, time.monotonic() + 60)
    return RedirectResponse(f"{CALLBACK}?{urlencode({'code': code, 'state': state})}", status_code=302)


@app.post("/token")
async def exchange(request: Request):
    form = parse_qs((await request.body()).decode("ascii"))
    if (
        form.get("client_id") != [CLIENT_ID] or form.get("client_secret") != [CLIENT_SECRET]
        or form.get("redirect_uri") != [CALLBACK] or form.get("grant_type") != ["authorization_code"]
    ):
        return JSONResponse({"error": "invalid_request"}, status_code=400)
    code = form.get("code", [""])[0]
    verifier = form.get("code_verifier", [""])[0]
    grant = codes.get(code)
    if grant is None or grant[2] <= time.monotonic() or not re.fullmatch(r"[A-Za-z0-9._~-]{43,128}", verifier):
        return JSONResponse({"error": "invalid_grant"}, status_code=400)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=")
    if not hmac.compare_digest(challenge, grant[0].encode("ascii")):
        return JSONResponse({"error": "invalid_grant"}, status_code=400)
    del codes[code]
    now = int(time.time())
    id_token = jwt.encode({"alg": "RS256", "kid": KEY_ID, "typ": "JWT"}, {
        "iss": ISSUER, "sub": "integration-user", "aud": CLIENT_ID,
        "iat": now, "exp": now + 60, "nonce": grant[1],
        "name": "Integration User", "email": "integration@example.test", "email_verified": True,
    }, signing_key)
    return {"id_token": id_token, "access_token": secrets.token_urlsafe(32), "token_type": "Bearer"}
