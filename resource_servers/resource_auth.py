"""Reusable introspection and DPoP authorization for a resource server."""

import asyncio
import base64
import hashlib
from http.client import HTTPException as HTTPTransportError
import hmac
import json
import secrets
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request as URLRequest, build_opener

from fastapi import HTTPException, Request
from redis.asyncio import Redis
from redis.exceptions import RedisError

import dpop


NO_STORE = {"Cache-Control": "no-store"}
NONCE_TTL_SECONDS = 60


class RejectRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


introspection_http = build_opener(RejectRedirects())


class ResourceAuthorizer:
    def __init__(
        self, *, client_id: str, client_secret: str, audience: str,
        introspection_url: str, redis: Redis,
    ) -> None:
        self.client_id = client_id
        self.client_secret = client_secret
        self.audience = audience
        self.introspection_url = introspection_url
        self.redis = redis

    def _introspect(self, token: str) -> dict[str, object]:
        if not self.client_id or not self.client_secret or not self.audience:
            raise HTTPException(503, "Token validation unavailable", headers=NO_STORE)

        credentials = base64.b64encode(
            f"{self.client_id}:{self.client_secret}".encode()
        ).decode("ascii")
        check = URLRequest(
            self.introspection_url,
            data=urlencode({"token": token, "token_type_hint": "access_token"}).encode("ascii"),
            headers={
                "Authorization": f"Basic {credentials}",
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            },
            method="POST",
        )
        try:
            with introspection_http.open(check, timeout=3) as response:
                details = json.loads(response.read(16_384))
            if not isinstance(details, dict) or type(details.get("active")) is not bool:
                raise ValueError("Invalid introspection response")
        except HTTPError as error:
            with error:
                retry_after = error.headers.get("Retry-After", "") if error.code == 429 else ""
            headers = NO_STORE
            if retry_after.isascii() and retry_after.isdecimal():
                headers = {**NO_STORE, "Retry-After": retry_after}
            raise HTTPException(503, "Token validation unavailable", headers=headers) from None
        except (OSError, ValueError, HTTPTransportError):
            raise HTTPException(503, "Token validation unavailable", headers=NO_STORE) from None
        return details

    def _nonce_key(self, nonce: str) -> str:
        return f"tg:dpop:nonce:{self.client_id}:{hashlib.sha256(nonce.encode('ascii')).hexdigest()}"

    async def authorize(self, request: Request, *, scope: str, public_url: str) -> None:
        headers = request.headers.getlist("authorization")
        if not headers:
            raise HTTPException(
                401, "DPoP access token required",
                headers={**NO_STORE, "WWW-Authenticate": 'DPoP algs="ES256"'},
            )
        parts = headers[0].split()
        invalid_token = HTTPException(
            401, "Invalid access token",
            headers={**NO_STORE, "WWW-Authenticate": 'DPoP error="invalid_token"'},
        )
        if (
            len(headers) != 1 or len(parts) != 2 or parts[0].lower() != "dpop"
            or len(parts[1]) > 4096
        ):
            raise invalid_token

        token = parts[1]
        details = await asyncio.to_thread(self._introspect, token)
        audiences = details.get("aud")
        if isinstance(audiences, str):
            audiences = [audiences]
        if (
            not details["active"] or details.get("token_type") != "DPoP"
            or not isinstance(audiences, list) or self.audience not in audiences
        ):
            raise invalid_token

        confirmation = details.get("cnf")
        thumbprint = confirmation.get("jkt") if isinstance(confirmation, dict) else None
        if not isinstance(thumbprint, str) or not dpop.is_thumbprint(thumbprint):
            raise invalid_token
        try:
            proof = dpop.validate_dpop_proof(
                request.headers.getlist("dpop"), method=request.method, url=public_url,
                access_token=token, expected_thumbprint=thumbprint,
            )
            nonce = proof.nonce
            nonce_key = (
                self._nonce_key(nonce)
                if nonce and len(nonce) == 43 and nonce.isascii() else None
            )
            nonce_owner = await self.redis.get(nonce_key) if nonce_key else None
            if nonce_owner is None or not hmac.compare_digest(nonce_owner, thumbprint.encode("ascii")):
                challenge = secrets.token_urlsafe(32)
                if not await self.redis.set(
                    self._nonce_key(challenge), thumbprint, nx=True, ex=NONCE_TTL_SECONDS,
                ):
                    raise RedisError("Could not store the DPoP nonce")
                raise HTTPException(
                    401, "A current DPoP nonce is required",
                    headers={
                        **NO_STORE,
                        "WWW-Authenticate": 'DPoP error="use_dpop_nonce"',
                        "DPoP-Nonce": challenge,
                    },
                )
            await dpop.claim_dpop_proof(self.redis, proof, receiver=self.client_id)
        except dpop.DPoPProofError:
            raise HTTPException(
                401, "Invalid DPoP proof",
                headers={**NO_STORE, "WWW-Authenticate": 'DPoP error="invalid_dpop_proof"'},
            ) from None
        except RedisError:
            raise HTTPException(503, "Token validation unavailable", headers=NO_STORE) from None

        granted_scopes = details.get("scope", "")
        if not isinstance(granted_scopes, str) or scope not in granted_scopes.split():
            raise HTTPException(
                403, f"The {scope} scope is required",
                headers={
                    **NO_STORE,
                    "WWW-Authenticate": f'DPoP error="insufficient_scope", scope="{scope}"',
                },
            )

    def require_scope(self, scope: str, public_url: str):
        async def dependency(request: Request) -> None:
            await self.authorize(request, scope=scope, public_url=public_url)

        return dependency
