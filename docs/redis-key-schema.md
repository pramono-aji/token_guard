# Redis key contract

Redis stores short-lived authorization-flow state and Token Guard browser
sessions. PostgreSQL stores user identities and consent audit records.

All IDs and secrets are generated with a cryptographically secure random
generator. Redis keys containing browser tokens, authorization codes, or OIDC
state use SHA-256 hashes of those values. Values are JSON encoded. TTLs below
are initial local-demo policy and can be tuned later.

## Keys

### Demo client's OAuth transaction

`tg:demo:oauth:<sha256(client_state)>`

TTL: 10 minutes. The demo client stores the original state, its PKCE verifier,
its OIDC nonce, and its DPoP private key in an AES-256-GCM encrypted record.
The Redis key is authenticated as additional data. The state cookie is
HttpOnly and SameSite=Lax and is cleared when the callback is handled.

After Token Guard returns an authorization code, the demo client consumes the
pending record and posts the code with its PKCE verifier and a signed DPoP
proof to `/token`.

### Demo client session

`tg:demo:session:<sha256(session_id)>`

Expires at the refresh token deadline returned by Token Guard. The demo stores
the access and refresh tokens, their expiry times, the DPoP private key, and the
validated subject (when available) in an AES-256-GCM encrypted record. The
record contains a version, IV, authentication tag, and ciphertext. The Redis key is authenticated
as additional data. The encryption key lives in the demo server configuration.
The browser gets the random session ID through the `tg_demo_session` cookie,
which is HttpOnly, SameSite=Lax, and Secure over HTTPS. The sign-out callback
deletes the session record and its private key.

### Pending authorization

`tg:authz:<request_id>`

TTL: 10 minutes.

```json
{
  "client_id": "demo-client",
  "redirect_uri": "http://localhost:5000/callback",
  "client_state": "opaque-client-state",
  "code_challenge": "base64url-sha256-challenge",
  "code_challenge_method": "S256",
  "dpop_jkt": "base64url-jwk-thumbprint",
  "requested_scopes": ["orders:read"],
  "requested_resources": ["https://api.example.test/orders"],
  "nonce": "client-oidc-nonce-or-null",
  "user_id": null,
  "created_at": 1797292800
}
```

`user_id` is set after Google authentication. Before redirecting to Google,
Token Guard sets a random, per-flow browser cookie (HttpOnly, Secure in HTTPS,
SameSite=Lax) and stores a lookup from its hash to the request ID:

`tg:browser-flow:<sha256(flow_cookie)>` -> `<request_id>`

This browser-flow lookup has the same TTL as the pending authorization. It lets
the callback and consent page find the correct flow without relying on process
memory. Clear the cookie and delete this key when the flow completes or expires.

When `/consent` is rendered, generate a one-time CSRF token and include it in
the form. Store the user ID under
`tg:consent-csrf:<request_id>:<sha256(csrf_token)>` with the authorization
request TTL. On POST, retrieve and delete that key once, then verify that its
user ID matches the active session and pending request before applying the
decision.

### Google OIDC transaction

`tg:oidc:<sha256(oidc_state)>`

TTL: 5 minutes. Create an independent OIDC `state` and `nonce`; do not reuse
the demo client's OAuth `state`.

```json
{
  "request_id": "random-authorization-request-id",
  "nonce": "random-oidc-nonce",
  "created_at": "2026-12-15T00:00:00.000Z"
}
```

If Token Guard uses PKCE for its Google authorization-code exchange, also keep
the Google-specific verifier in this short-lived record. This is distinct from
the demo client's verifier, which Token Guard must never receive before
`/token`. Consume this transaction once when handling `/oidc/callback`.

### Authorization code

`tg:code:<sha256(raw_authorization_code)>`

TTL: 60 seconds. The raw random code is returned only to the registered
redirect URI; do not log it.

```json
{
  "client_id": "demo-client",
  "redirect_uri": "http://localhost:5000/callback",
  "user_id": "application-generated-user-uuid",
  "code_challenge": "base64url-sha256-challenge",
  "code_challenge_method": "S256",
  "dpop_jkt": "base64url-jwk-thumbprint",
  "granted_scopes": ["orders:read"],
  "granted_resources": ["https://api.example.test/orders"],
  "nonce": "client-oidc-nonce-or-null",
  "issued_at": 1797292800
}
```

At `/token`, check the client, exact redirect URI, PKCE verifier, expiry, and
required DPoP thumbprint. A Redis Lua script checks the code against the
validated proof's thumbprint and deletes the code only if all checks pass.
Concurrent redemptions cannot both succeed.
A missing key (including after successful deletion) is rejected as an invalid
grant. Token Guard stores access and refresh token hashes in PostgreSQL and
returns the raw opaque tokens to the client. When requested, it also returns a
signed ID token.

### Token Guard login session

`tg:session:<sha256(raw_session_cookie)>`

TTL: 8 hours initially.

```json
{
  "user_id": "application-generated-user-uuid",
  "created_at": "2026-12-15T00:00:00.000Z"
}
```

Set the raw random session cookie only in the browser, with HttpOnly, Secure in
HTTPS, SameSite=Lax, and Path attributes. Redis stores its hash, never its raw
value. Logout deletes this key and clears the cookie.

### DPoP proof replay

`tg:dpop:replay:<receiver>:<jwk_thumbprint>:<sha256(jti)>`

A validated proof reserves its identifier with one atomic `SET NX EX`. The
receiver is a server-configured identifier shared by replicas. Each reservation
stores a marker for 65 seconds, covering the 60-second proof age limit and five
seconds of future clock tolerance. Redis errors prevent reservation.
Token Guard uses the receiver `token-guard` for both code exchange and refresh,
so a proof already used for either grant cannot be reused at `/token`.
The Orders API uses the receiver `orders-api` for protected resource requests.
The Billing API uses `billing-api` for its separate proof replay namespace.

### Token endpoint DPoP nonce

`tg:dpop:nonce:token-guard:<sha256(nonce)>`

TTL: 60 seconds. The value is the DPoP public key thumbprint. Token Guard
generates an opaque nonce when a valid proof has a missing, expired, or
mismatched nonce, then returns it in the `DPoP-Nonce` header. The nonce may be
used with multiple proofs from that key until it expires. Token Guard checks
the nonce before reserving the proof ID or consuming the grant.

### Orders API DPoP nonce

`tg:dpop:nonce:orders-api:<sha256(nonce)>`

TTL: 60 seconds. The value is the bound DPoP public key thumbprint. The Orders
API challenges a valid proof with a missing, expired, or mismatched nonce using
`401`, `WWW-Authenticate: DPoP error="use_dpop_nonce"`, and `DPoP-Nonce`.
Token Guard token-endpoint nonces do not work at Orders. Orders checks its nonce
before reserving the proof identifier; a fresh proof must accompany the retry.
The Billing API uses the same format under `tg:dpop:nonce:billing-api:`; nonces
from one resource server cannot be used at the other.

### Refresh retry response

`tg:refresh:retry:<sha256(successor_refresh_token)>`

TTL: 15 seconds. When a refresh request provides an `Idempotency-Key`, Token
Guard AES-GCM encrypts the issued response, the hash of the request ID, the
requested scopes, and the access token expiry. The Redis key is authenticated
as additional data. A retry can read the response only after PostgreSQL has
committed the matching successor and verified that the family and successor
are still active. Token Guard checks the DPoP binding and proof replay before
looking up the cached response.

## Completion and expiry

On approval or denial, write the consent decision to PostgreSQL, then delete
the pending authorization and browser-flow keys. On success or failure at the
Google callback, consume the OIDC transaction. Redis TTLs remove abandoned
flows, unused codes, and expired sessions. Demo-session access and refresh
tokens are stored as ciphertext. Raw authorization codes and session cookie
values are kept out of Redis.
