# Token Guard

Small FastAPI service and plain JavaScript demo client for an OAuth 2.0
authorization-code flow with PKCE and Google sign-in.

The demo client starts the flow at `/authorize`, receives the one-time code at
`/callback`, and immediately posts it with its PKCE verifier to Token Guard's
`/token` endpoint. Token Guard consumes the code atomically and returns a
short-lived opaque access token, a refresh token, and a signed ID token when
`openid` was requested. PostgreSQL stores hashes of the access and refresh tokens.
The demo stores the access and refresh tokens encrypted in Redis until the
refresh token expires. Its session cookie contains only a random session ID.
The result page still displays the returned token values once.

Token Guard signs ID tokens with RS256 and publishes the public signing key at
`/.well-known/jwks.json`. Before displaying a successful result, the demo
verifies the ID token signature and checks its issuer, audience, expiry, and
nonce.

To refresh, send a form-encoded `POST /token` with
`grant_type=refresh_token`, `client_id`, and the current `refresh_token`.
Each successful refresh returns a new opaque access token and refresh token.
Replace the previous refresh token and serialize refresh requests for each
session. Reusing a consumed refresh token revokes its family and returns
`invalid_grant`. An optional `scope` can narrow the new access token to a subset
of the original grant.
