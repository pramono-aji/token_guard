# Token Guard

Small FastAPI service and plain JavaScript demo client for an OAuth 2.0
authorization-code flow with PKCE and Google sign-in.

The demo client starts the flow at `/authorize`, receives the one-time code at
`/callback`, and immediately posts it with its PKCE verifier to Token Guard's
`/token` endpoint. Token Guard consumes the code atomically and returns a
short-lived opaque access token, a refresh token, and a signed ID token when
`openid` was requested. PostgreSQL stores hashes of the access and refresh tokens.
The demo displays the token values once on its result page. It holds them only
in process memory for up to 60 seconds and consumes them on the first result
page request.

Token Guard signs ID tokens with RS256 and publishes the public signing key at
`/.well-known/jwks.json`. Before displaying a successful result, the demo
verifies the ID token signature and checks its issuer, audience, expiry, and
nonce.
