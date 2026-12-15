# Token Guard

Small FastAPI service and plain JavaScript demo client for an OAuth 2.0
authorization-code flow with PKCE and Google sign-in.

The demo client starts the flow at `/authorize`, receives the one-time code at
`/callback`, and immediately posts it with its PKCE verifier to Token Guard's
`/token` endpoint. Token Guard consumes the code atomically and returns a
short-lived signed access token and, when `openid` was requested, an ID token.
The demo displays the token values once on its result page. It holds them only
in process memory for up to 60 seconds and consumes them on the first result
page request; refreshing cannot retrieve them again. Tokens are not saved to
Redis or PostgreSQL. Authorization codes, pending transactions, and browser
sessions are short-lived Redis entries. Users, Google identities, and consent
audit decisions live in PostgreSQL.
