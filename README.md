# Token Guard

Small FastAPI service and plain JavaScript demo client for an OAuth 2.0
authorization-code flow with PKCE and Google sign-in.

### OAuth client registration

Migration `0005_oauth_clients.sql` creates public OAuth client registrations with
an array of exact redirect URIs and a display name shown on the consent page.
Clients have no secret; `/authorize` requires S256
PKCE and a DPoP key thumbprint, while `/token` requires a matching DPoP proof.
The client must be enabled and its requested scopes and resources must be
registered. Token Guard checks registration again before consent redirects,
code exchange, refresh, and browser logout. Invalid redirect URIs receive a
local error response; Token Guard never redirects to them.
Introspection also reports existing access tokens as inactive while their
issuing client is disabled. Re-enabling the client restores any tokens that
have not expired or been revoked.

After starting the stack, explicitly register the demo once with
`docker compose --profile setup run --build --rm oauth-client-setup`. This command
reads the demo ID, redirect URI, and API audiences from `.env`. It does not
overwrite an existing registration. To register another public client, run
`python register_oauth_client.py CLIENT_ID --display-name "App Name" --redirect-uri HTTPS_CALLBACK --scope
openid --scope orders:read --resource ORDERS_AUDIENCE` inside the Token Guard
image with `DATABASE_URL` set. Repeat `--redirect-uri`, `--scope`, and
`--resource` as needed. PostgreSQL is the source of truth for these grants.

The demo client starts the flow at `/authorize`, receives the one-time code at
`/callback`, and immediately posts it with its PKCE verifier to Token Guard's
`/token` endpoint. Token Guard consumes the code atomically and returns a
short-lived opaque access token, a refresh token, and a signed ID token when
`openid` was requested. PostgreSQL stores hashes of the access and refresh tokens.
The demo stores the access and refresh tokens encrypted in Redis until the
refresh token expires. Its session cookie contains only a random session ID.
The result page still displays the returned token values once.
Token Guard records explicit consent decisions per user and client. A later
authorization skips the consent page when the latest approval covers all
requested scopes and resources; expanded access or a later denial prompts
again. Each authorization still receives a fresh one-use code.
Clients can request `prompt=consent` on `/authorize` to show the consent page
again even when a prior approval covers the request.

Token Guard signs ID tokens with RS256 and publishes the public signing key at
`/.well-known/jwks.json`. Before displaying a successful result, the demo
verifies the ID token signature and checks its issuer, audience, expiry, and
nonce.
`/.well-known/oauth-authorization-server` publishes RFC 8414 metadata for the
configured issuer, authorization and token endpoints, JWKS, introspection,
PKCE, and supported DPoP algorithm. API scopes are registered dynamically, so
the document does not publish a fixed `scopes_supported` list.

To refresh, send a form-encoded `POST /token` with
`grant_type=refresh_token`, `client_id`, and the current `refresh_token`.
Each successful refresh returns a new opaque access token and refresh token.
Replace the previous refresh token and serialize refresh requests for each
session. Reusing a consumed refresh token revokes its family and returns
`invalid_grant`. An optional `scope` can narrow the new access token to a subset
of the original grant.

### DPoP code exchange and refresh

Send `dpop_jkt` to `/authorize` to bind the authorization code to the
client's public key. At `POST /token`, send a fresh signed proof in the
`DPoP` header. Its `htu` must match `DPOP_TOKEN_ENDPOINT_URL`, which defaults
to `TOKEN_GUARD_TOKEN_URL` in Compose and the configured issuer followed by
`/token` when running Token Guard directly. A valid proof issues opaque
tokens with `token_type: DPoP`. Refresh requires a fresh proof from the same
key and returns a new token pair with the same binding. Refresh-token reuse
revokes the family after Token Guard verifies the key binding.

At `POST /token`, a valid proof with a missing or stale nonce receives
`400 use_dpop_nonce` and a `DPoP-Nonce` header. Retry with a fresh proof that
includes the header value as its `nonce` claim. The challenge leaves the code
or refresh token available. Token Guard nonces are bound to the proof key and
expire after 60 seconds. The demo handles the challenge automatically and
keeps the same refresh `Idempotency-Key`.

To recover a lost refresh response, include an `Idempotency-Key` header with
the base64url encoding of 32 random bytes. Within 15 seconds of rotation, repeat
the same refresh request and key with a new DPoP proof from the same signing
key. Token Guard returns the original token pair while its successor remains
usable. A different request ID, changed scope, or expired grace window follows
the normal reuse policy. The demo retries once if the token response cannot
be read. Set `REFRESH_RETRY_ENCRYPTION_KEY_B64` to a separate base64-encoded
32-byte key shared by Token Guard replicas.

Token Guard requires DPoP for authorization-code exchange, refresh, and Orders
access. Every token family carries a key thumbprint in PostgreSQL. Start this
version with a fresh PostgreSQL database and Redis instance.

New demo sign-ins generate a DPoP key on the backend. The backend signs code
exchange, refresh, and Orders requests with that key. Redis holds the encrypted
key during sign-in and then with the encrypted demo session. Sign-out removes
the session and its key.

### Sign out

The demo submits one browser POST to Token Guard's `/logout`. Token Guard
revokes the token family, clears its browser session, and redirects to
`/logout/callback` on the registered client origin. The demo verifies the signed
result and clears its own session. The browser flow uses the same-site origins
in local Compose. Google shows its account chooser at the next sign-in.

### API smoke checks

With the local Compose stack running and Orders introspection configured, run
`python3 scripts/api_smoke.py smoke`. Run one check with, for example,
`python3 scripts/api_smoke.py introspect-wrong-audience`, or list the available
cases with `python3 scripts/api_smoke.py --help`.

The runner uses Python and psycopg inside the Token Guard container. It creates
disposable rows in the local Compose PostgreSQL database and removes them after
each case. The checks cover health, DPoP Orders authorization, introspection,
and refresh rotation. They can run without Google sign-in.

### API integration tests

Run `python3 scripts/run_integration.py` with Docker Compose and OpenSSL
installed. To select cases, pass pytest arguments such as `-k logout`.
The runner creates a separate Compose project with its own PostgreSQL and
Redis volumes, generates test keys, and removes the project and volumes on
exit. The test services communicate on their Compose network.

The suite covers refresh rotation and family revocation, isolation between
Orders and Billing audiences, and logout cleanup across Token Guard and the
demo. The logout test starts from seeded, signed-in sessions and sends HTTP
requests through the real endpoints.

The sign-in tests start a local OIDC provider inside the test stack. They
follow the demo and Token Guard redirects, submit consent, exercise both PKCE
exchanges, and check that the signed-in result displays the user and orders.
They also cover consent denial, a wrong PKCE verifier, authorization-code
reuse, and invalid upstream state and nonce. The tests use an HTTP cookie jar
and the test provider, so they cover the protocol flow without a Google
account or a browser.

The Chromium test runs in the same stack with Playwright. It clicks through
DPoP sign-in and consent, uses **Refresh access token** to rotate the token pair
under the same key, and confirms that Orders loads after the original access
token expires.
It then verifies that one sign-out click revokes the family and clears both
browser cookies and Redis sessions. Run it alone with
`python3 scripts/run_integration.py -k browser`.

### Protected Orders API

The separate `orders-api` service serves `GET /orders` on the Compose network.
It calls Token Guard's `POST /introspect` for each access token and requires
`orders:read` before serving mock orders. The demo requests `ORDERS_API_AUDIENCE`
as its OAuth resource and shows the orders after sign-in.
Orders and the separate `billing-api` service use `ResourceAuthorizer` from
`resource_auth.py` for introspection, DPoP validation, replay and nonce checks.
Billing serves mock `GET /invoices` data with the `billing:read` scope. Each
service configures its own client ID, secret, audience, endpoint URL, and Redis
nonce namespace. The demo continues to call Orders.
Each resource-server registration also lists its API scopes. Token Guard accepts
an API scope at `/authorize` only when a requested, enabled resource server
allows it. Identity scopes (`openid`, `profile`, and `email`) do not require an
API resource. Token Guard checks this policy again before issuing a code.
It also checks at authorization-code exchange, so a policy change after
approval cannot create a token family with removed resource access.
Refresh rotation checks the family's scopes and resources against current
resource registrations before consuming an unused refresh token. Policy
rejection leaves the family and token available if access is restored.
Introspection returns only the token scopes registered for the calling resource
server, so a token for both Orders and Billing exposes only the relevant scope
to each API.
Introspection derives a stable, audience-specific `sub` instead of exposing the
internal user UUID. Keep `PAIRWISE_SUBJECT_KEY_B64` stable across deployments;
changing it changes the identifiers seen by resource servers.
For multi-audience tokens, introspection reports only the calling resource
server's audience in `aud`.

For a bound token, send `Authorization: DPoP <access_token>` and a fresh signed
`DPoP` proof for `GET` at the configured `ORDERS_API_URL`. Orders checks the
proof against the token hash and the `cnf.jkt` from introspection, and uses
Redis to reject repeated proofs. Orders rejects a bound token sent as Bearer.
For a valid proof without a current Orders nonce, Orders returns `401` with
`WWW-Authenticate: DPoP error="use_dpop_nonce"` and `DPoP-Nonce`. Retry with a
fresh proof containing that nonce. Orders and Token Guard issue separate nonces;
the demo handles both challenges automatically.

Each resource server sends its HTTP Basic credentials and a form-encoded
`token` field to `/introspect`. Token Guard checks the caller's registered
audience, the token and family expiry, and family revocation. Each API then
checks the scope required by its own endpoint.

Token Guard stores resource-server client IDs, audiences, DPoP policy, status,
and SHA-256 hashes of introspection secrets in PostgreSQL. The `resource-seed`
Compose job registers Orders and Billing once on a fresh database; rerunning it
does not overwrite later database changes. Each API keeps its own plaintext
secret in its service environment. `RESOURCE_SERVERS_JSON` is no longer used.
Migration `0004_resource_servers.sql` creates the table automatically on both
new and existing development databases, preserving their data.

To register another API, set its secret in an environment variable and run
`python register_resource_server.py <client_id> <audience> <secret_env> --scope <api_scope>` inside
the Token Guard image. Pass the same secret and audience to the new API. Add
its audience and scopes to the intended `oauth_clients` registration if that
client should be able to request them. Use HTTPS for introspection outside the
local Compose network.
The registration command requires an absolute audience URI without a fragment.

New registrations enable DPoP by default. Introspection returns `token_type: DPoP` and
`cnf.jkt` for active bound tokens only to a DPoP-enabled caller with a matching
audience. Other callers receive `active: false` for those tokens.
