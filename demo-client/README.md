# Token Guard demo client

This minimal JavaScript client uses Node's built-in HTTP server. It starts an
OAuth authorization-code request with PKCE, validates the returned `state`,
and reports whether authorization was approved or denied. The authorization
code is kept briefly in Redis with the PKCE verifier for a future `/token`
exchange. It does not request or store tokens.

Start it with the Token Guard stack:

```sh
docker compose up --build -d
```

Open [http://localhost:5000](http://localhost:5000) and choose **Sign in with
Token Guard**. The browser visits Token Guard at `localhost:3000`, signs in
with Google if needed, and returns here after consent.

OAuth state and PKCE data are stored under short-lived Redis keys. The raw
authorization code is never written to logs or stored as a Redis key.
