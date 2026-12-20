"""Explicitly register one public OAuth client. Existing registrations are never overwritten."""

import argparse
import os
from urllib.parse import urlsplit

import psycopg


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("client_id")
    parser.add_argument("--display-name", required=True)
    parser.add_argument("--redirect-uri", action="append", required=True)
    parser.add_argument("--scope", action="append", required=True)
    parser.add_argument("--resource", action="append", default=[])
    args = parser.parse_args()
    if not args.client_id or ":" in args.client_id or any(c.isspace() for c in args.client_id):
        parser.error("Invalid client ID")
    if not args.display_name.strip():
        parser.error("Display name must be nonempty")
    for value in [*args.scope, *args.resource]:
        if not value or any(c.isspace() for c in value):
            parser.error("Scopes and resources must be nonempty without whitespace")
    for uri in args.redirect_uri:
        parts = urlsplit(uri)
        if parts.scheme not in {"http", "https"} or not parts.netloc or parts.fragment or parts.username or parts.password:
            parser.error("Redirect URIs must be absolute HTTP(S) URLs without fragments or userinfo")
        if parts.scheme == "http" and parts.hostname not in {"localhost", "127.0.0.1", "demo-client.integration.test", "second-client.integration.test"}:
            parser.error("HTTP redirect URIs are only allowed for local development")
    with psycopg.connect(os.environ["DATABASE_URL"], connect_timeout=10) as connection:
        inserted = connection.execute(
            """INSERT INTO oauth_clients (client_id, display_name, allowed_scopes, allowed_resources, redirect_uris)
               VALUES (%s, %s, %s, %s, %s) ON CONFLICT (client_id) DO NOTHING RETURNING client_id""",
            (args.client_id, args.display_name.strip(), list(dict.fromkeys(args.scope)), list(dict.fromkeys(args.resource)),
             list(dict.fromkeys(args.redirect_uri))),
        ).fetchone()
    print(f"OAuth client {args.client_id}: {'registered' if inserted else 'already registered'}")


if __name__ == "__main__":
    main()
