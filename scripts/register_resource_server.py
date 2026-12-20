"""Provision one resource server without storing its plaintext secret in PostgreSQL."""

import argparse
import hashlib
import os

import psycopg


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("client_id")
    parser.add_argument("audience")
    parser.add_argument("secret_env", help="Name of an environment variable containing the secret")
    parser.add_argument("--scope", action="append", default=[], help="API scope allowed for this audience")
    parser.add_argument("--no-dpop", action="store_true")
    args = parser.parse_args()
    secret = os.environ.get(args.secret_env, "")
    if not secret or not args.client_id or ":" in args.client_id or any(
        char.isspace() for char in args.client_id + args.audience
    ) or not args.audience:
        parser.error("A client ID, audience, and nonempty secret environment variable are required")
    if any(not scope or any(char.isspace() for char in scope) for scope in args.scope):
        parser.error("Scopes must be nonempty without whitespace")
    with psycopg.connect(os.environ["DATABASE_URL"], connect_timeout=10) as connection:
        inserted = connection.execute(
            """INSERT INTO resource_servers (client_id, audience, secret_hash, dpop_enabled, allowed_scopes)
               VALUES (%s, %s, %s, %s, %s) ON CONFLICT (client_id) DO NOTHING
               RETURNING client_id""",
            (args.client_id, args.audience, hashlib.sha256(secret.encode()).digest(),
             not args.no_dpop, list(dict.fromkeys(args.scope))),
        ).fetchone()
    print(f"Resource server {args.client_id}: {'registered' if inserted else 'already registered'}")


if __name__ == "__main__":
    main()
