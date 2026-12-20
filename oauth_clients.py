"""Database-backed public OAuth client registration and policy checks."""

from dataclasses import dataclass
import os

import psycopg


@dataclass(frozen=True)
class OAuthClient:
    client_id: str
    display_name: str
    enabled: bool
    allowed_scopes: frozenset[str]
    allowed_resources: frozenset[str]
    redirect_uris: frozenset[str]

    def permits(self, redirect_uri: str, scopes=(), resources=()) -> bool:
        return (
            self.enabled
            and redirect_uri in self.redirect_uris
            and set(scopes).issubset(self.allowed_scopes)
            and set(resources).issubset(self.allowed_resources)
        )


def get_client(client_id: str) -> OAuthClient | None:
    with psycopg.connect(os.environ["DATABASE_URL"], connect_timeout=10) as connection:
        row = connection.execute(
            """SELECT display_name, enabled, allowed_scopes, allowed_resources, redirect_uris
               FROM oauth_clients WHERE client_id = %s AND client_type = 'public'""",
            (client_id,),
        ).fetchone()
        if row is None:
            return None
    return OAuthClient(client_id, row[0], row[1], frozenset(row[2]), frozenset(row[3]),
                       frozenset(row[4]))
