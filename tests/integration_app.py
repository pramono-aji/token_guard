"""Test-stack entry point for the local upstream provider."""

import oidc
from route import app


def local_provider_metadata() -> dict[str, object]:
    issuer = "http://oidc-provider:3000"
    metadata = oidc.fetch_json(f"{issuer}/.well-known/openid-configuration")
    expected = {
        "issuer": issuer,
        "token_endpoint": f"{issuer}/token",
        "jwks_uri": f"{issuer}/jwks",
    }
    if any(metadata.get(name) != value for name, value in expected.items()):
        raise ValueError("Unexpected test provider metadata")
    return metadata


# Keep the normal callback, OAuth exchange, and token verifier. The
# production entry point continues to enforce Google's discovery hosts.
oidc.google_metadata = local_provider_metadata
