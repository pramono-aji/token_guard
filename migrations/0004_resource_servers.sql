CREATE TABLE resource_servers (
    client_id TEXT PRIMARY KEY,
    secret_hash BYTEA NOT NULL,
    audience TEXT NOT NULL UNIQUE,
    allowed_scopes TEXT[] NOT NULL DEFAULT '{}',
    dpop_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT resource_servers_secret_hash_length CHECK (octet_length(secret_hash) = 32),
    CONSTRAINT resource_servers_client_id_valid CHECK (
        client_id <> '' AND client_id !~ '[[:space:]:]'
    ),
    CONSTRAINT resource_servers_audience_valid CHECK (
        audience <> '' AND audience !~ '[[:space:]]'
    ),
    CONSTRAINT resource_servers_scopes_valid CHECK (array_position(allowed_scopes, NULL) IS NULL)
);
