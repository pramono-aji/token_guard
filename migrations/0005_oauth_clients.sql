CREATE TABLE oauth_clients (
    client_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    client_type TEXT NOT NULL DEFAULT 'public' CHECK (client_type = 'public'),
    allowed_scopes TEXT[] NOT NULL DEFAULT '{}',
    allowed_resources TEXT[] NOT NULL DEFAULT '{}',
    redirect_uris TEXT[] NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT oauth_clients_id_valid CHECK (client_id <> '' AND client_id !~ '[[:space:]:]'),
    CONSTRAINT oauth_clients_display_name_valid CHECK (btrim(display_name) <> ''),
    CONSTRAINT oauth_clients_scopes_valid CHECK (array_position(allowed_scopes, NULL) IS NULL),
    CONSTRAINT oauth_clients_resources_valid CHECK (array_position(allowed_resources, NULL) IS NULL),
    CONSTRAINT oauth_clients_redirect_uris_valid CHECK (array_position(redirect_uris, NULL) IS NULL)
);
