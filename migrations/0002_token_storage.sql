CREATE TABLE token_families (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    client_id TEXT NOT NULL,
    scopes TEXT[] NOT NULL DEFAULT '{}',
    resources TEXT[] NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    revoke_reason TEXT,
    CONSTRAINT token_families_valid_lifetime CHECK (expires_at > created_at),
    CONSTRAINT token_families_revocation_pair CHECK (
        (revoked_at IS NULL) = (revoke_reason IS NULL)
    )
);

CREATE INDEX token_families_user_client_idx ON token_families(user_id, client_id);
CREATE INDEX token_families_expires_at_idx ON token_families(expires_at);

CREATE TABLE refresh_tokens (
    id UUID PRIMARY KEY,
    family_id UUID NOT NULL REFERENCES token_families(id) ON DELETE CASCADE,
    parent_id UUID,
    token_hash BYTEA NOT NULL UNIQUE,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    CONSTRAINT refresh_tokens_family_and_id_unique UNIQUE (family_id, id),
    CONSTRAINT refresh_tokens_parent_in_same_family
        FOREIGN KEY (family_id, parent_id) REFERENCES refresh_tokens(family_id, id),
    CONSTRAINT refresh_tokens_hash_length CHECK (octet_length(token_hash) = 32),
    CONSTRAINT refresh_tokens_valid_lifetime CHECK (expires_at > issued_at),
    CONSTRAINT refresh_tokens_valid_consumption CHECK (consumed_at >= issued_at),
    CONSTRAINT refresh_tokens_distinct_parent CHECK (parent_id <> id)
);

CREATE UNIQUE INDEX refresh_tokens_one_root_per_family_idx
    ON refresh_tokens(family_id) WHERE parent_id IS NULL;

CREATE UNIQUE INDEX refresh_tokens_one_successor_per_parent_idx
    ON refresh_tokens(parent_id) WHERE parent_id IS NOT NULL;

CREATE UNIQUE INDEX refresh_tokens_one_unconsumed_per_family_idx
    ON refresh_tokens(family_id) WHERE consumed_at IS NULL;

CREATE TABLE access_tokens (
    token_hash BYTEA PRIMARY KEY,
    family_id UUID NOT NULL REFERENCES token_families(id) ON DELETE CASCADE,
    scopes TEXT[] NOT NULL,
    audiences TEXT[] NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT access_tokens_hash_length CHECK (octet_length(token_hash) = 32),
    CONSTRAINT access_tokens_valid_lifetime CHECK (expires_at > issued_at)
);

CREATE INDEX access_tokens_family_id_idx ON access_tokens(family_id);
CREATE INDEX access_tokens_expires_at_idx ON access_tokens(expires_at);
