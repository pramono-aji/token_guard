CREATE TABLE users (
    id UUID PRIMARY KEY,
    name TEXT,
    email TEXT,
    last_login_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- For Google, issuer + subject (the OIDC iss + sub claims) identify the account.
CREATE TABLE user_identities (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    email TEXT,
    email_verified BOOLEAN,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT user_identities_issuer_subject_unique UNIQUE (issuer, subject)
);

CREATE INDEX user_identities_user_id_idx ON user_identities(user_id);

-- Append-only record of each explicit consent decision. Scopes and resource
-- identifiers are stored as arrays so the original request and decision remain
-- auditable even if client configuration changes later.
CREATE TABLE consent_decisions (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    client_id TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('approved', 'denied')),
    requested_scopes TEXT[] NOT NULL DEFAULT '{}',
    granted_scopes TEXT[] NOT NULL DEFAULT '{}',
    requested_resources TEXT[] NOT NULL DEFAULT '{}',
    granted_resources TEXT[] NOT NULL DEFAULT '{}',
    decided_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT denied_consent_grants_nothing CHECK (
        decision <> 'denied'
        OR (cardinality(granted_scopes) = 0 AND cardinality(granted_resources) = 0)
    )
);

CREATE INDEX consent_decisions_user_decided_at_idx
    ON consent_decisions(user_id, decided_at DESC);

CREATE INDEX consent_decisions_client_decided_at_idx
    ON consent_decisions(client_id, decided_at DESC);
