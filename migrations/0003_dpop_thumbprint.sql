ALTER TABLE token_families
    ADD COLUMN dpop_jkt TEXT NOT NULL,
    ADD CONSTRAINT token_families_dpop_jkt_format
        CHECK (dpop_jkt ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$');
