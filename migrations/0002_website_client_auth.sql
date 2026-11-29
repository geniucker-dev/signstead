ALTER TABLE clients
    ADD COLUMN token_auth_method text NOT NULL DEFAULT 'client_secret_basic'
        CHECK (token_auth_method IN ('client_secret_basic','client_secret_post')),
    ADD COLUMN allow_no_pkce boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT clients_legacy_pkce_requires_post
        CHECK (NOT allow_no_pkce OR token_auth_method = 'client_secret_post');
