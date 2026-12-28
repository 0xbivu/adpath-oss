CREATE TABLE access_oidc_bindings (
    issuer TEXT COLLATE BINARY NOT NULL CHECK (length(issuer) BETWEEN 1 AND 2048),
    subject TEXT COLLATE BINARY NOT NULL CHECK (length(subject) BETWEEN 1 AND 255),
    username TEXT NOT NULL REFERENCES access_accounts(username) ON DELETE CASCADE,
    PRIMARY KEY (issuer, subject),
    UNIQUE (issuer, username)
);
