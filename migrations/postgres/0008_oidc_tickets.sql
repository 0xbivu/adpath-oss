CREATE TABLE access_oidc_tickets (
    digest TEXT PRIMARY KEY NOT NULL,
    issuer TEXT COLLATE "C" NOT NULL,
    subject TEXT COLLATE "C" NOT NULL,
    username TEXT NOT NULL,
    revision BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    FOREIGN KEY (issuer, subject) REFERENCES access_oidc_bindings(issuer, subject) ON DELETE CASCADE
);

CREATE INDEX access_oidc_tickets_binding ON access_oidc_tickets(issuer, subject);
CREATE INDEX access_oidc_tickets_expiry ON access_oidc_tickets(expires_at);
