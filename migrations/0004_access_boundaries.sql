ALTER TABLE access_credentials ADD COLUMN operation_scope TEXT NOT NULL DEFAULT 'membership'
    CHECK (operation_scope IN ('read', 'review', 'assessment', 'membership'));

ALTER TABLE access_audit ADD COLUMN result TEXT NOT NULL DEFAULT 'succeeded'
    CHECK (result IN ('succeeded', 'denied', 'failed', 'cancelled'));

UPDATE access_audit SET result = 'denied' WHERE action = 'login_denied';
