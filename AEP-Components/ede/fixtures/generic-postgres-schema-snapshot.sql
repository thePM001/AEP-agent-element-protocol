-- Sanitized Generic Offline PostgreSQL Schema Snapshot Fixture (AEP 2.9 Open Source)
-- Contains zero customer identifiers, zero internal platform references and zero live credentials.
-- Every DDL statement complies with AEP EDE PostgreSQL migration safety rules.

BEGIN;
SET LOCAL lock_timeout = '2s';

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS tenants (
    tenant_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS accounts (
    account_id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id),
    account_code TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    notes TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS invoices (
    invoice_id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id),
    account_id BIGINT NOT NULL REFERENCES accounts(account_id),
    invoice_ref TEXT NOT NULL UNIQUE,
    amount_cents BIGINT NOT NULL CHECK (amount_cents >= 0),
    state TEXT NOT NULL DEFAULT 'draft',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS accounts_tenant_isolation ON accounts;
CREATE POLICY accounts_tenant_isolation ON accounts
    USING (tenant_id = current_setting('app.current_tenant', true));

DROP POLICY IF EXISTS invoices_tenant_isolation ON invoices;
CREATE POLICY invoices_tenant_isolation ON invoices
    USING (tenant_id = current_setting('app.current_tenant', true));

COMMIT;

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_accounts_tenant_status
    ON accounts (tenant_id, status);

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_invoices_tenant_state
    ON invoices (tenant_id, state);
