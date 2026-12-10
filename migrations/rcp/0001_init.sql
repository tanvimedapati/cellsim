CREATE TABLE tenants (
    tenant text PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE tokens (
    token text PRIMARY KEY,
    tenant text NOT NULL REFERENCES tenants (tenant),
    grp text NOT NULL,
    expires_at timestamptz NOT NULL,
    used_at timestamptz
);

CREATE INDEX tokens_tenant ON tokens (tenant);

CREATE TABLE endpoints (
    ep_id text PRIMARY KEY,
    tenant text NOT NULL REFERENCES tenants (tenant),
    grp text NOT NULL,
    cell text NOT NULL,
    status text NOT NULL CHECK (status IN ('active', 'suspended')),
    cert_serial text,
    addr text,
    registered_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX endpoints_tenant ON endpoints (tenant, status);
CREATE UNIQUE INDEX endpoints_addr ON endpoints (addr) WHERE addr IS NOT NULL;

CREATE TABLE policy_bundles (
    tenant text NOT NULL REFERENCES tenants (tenant),
    ver bigint NOT NULL,
    body text NOT NULL,
    sig text NOT NULL,
    issued_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant, ver)
);

CREATE TABLE policy_acks (
    tenant text NOT NULL,
    ver bigint NOT NULL,
    ep_id text NOT NULL,
    acked_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant, ver, ep_id)
);
