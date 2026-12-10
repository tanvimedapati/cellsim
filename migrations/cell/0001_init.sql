CREATE TABLE endpoints (
    ep_id text PRIMARY KEY,
    tenant text NOT NULL,
    status text NOT NULL CHECK (status IN ('active', 'suspended')),
    cert_serial text,
    policy_ver_acked bigint NOT NULL DEFAULT 0,
    last_seen timestamptz
);

CREATE INDEX endpoints_tenant ON endpoints (tenant);

CREATE TABLE key_sets (
    set_id text PRIMARY KEY,
    ep_id text NOT NULL REFERENCES endpoints (ep_id),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    state text NOT NULL CHECK (state IN ('active', 'used_up', 'expired', 'revoked'))
);

CREATE INDEX key_sets_ep ON key_sets (ep_id, state);

CREATE TABLE kauth (
    set_id text NOT NULL REFERENCES key_sets (set_id),
    idx integer NOT NULL CHECK (idx >= 0),
    used_at timestamptz,
    PRIMARY KEY (set_id, idx)
);

CREATE TABLE audit (
    id bigserial PRIMARY KEY,
    ts timestamptz NOT NULL DEFAULT now(),
    ep_id text,
    event text NOT NULL,
    detail text NOT NULL DEFAULT ''
);

CREATE INDEX audit_ep_ts ON audit (ep_id, ts);

CREATE TABLE policy_bundles (
    tenant text NOT NULL,
    ver bigint NOT NULL,
    body text NOT NULL,
    sig text NOT NULL,
    stored_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant, ver)
);
