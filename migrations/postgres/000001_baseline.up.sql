-- SignalGate Postgres schema, version 1 (baseline).
--
-- Six tables:
--   tenants       - the namespaces API keys, flows, rules and events belong
--                   to. A tenant is soft-deleted and its row stays, so a
--                   deleted id or collector_id is never handed out again.
--   api_keys      - server API keys, stored as a hash plus a display prefix.
--   flow_specs    - mining flows (one row per tenant and flow name) and the
--                   outcome of each flow's last run, written by the worker.
--   flow_previews - the latest preview of each flow: one mining pass the
--                   worker runs on request and whose result it stores here,
--                   without writing any rule.
--   rules         - verdict rules: mined by the worker (rule_type 'auto') or
--                   written by an operator (rule_type 'manual'). The server
--                   loads them into its in-memory engine.
--   key_usage     - when each RSA keyring key last opened an envelope, kept
--                   across restarts for the admin key list and the retire
--                   guard.
--
-- api_keys, flow_specs and rules reference tenants; flow_previews references
-- flow_specs and goes with its flow. key_usage belongs to the deployment,
-- not to a tenant.
--
-- Applied by signalgate migrate (internal/migrate); serve and worker only
-- check the version. This file may change in place until the first release;
-- after that, every schema change is a new, forward-only migration.

-- id is the tenant id of the admin path and of every other table
-- (internal/core/tenant: ^[a-zA-Z0-9_-]{1,64}$). collector_id is the public
-- id sealed into the tenant's collector config and envelopes: 16 random
-- bytes in unpadded base64url, 22 characters. invalid_envelope_action is the
-- verdict of a check whose envelope is missing or bad. deleted_at is set
-- when the tenant is deleted (its keys revoked, its flows removed and its
-- rules soft-deleted in the same transaction); the row is never removed.
CREATE TABLE tenants (
    id                      TEXT        NOT NULL,
    name                    TEXT        NOT NULL DEFAULT '',
    collector_id            TEXT        NOT NULL,
    invalid_envelope_action TEXT        NOT NULL DEFAULT 'dry_run_block',
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at              TIMESTAMPTZ,
    CONSTRAINT tenants_pkey PRIMARY KEY (id),
    CONSTRAINT tenants_collector_id_key UNIQUE (collector_id),
    CONSTRAINT tenants_id_check CHECK (id ~ '^[a-zA-Z0-9_-]{1,64}$'),
    CONSTRAINT tenants_collector_id_check CHECK (collector_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$'),
    CONSTRAINT tenants_invalid_envelope_action_check CHECK (invalid_envelope_action IN ('dry_run_block', 'block'))
);

-- key_hash is the hex SHA-256 of the whole raw key; the raw key is never
-- stored. prefix is its first 12 characters ("sgk_" and 8 more), shown to
-- tell keys apart.
CREATE TABLE api_keys (
    id          UUID        NOT NULL DEFAULT gen_random_uuid(),
    tenant_id   TEXT        NOT NULL,
    name        TEXT        NOT NULL DEFAULT '',
    prefix      TEXT        NOT NULL,
    key_hash    TEXT        NOT NULL,
    status      TEXT        NOT NULL DEFAULT 'active',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ,
    revoked_at  TIMESTAMPTZ,
    CONSTRAINT api_keys_pkey PRIMARY KEY (id),
    CONSTRAINT api_keys_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES tenants (id),
    CONSTRAINT api_keys_key_hash_check CHECK (key_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT api_keys_status_check CHECK (status IN ('active', 'revoked'))
);

-- Key lookup on every authenticated request.
CREATE UNIQUE INDEX idx_api_keys_key_hash ON api_keys (key_hash);
-- Listing a tenant's keys, a page at a time in (created_at, id) order.
CREATE INDEX idx_api_keys_tenant_created ON api_keys (tenant_id, created_at, id);

-- spec is the flow's canonical JSON (internal/core/flowspec), every field
-- present with its default applied. enabled = false pauses a flow: the
-- worker stops its runner and soft-deletes the flow's auto rules. enabled_at
-- is when the row was created or last switched from paused to enabled; the
-- worker runs a flow enabled less than two minutes ago at once instead of
-- waiting for its schedule. The last_run_* columns are written by the worker:
-- after every run that is not discarded, and with status 'invalid' when the
-- stored spec no longer validates. Only 'ok', 'zero_rules' and
-- 'guard_tripped' replace last_run_metrics.
CREATE TABLE flow_specs (
    tenant_id        TEXT        NOT NULL,
    name             TEXT        NOT NULL,
    enabled          BOOLEAN     NOT NULL DEFAULT true,
    spec             JSONB       NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    enabled_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_run_at      TIMESTAMPTZ,
    last_run_status  TEXT,
    last_error       TEXT,
    last_run_metrics JSONB,
    CONSTRAINT flow_specs_pkey PRIMARY KEY (tenant_id, name),
    CONSTRAINT flow_specs_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES tenants (id),
    CONSTRAINT flow_specs_last_run_status_check CHECK (last_run_status IN
        ('ok', 'zero_rules', 'error', 'timeout', 'guard_tripped', 'invalid'))
);

-- The worker's reconcile read of the enabled flows.
CREATE INDEX idx_flow_specs_enabled ON flow_specs (tenant_id, name)
    WHERE enabled = true;

-- One row per flow: the latest preview request and, once the worker has run
-- it, its outcome. A new request replaces the row (requested_at moves
-- forward, status goes back to 'pending', the outcome is cleared), and the
-- row goes with its flow (ON DELETE CASCADE). override is the request's
-- partial spec (internal/core/flowspec keys only, canonical form); spec is
-- the canonical spec the pass runs, the flow's stored spec with the override
-- applied and validated. The worker writes status, result, error and ran_at
-- once per request, and only while requested_at still holds the value it
-- read, so a newer request supersedes a pass that is still running. result
-- (internal/core/preview) holds the pass's RunMetrics and its strongest
-- candidate rules; it is set for 'ok', 'zero_rules' and 'guard_tripped', and
-- error for 'timeout', 'error' and 'invalid'. A preview never writes rules,
-- publishes an invalidation or touches flow_specs.
CREATE TABLE flow_previews (
    tenant_id    TEXT        NOT NULL,
    name         TEXT        NOT NULL,
    requested_at TIMESTAMPTZ NOT NULL,
    override     JSONB       NOT NULL DEFAULT '{}',
    spec         JSONB       NOT NULL,
    status       TEXT        NOT NULL DEFAULT 'pending',
    result       JSONB,
    error        TEXT,
    ran_at       TIMESTAMPTZ,
    CONSTRAINT flow_previews_pkey PRIMARY KEY (tenant_id, name),
    CONSTRAINT flow_previews_flow_fkey FOREIGN KEY (tenant_id, name)
        REFERENCES flow_specs (tenant_id, name) ON DELETE CASCADE,
    CONSTRAINT flow_previews_status_check CHECK (status IN
        ('pending', 'ok', 'zero_rules', 'guard_tripped', 'timeout', 'error', 'invalid'))
);

-- The worker's read of the requests it has not run yet.
CREATE INDEX idx_flow_previews_pending ON flow_previews (requested_at)
    WHERE status = 'pending';

-- predicates maps an event field name to {"operator": ..., "value": ...}
-- (internal/core/rule): an `in` value is a JSON array of strings in a string,
-- and `missing` has no value key. A rule with a predicate that does not pass
-- the rule validation is dropped whole when the server loads it.
-- predicates_digest is the SHA-256 of the predicates' jsonb text, which is
-- canonical (keys sorted, one spelling per value), so two predicate sets that
-- are equal as jsonb have one digest whatever their key order. The auto-rule
-- identity uses it in place of the predicates themselves, so the identity
-- index stays small however long a mined value is. (The replace/decode pair
-- is the text's UTF-8 bytes: decode 'escape' reads every byte literally once
-- each backslash is doubled, and unlike convert_to it may be used in a
-- generated column.)
-- rule_type is 'auto' for a mined rule and 'manual' for an operator's; it
-- has no default, so every writer names it. source_flow names the flow that
-- mined an auto rule ('' for an operator's rule). Rules are soft-deleted: deleted_at is set when
-- a rule expires or its flow is deleted, and the server reads only rows with
-- deleted_at IS NULL that have not expired.
CREATE TABLE rules (
    id                UUID        NOT NULL DEFAULT gen_random_uuid(),
    tenant_id         TEXT        NOT NULL,
    method            TEXT        NOT NULL,
    rule_type         TEXT        NOT NULL,
    source_flow       TEXT        NOT NULL DEFAULT '',
    description       TEXT        NOT NULL DEFAULT '',
    predicates        JSONB       NOT NULL DEFAULT '{}',
    predicates_digest BYTEA       NOT NULL GENERATED ALWAYS AS
        (sha256(decode(replace(predicates::text, E'\\', E'\\\\'), 'escape'))) STORED,
    action            TEXT        NOT NULL,
    priority          INTEGER     NOT NULL DEFAULT 0,
    enabled           BOOLEAN     NOT NULL DEFAULT true,
    expiration_time   TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at        TIMESTAMPTZ,
    CONSTRAINT rules_pkey PRIMARY KEY (id),
    CONSTRAINT rules_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES tenants (id),
    CONSTRAINT rules_action_check CHECK (action IN ('allow', 'dry_run_block', 'block')),
    CONSTRAINT rules_rule_type_check CHECK (rule_type IN ('auto', 'manual'))
);

-- The identity of an auto rule, and the arbiter of the worker's UPSERT
-- (ON CONFLICT ... WHERE rule_type = 'auto'). It deliberately covers
-- soft-deleted rows too, so a rule whose pattern is mined again is restored
-- in place (same id and created_at) instead of inserted twice. Two flows that
-- mine the same predicates each own a row (source_flow is part of the key).
-- The predicates enter through their digest: equal jsonb, equal digest.
CREATE UNIQUE INDEX rules_auto_unique
    ON rules (rule_type, tenant_id, method, predicates_digest, source_flow)
    WHERE rule_type = 'auto';

-- The server's read of one (tenant, method) partition.
CREATE INDEX idx_rules_tenant_method ON rules (tenant_id, method)
    WHERE enabled = true AND deleted_at IS NULL;

-- The worker's prune of expired auto rules.
CREATE INDEX rules_auto_expiration ON rules (expiration_time)
    WHERE rule_type = 'auto' AND expiration_time IS NOT NULL AND deleted_at IS NULL;

-- The soft delete of a flow's rules when the flow is deleted.
CREATE INDEX idx_rules_auto_tenant_source_flow ON rules (tenant_id, source_flow)
    WHERE rule_type = 'auto' AND deleted_at IS NULL;

-- Reads over the soft-deleted history.
CREATE INDEX idx_rules_deleted_at ON rules (deleted_at)
    WHERE deleted_at IS NOT NULL;

-- The admin plane's rule list: a tenant's live rules, a page at a time in
-- (created_at, id) order.
CREATE INDEX idx_rules_tenant_created ON rules (tenant_id, created_at, id)
    WHERE deleted_at IS NULL;

-- kid is a keyring key's id (16 lower-case hex characters, the first 8 bytes
-- of the SHA-256 of its public key). last_opened_at is when the key last
-- opened an envelope, as far as any server process has flushed it: serve
-- writes each key's time at most once a minute and when it stops. A kid
-- stays after its key is retired from the keyring, so the admin key list
-- can still show when it was last used. No key material is stored.
CREATE TABLE key_usage (
    kid            TEXT        NOT NULL,
    last_opened_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT key_usage_pkey PRIMARY KEY (kid),
    CONSTRAINT key_usage_kid_check CHECK (kid ~ '^[0-9a-f]{16}$')
);
