-- SignalGate Open Source: ClickHouse queries over your checks and events.
--
-- The server has no API that queries the stored checks and events, and
-- there is no UI. These queries, explain
-- (signalgate admin explain <check_id>), signalgate admin status and the
-- /metrics of each process are how you look at what the server decided.
--
-- The tables (migrations/clickhouse/000001_init.up.sql), in the database
-- CH_DATABASE (signalgate in compose):
--   events  what /v1/log wrote. The worker mines rules from this table only.
--           A log whose envelope was replayed is not stored.
--   checks  what /v1/check wrote: the same columns, plus verdict (allow,
--           dry_run_block or block), rules (the ids of every rule that
--           matched, not only the one that decided), processing_time_us
--           (the server time of the whole request) and check_id.
-- envelope_error holds the raw envelope code ('' when the envelope opened),
-- not the sanitised code the data plane answered. A check whose envelope
-- did not open gets the tenant's invalid_envelope_action, or the stricter
-- verdict of the rules whose every predicate names a request field (ip,
-- method, tenant_id, user_id), the only rules that apply to it: its rules
-- column lists those. timestamp is the request's own timestamp, in UTC.
-- Both tables are partitioned by its UTC day, so a window on timestamp
-- reads only the days it covers. Rows go once they are CH_RETENTION_DAYS
-- to CH_RETENTION_DAYS + 1 days old (ClickHouse drops whole days).
--
-- Each query starts with a "-- name:" line and ends with the first line
-- that ends in a semicolon. Each takes ClickHouse query parameters
-- ({name:Type}). A parameter a query does not use is ignored; one it uses
-- and you did not set is an error ("Substitution ... is not set").
--
--   tenant          String                tenant id, for example default
--   since           DateTime64(3, 'UTC')  window start (inclusive), 'YYYY-MM-DD hh:mm:ss' in UTC
--   until           DateTime64(3, 'UTC')  window end (exclusive), same form
--   method          String                a method, for example signup
--   bucket_minutes  UInt32                width of a time bucket, in minutes
--   verdict         String                block, or dry_run_block for flows in shadow mode
--   field           Identifier            a column of the field table, for example gpu_renderer
--   user_id         String                one user id, or '' for every user
--   rule_ids        Array(String)         rule ids, written ['id-1','id-2']
--   rows            UInt32                how many rows to return
--
-- Run one query in the compose stack. clickhouse-client runs inside the
-- clickhouse container, which already sets CLICKHOUSE_USER; the password
-- comes from the secrets volume and goes through the environment, not the
-- command line:
--
--   sed -n '/^-- name: verdict_mix$/,/;$/p' docs/analytics.sql |
--     docker compose exec -T clickhouse sh -c 'CLICKHOUSE_PASSWORD="$(cat /run/sg-db/ch_password)" exec clickhouse-client --database signalgate --param_tenant=default --param_since="2026-11-01 00:00:00" --param_until="2026-11-02 00:00:00"'
--
-- Add --param_<name>=<value> for each parameter the query takes. Against
-- your own ClickHouse, run clickhouse-client with your own --host, --user
-- and --database. Over the HTTP interface the same parameters are
-- param_<name> arguments of the URL.


-- name: calls_per_bucket
-- Calls per time bucket, method and endpoint: check counts the rows of
-- /v1/check, log the rows of /v1/log.
-- Takes tenant, since, until and bucket_minutes.
SELECT
    toStartOfInterval(timestamp, INTERVAL {bucket_minutes:UInt32} MINUTE) AS bucket,
    method,
    endpoint,
    count() AS calls
FROM
(
    SELECT timestamp, method, 'check' AS endpoint
    FROM checks
    WHERE tenant_id = {tenant:String}
      AND timestamp >= {since:DateTime64(3, 'UTC')}
      AND timestamp < {until:DateTime64(3, 'UTC')}
    UNION ALL
    SELECT timestamp, method, 'log' AS endpoint
    FROM events
    WHERE tenant_id = {tenant:String}
      AND timestamp >= {since:DateTime64(3, 'UTC')}
      AND timestamp < {until:DateTime64(3, 'UTC')}
)
GROUP BY bucket, method, endpoint
ORDER BY bucket, method, endpoint;


-- name: checks_vs_blocked
-- Checks per time bucket and method, with how many were blocked and how
-- many a flow in shadow mode would have blocked (dry_run_block).
-- Takes tenant, since, until and bucket_minutes.
SELECT
    toStartOfInterval(timestamp, INTERVAL {bucket_minutes:UInt32} MINUTE) AS bucket,
    method,
    count() AS checks,
    countIf(verdict = 'block') AS blocked,
    countIf(verdict = 'dry_run_block') AS would_block,
    round(blocked / checks, 4) AS blocked_share
FROM checks
WHERE tenant_id = {tenant:String}
  AND timestamp >= {since:DateTime64(3, 'UTC')}
  AND timestamp < {until:DateTime64(3, 'UTC')}
GROUP BY bucket, method
ORDER BY bucket, method;


-- name: verdict_mix
-- The verdicts of the window per method, with each verdict's share of
-- that method's checks.
-- Takes tenant, since and until.
SELECT
    method,
    verdict,
    count() AS checks,
    round(checks / sum(checks) OVER (PARTITION BY method), 4) AS share
FROM checks
WHERE tenant_id = {tenant:String}
  AND timestamp >= {since:DateTime64(3, 'UTC')}
  AND timestamp < {until:DateTime64(3, 'UTC')}
GROUP BY method, verdict
ORDER BY method, verdict;


-- name: envelope_errors
-- Which envelopes opened and which did not, by raw code, for checks and
-- for logs. ENVELOPE_MISSING is a request without an envelope (a page
-- without the collector, or a caller that strips it). A rising share of
-- the other codes can mean forged or replayed envelopes, or an integration
-- fault (docs/troubleshooting.md lists each code). The sanitised codes
-- INVALID_PAYLOAD and REQUEST_REJECTED of the answers are stored here as
-- the codes they stand for. A replayed log is counted, not stored, so it
-- is not here.
-- Takes tenant, since and until.
SELECT
    endpoint,
    if(envelope_error = '', 'opened', envelope_error) AS envelope,
    count() AS calls,
    round(calls / sum(calls) OVER (PARTITION BY endpoint), 4) AS share
FROM
(
    SELECT 'check' AS endpoint, envelope_error
    FROM checks
    WHERE tenant_id = {tenant:String}
      AND timestamp >= {since:DateTime64(3, 'UTC')}
      AND timestamp < {until:DateTime64(3, 'UTC')}
    UNION ALL
    SELECT 'log' AS endpoint, envelope_error
    FROM events
    WHERE tenant_id = {tenant:String}
      AND timestamp >= {since:DateTime64(3, 'UTC')}
      AND timestamp < {until:DateTime64(3, 'UTC')}
)
GROUP BY endpoint, envelope
ORDER BY endpoint, calls DESC, envelope;


-- name: processing_time
-- Server time per check, by method, in microseconds: from the moment the
-- request arrived to the answer (the key lookup, the envelope open, the
-- nonce claim and the rules). The quantiles are ClickHouse's approximate
-- quantile; the network to your backend is not in them.
-- Takes tenant, since and until.
SELECT
    method,
    count() AS checks,
    round(quantile(0.5)(processing_time_us)) AS p50_us,
    round(quantile(0.95)(processing_time_us)) AS p95_us,
    round(quantile(0.99)(processing_time_us)) AS p99_us,
    max(processing_time_us) AS max_us
FROM checks
WHERE tenant_id = {tenant:String}
  AND timestamp >= {since:DateTime64(3, 'UTC')}
  AND timestamp < {until:DateTime64(3, 'UTC')}
GROUP BY method
ORDER BY method;


-- name: top_matched_rules
-- The rules that matched most often. A check counts for every rule it
-- matched, so blocked and would_block say what the checks were answered,
-- not that this rule decided them. Look a live rule up with
-- signalgate admin rules get <rule_id>; a soft-deleted one is not found
-- there, but explaining a check that matched it shows its definition.
-- Takes tenant, since, until and rows.
SELECT
    arrayJoin(rules) AS rule_id,
    count() AS matched_checks,
    countIf(verdict = 'block') AS blocked,
    countIf(verdict = 'dry_run_block') AS would_block,
    uniqExact(user_id) AS users,
    max(timestamp) AS last_matched
FROM checks
WHERE tenant_id = {tenant:String}
  AND timestamp >= {since:DateTime64(3, 'UTC')}
  AND timestamp < {until:DateTime64(3, 'UTC')}
GROUP BY rule_id
ORDER BY matched_checks DESC, rule_id
LIMIT {rows:UInt32};


-- name: top_values_among_blocked
-- The values of one field among the checks of a method that got one
-- verdict, with how many checks of each value there were in all. Use it to
-- see what a farm has in common, or what a false positive shares with real
-- users. NULL (\N) and '' are a missing value.
-- Takes tenant, since, until, method, verdict, field and rows.
SELECT
    {field:Identifier} AS value,
    countIf(verdict = {verdict:String}) AS with_verdict,
    count() AS checks,
    round(with_verdict / checks, 4) AS share
FROM checks
WHERE tenant_id = {tenant:String}
  AND timestamp >= {since:DateTime64(3, 'UTC')}
  AND timestamp < {until:DateTime64(3, 'UTC')}
  AND method = {method:String}
GROUP BY value
HAVING with_verdict > 0
ORDER BY with_verdict DESC, checks DESC
LIMIT {rows:UInt32};


-- name: recent_events
-- The newest logged events of the window, for every user (user_id '') or
-- for one, with the request columns, the envelope result and a few
-- device fields. These rows hold personal data (user ids, IPs, the
-- custom map): treat the output as you treat the database.
-- Takes tenant, since, until, user_id and rows.
SELECT
    timestamp,
    method,
    user_id,
    ip,
    envelope_error,
    gpu_renderer,
    user_agent_platform,
    timezone,
    screen_width,
    screen_height,
    hardware_concurrency,
    custom
FROM events
WHERE tenant_id = {tenant:String}
  AND timestamp >= {since:DateTime64(3, 'UTC')}
  AND timestamp < {until:DateTime64(3, 'UTC')}
  AND ({user_id:String} = '' OR user_id = {user_id:String})
ORDER BY timestamp DESC
LIMIT {rows:UInt32};


-- name: flow_match_rate
-- How often one flow's rules matched the checks of its method, and how
-- those checks were answered. The checks table holds rule ids, not flow
-- names, so pass the flow's rule ids, as the admin CLI lists them (add
-- --tenant for a tenant other than default; jq required; the tr turns
-- JSON's double quotes into ClickHouse's single quotes):
--
--   signalgate admin rules list --flow signup-medium --all -o json | jq -c '[.items[].id]' | tr '"' "'"
--
-- The list holds the flow's rules as they are now. A rule soft-deleted
-- since (expired, or its flow paused or deleted) is not listed, so its
-- matches are not counted; a rule mined again keeps its id.
-- Takes tenant, since, until, method and rule_ids.
SELECT
    count() AS checks,
    countIf(hasAny(rules, {rule_ids:Array(String)})) AS matched,
    countIf(hasAny(rules, {rule_ids:Array(String)}) AND verdict = 'block') AS matched_blocked,
    countIf(hasAny(rules, {rule_ids:Array(String)}) AND verdict = 'dry_run_block') AS matched_would_block,
    round(matched / checks, 4) AS match_rate
FROM checks
WHERE tenant_id = {tenant:String}
  AND timestamp >= {since:DateTime64(3, 'UTC')}
  AND timestamp < {until:DateTime64(3, 'UTC')}
  AND method = {method:String};
